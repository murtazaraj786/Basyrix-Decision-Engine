import siemLogColumns from "./siem-log-columns.json";
import { migrateOnce, schemaFingerprint } from "../../shared/migrate";
/**
 * Persistence for the SecOps serverless Worker -- a standalone Hono + D1 port of
 * the retired FastAPI backend's real (DB-backed) surface: dashboard events, ingested workflow
 * results, and indicators. No MISP client/scheduler and no sandbox integration here -- MISP
 * itself can't reasonably run serverless (it's a full PHP+MySQL+Redis platform, not an API this
 * Worker could reimplement) and sandbox integration is separately out of scope. The `indicators`
 * table and its ingest endpoint remain generic -- they accept an indicator from any source, they
 * just no longer have an automatic MISP sync feeding them.
 */
import { entityQuery, INTEL_KINDS, ipInCidr, matchesEntity } from "./intel";
import type { SituationVerdict } from "./bashir";
import type { LabRun } from "./lab";
import {
  canTransition,
  DEFAULT_CORRELATION_WINDOW_HOURS,
  foldAlert,
  matchSituation,
  newSituation,
  validateSituation,
  type CorrelationOptions,
  type OperationalSituation,
  type SituationEntity,
} from "./situations";

export class StoreError extends Error {}

export interface WorkflowResult {
  id: string;
  tenant_id?: string;
  workflow_name: string;
  source_event_id: string | null;
  status: string;
  started_at: string;
  completed_at: string | null;
  decisions: Record<string, unknown>[];
  actions_taken: Record<string, unknown>[];
  errors: string[];
  ticket_id: string | null;
  dashboard_event_id: string | null;
}

export interface DashboardEvent {
  event_id: string;
  tenant_id?: string;
  timestamp: string;
  customer_id: string;
  category: string;
  title: string;
  severity: string;
  confidence: number;
  source_systems: string[];
  status: string;
  summary: string;
  linked_records: Record<string, unknown>;
}

export interface Indicator {
  id: string;
  /** Owning tenant, or "system" for feed-sourced IOCs (URLhaus/ThreatFox and the machine-ingest
   * endpoints), which are shared across every tenant on purpose. Analyst-authored indicators from
   * POST /indicators/custom carry their author's tenant and are visible only to that tenant. */
  tenant_id?: string;
  value: string;
  indicator_type: string;
  threat_level: string;
  confidence: number;
  source: string;
  feed_source: string | null;
  region: string | null;
  first_seen: string | null;
  last_seen: string | null;
  ingested_at: string | null;
}

export interface DashboardSummary {
  total_events: number;
  active_threats: number;
  high_severity_alerts: number;
  open_incidents: number;
  assets_at_risk: number;
  workflow_runs: number;
  workflow_failures: number;
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS siem_logs(${siemLogColumns.join(",")})`,
  `CREATE TABLE IF NOT EXISTS workflow_results (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', workflow_name TEXT NOT NULL, source_event_id TEXT,
    status TEXT NOT NULL, started_at TEXT NOT NULL, completed_at TEXT,
    decisions TEXT NOT NULL, actions_taken TEXT NOT NULL, errors TEXT NOT NULL,
    ticket_id TEXT, dashboard_event_id TEXT)`,
  `CREATE TABLE IF NOT EXISTS dashboard_events (
    event_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', ts TEXT NOT NULL, customer_id TEXT NOT NULL,
    category TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
    confidence REAL NOT NULL, source_systems TEXT NOT NULL, status TEXT NOT NULL,
    summary TEXT NOT NULL, linked_records TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS indicators (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', canonical_key TEXT NOT NULL, value TEXT NOT NULL,
    indicator_type TEXT NOT NULL, threat_level TEXT NOT NULL, confidence REAL NOT NULL,
    source TEXT NOT NULL, feed_source TEXT, region TEXT,
    first_seen TEXT, last_seen TEXT, ingested_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS feed_sync_state (
    feed TEXT PRIMARY KEY, last_synced_at TEXT, fetched INTEGER NOT NULL DEFAULT 0, last_error TEXT)`,
  `CREATE TABLE IF NOT EXISTS council_reviews (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', indicator_id TEXT NOT NULL, query TEXT NOT NULL, synthesis TEXT,
    consensus_score REAL, verification_score REAL, session_id TEXT, created_at TEXT NOT NULL,
    raw_json TEXT NOT NULL)`,
  // Looking up the newest review per subject is the hot path once the map paints verdicts for a
  // whole selection at once.
  `CREATE INDEX IF NOT EXISTS idx_council_reviews_subject ON council_reviews(indicator_id, created_at DESC)`,
  // Per-tenant, per-day deliberation count. council-api has no quota of its own, so this is the
  // only thing standing between a click and an unbounded model bill -- see the cap enforced in
  // POST /indicators/:id/council-review.
  `CREATE TABLE IF NOT EXISTS council_spend (
    tenant_id TEXT NOT NULL, day TEXT NOT NULL, deliberations INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day))`,
  // The canonical OperationalSituation (see situations.ts). List columns are JSON arrays; the
  // situation is read and written whole, so there is no join table to keep consistent.
  `CREATE TABLE IF NOT EXISTS situations (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, customer_id TEXT NOT NULL, title TEXT NOT NULL,
    category TEXT NOT NULL, severity TEXT NOT NULL, confidence REAL NOT NULL, status TEXT NOT NULL,
    entities TEXT NOT NULL, source_systems TEXT NOT NULL, alert_ids TEXT NOT NULL,
    duplicate_alert_ids TEXT NOT NULL, indicator_ids TEXT NOT NULL, workflow_result_ids TEXT NOT NULL,
    council_review_ids TEXT NOT NULL, decision_audit_ids TEXT NOT NULL, case_id TEXT,
    grouping_reasons TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
  // Correlation runs on every ingested alert and asks for "this tenant's open situations, most
  // recent first" -- the one query that must stay fast as the table grows.
  `CREATE INDEX IF NOT EXISTS idx_situations_tenant_activity ON situations(tenant_id, customer_id, status, last_seen DESC)`,
  // Plain reputation lists (Tor exits, IPsum, Spamhaus DROP ...), one row per list holding every
  // entry as JSON. Matching happens in memory. One write per sync instead of one per entry, which
  // is what keeps tens of thousands of list entries inside D1's daily write limits.
  `CREATE TABLE IF NOT EXISTS intel_lists (
    name TEXT PRIMARY KEY, source TEXT NOT NULL, family TEXT, kind TEXT NOT NULL, threat_level TEXT NOT NULL,
    confidence REAL NOT NULL, items TEXT NOT NULL, item_count INTEGER NOT NULL, updated_at TEXT NOT NULL)`,
  // Rows the feed sync wrote per UTC day, so it can stop at FEED_DAILY_WRITE_BUDGET.
  `CREATE TABLE IF NOT EXISTS feed_write_budget (day TEXT PRIMARY KEY, rows_written INTEGER NOT NULL)`,
  // Analyst verdicts, one (the latest) per situation. Bashir's only learning signal: see bashir.ts.
  `CREATE TABLE IF NOT EXISTS situation_verdicts (
    tenant_id TEXT NOT NULL, situation_id TEXT NOT NULL, verdict TEXT NOT NULL, note TEXT,
    decided_by TEXT, decided_at TEXT NOT NULL, PRIMARY KEY (tenant_id, situation_id))`,
  // SecOps lab runs (see lab.ts). A run's timeline is recomputed from these columns, so the only
  // thing that changes as it plays is `emitted`.
  `CREATE TABLE IF NOT EXISTS lab_runs (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, scenario TEXT NOT NULL, speed REAL NOT NULL,
    noise INTEGER NOT NULL, started_at TEXT NOT NULL, emitted INTEGER NOT NULL, total INTEGER NOT NULL,
    status TEXT NOT NULL, intel TEXT NOT NULL, updated_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_lab_runs_tenant ON lab_runs(tenant_id, status)`,
];

/** Guarded upgrades: ALTERs and indexes that may already exist, each allowed to fail on its own. */
const GUARDED = [
    "ALTER TABLE workflow_results ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'",
    "ALTER TABLE dashboard_events ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'",
    "ALTER TABLE council_reviews ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'",
    // Existing rows backfill to 'system' (the column default), i.e. they stay shared. That is the
    // only honest option: this table never recorded who added an indicator, so the provenance to
    // retroactively assign manual IOCs to a tenant simply does not exist. Everything added from
    // here on is attributed correctly.
    "ALTER TABLE indicators ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'system'",
    // The chairman's verdict, parsed out of the synthesis (see council-client.ts). NULL is a real
    // value meaning "enriched, but no verdict was produced" -- never a defaulted one.
    "ALTER TABLE council_reviews ADD COLUMN verdict TEXT",
    // Which kind of thing indicator_id points at. The column keeps its name -- renaming it on D1
    // mid-flight buys nothing and breaks every FakeD1 statement matcher -- but it means "subject
    // id", so incidents can share this table rather than getting a parallel one.
    "ALTER TABLE council_reviews ADD COLUMN subject_kind TEXT NOT NULL DEFAULT 'indicator'",
    // Bulk feed writes upsert on (tenant_id, canonical_key), and intel recall looks indicators up
    // by value. Guarded like the ALTERs: if an old database ever held duplicate keys, the unique
    // index fails to build and bulkUpsertIndicators falls back to row-by-row merges.
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_indicators_tenant_key ON indicators(tenant_id, canonical_key)",
    "CREATE INDEX IF NOT EXISTS idx_indicators_value ON indicators(value)",
];

const SCHEMA_VERSION = schemaFingerprint([...SCHEMA, ...GUARDED]);

let schemaReady = false;
let schemaInit: Promise<void> | null = null;
/** One version check per cold isolate; the full migration only when the statements changed (shared/migrate.ts). */
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  schemaInit ??= migrateOnce(db, "secops", SCHEMA_VERSION, async () => {
    for (const stmt of SCHEMA) await db.prepare(stmt).run();
    for (const stmt of GUARDED) {
      try {
        await db.prepare(stmt).run();
      } catch {
        // Existing D1 tables may already have the column; SQLite has no ADD COLUMN IF NOT EXISTS.
      }
    }
  }).then(
    () => { schemaReady = true; },
    (error: unknown) => { schemaInit = null; throw error; }
  );
  return schemaInit;
}

// ---- workflow results ----

interface WorkflowResultRow {
  id: string;
  tenant_id?: string;
  workflow_name: string;
  source_event_id: string | null;
  status: string;
  started_at: string;
  completed_at: string | null;
  decisions: string;
  actions_taken: string;
  errors: string;
  ticket_id: string | null;
  dashboard_event_id: string | null;
}

function toWorkflowResult(row: WorkflowResultRow): WorkflowResult {
  return { ...row, tenant_id: row.tenant_id ?? "system", decisions: JSON.parse(row.decisions), actions_taken: JSON.parse(row.actions_taken), errors: JSON.parse(row.errors) };
}

/** Insert-or-update by id -- returns whether the row was newly created (true) or updated (false). */
export async function upsertWorkflowResult(db: D1Database, input: WorkflowResult, tenantId = input.tenant_id ?? "system"): Promise<boolean> {
  await ensureSchema(db);
  const existing = await db.prepare("SELECT id FROM workflow_results WHERE id = ? AND tenant_id = ?").bind(input.id, tenantId).first<{ id: string }>();
  await db
    .prepare(
      `INSERT INTO workflow_results
        (id, tenant_id, workflow_name, source_event_id, status, started_at, completed_at, decisions, actions_taken, errors, ticket_id, dashboard_event_id)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
        tenant_id = excluded.tenant_id, workflow_name = excluded.workflow_name, source_event_id = excluded.source_event_id,
        status = excluded.status, started_at = excluded.started_at, completed_at = excluded.completed_at,
        decisions = excluded.decisions, actions_taken = excluded.actions_taken, errors = excluded.errors,
        ticket_id = excluded.ticket_id, dashboard_event_id = excluded.dashboard_event_id
       WHERE workflow_results.tenant_id = excluded.tenant_id`
    )
    .bind(
      input.id,
      tenantId,
      input.workflow_name,
      input.source_event_id,
      input.status,
      input.started_at,
      input.completed_at,
      JSON.stringify(input.decisions),
      JSON.stringify(input.actions_taken),
      JSON.stringify(input.errors),
      input.ticket_id,
      input.dashboard_event_id
    )
    .run();
  return existing === null;
}

export async function listWorkflowResults(db: D1Database, tenantId: string | null = "system"): Promise<WorkflowResult[]> {
  await ensureSchema(db);
  const { results } = tenantId === null
    ? await db.prepare("SELECT * FROM workflow_results ORDER BY started_at DESC LIMIT 1000").all<WorkflowResultRow>()
    : await db.prepare("SELECT * FROM workflow_results WHERE tenant_id = ? ORDER BY started_at DESC LIMIT 1000").bind(tenantId).all<WorkflowResultRow>();
  return (results ?? []).map(toWorkflowResult);
}

// ---- dashboard events ----

interface DashboardEventRow {
  event_id: string;
  tenant_id?: string;
  ts: string;
  customer_id: string;
  category: string;
  title: string;
  severity: string;
  confidence: number;
  source_systems: string;
  status: string;
  summary: string;
  linked_records: string;
}

function toDashboardEvent(row: DashboardEventRow): DashboardEvent {
  return {
    event_id: row.event_id,
    tenant_id: row.tenant_id ?? "system",
    timestamp: row.ts,
    customer_id: row.customer_id,
    category: row.category,
    title: row.title,
    severity: row.severity,
    confidence: row.confidence,
    source_systems: JSON.parse(row.source_systems),
    status: row.status,
    summary: row.summary,
    linked_records: JSON.parse(row.linked_records),
  };
}

/** Index a delivered fleet detection with its existing situation. The SIEM outbox must never
 * send it back through correlation. Other dashboard sources and browser submissions stay separate. */
export async function indexShieldDetection(db: D1Database, event: DashboardEvent, tenantId: string, situationId: string): Promise<void> {
  if (event.source_systems?.length !== 1 || event.source_systems[0] !== "shield-endpoint") return;
  const { device_id, shield_event_id, metadata, Computer } = event.linked_records ?? {};
  if (typeof device_id !== "string" || typeof shield_event_id !== "string" ||
      event.event_id !== `shield-endpoint-${shield_event_id}` || !metadata || typeof metadata !== "object") return;
  const { rule_id, image, pid } = metadata as Record<string, unknown>;
  if (typeof rule_id !== "string" || typeof image !== "string" || typeof pid !== "number") return;
  const evidence = { device_id, shield_event_id, rule_id, image, pid };
  const computer = typeof Computer === "string" ? Computer : "";
  const now = Date.now();
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${tenantId}\0shield-endpoint\0${shield_event_id}`));
  const id = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
  await db.prepare(
    `INSERT INTO siem_logs (id,tenant_id,source,time_ms,record_type,computer,account,source_ip,destination_ip,
      title,severity,message,data_json,ingested_ms,alert,delivered_ms,situation_id)
     VALUES (?,?,'shield-endpoint',?,'detection',?,'','','',?,?,?,?,?,1,?,?)
     ON CONFLICT(id) DO NOTHING`
  ).bind(id, tenantId, Date.parse(event.timestamp), computer, rule_id, event.severity, image, JSON.stringify(evidence), now, now, situationId).run();
}

export async function upsertDashboardEvent(db: D1Database, input: DashboardEvent, tenantId = input.tenant_id ?? "system"): Promise<boolean> {
  await ensureSchema(db);
  const existing = await db.prepare("SELECT event_id FROM dashboard_events WHERE event_id = ? AND tenant_id = ?").bind(input.event_id, tenantId).first<{ event_id: string }>();
  await db
    .prepare(
      `INSERT INTO dashboard_events
        (event_id, tenant_id, ts, customer_id, category, title, severity, confidence, source_systems, status, summary, linked_records)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(event_id) DO UPDATE SET
        tenant_id = excluded.tenant_id, ts = excluded.ts, customer_id = excluded.customer_id, category = excluded.category,
        title = excluded.title, severity = excluded.severity, confidence = excluded.confidence,
        source_systems = excluded.source_systems, status = excluded.status, summary = excluded.summary,
        linked_records = excluded.linked_records
       WHERE dashboard_events.tenant_id = excluded.tenant_id`
    )
    .bind(
      input.event_id,
      tenantId,
      input.timestamp,
      input.customer_id,
      input.category,
      input.title,
      input.severity,
      input.confidence,
      JSON.stringify(input.source_systems),
      input.status,
      input.summary,
      JSON.stringify(input.linked_records)
    )
    .run();
  return existing === null;
}

export async function listDashboardEvents(db: D1Database, tenantId: string | null = "system"): Promise<DashboardEvent[]> {
  await ensureSchema(db);
  const { results } = tenantId === null
    ? await db.prepare("SELECT * FROM dashboard_events ORDER BY ts DESC LIMIT 1000").all<DashboardEventRow>()
    : await db.prepare("SELECT * FROM dashboard_events WHERE tenant_id = ? ORDER BY ts DESC LIMIT 1000").bind(tenantId).all<DashboardEventRow>();
  return (results ?? []).map(toDashboardEvent);
}

// ---- indicators ----

interface IndicatorRow {
  id: string;
  tenant_id?: string;
  canonical_key: string;
  value: string;
  indicator_type: string;
  threat_level: string;
  confidence: number;
  source: string;
  feed_source: string | null;
  region: string | null;
  first_seen: string | null;
  last_seen: string | null;
  ingested_at: string | null;
}

function toIndicator(row: IndicatorRow): Indicator {
  const { canonical_key: _drop, ...rest } = row;
  return { ...rest, tenant_id: row.tenant_id ?? "system" };
}

function canonicalKey(indicator: Pick<Indicator, "source" | "indicator_type" | "value">): string {
  return [indicator.source, indicator.indicator_type, indicator.value].map((s) => s.trim().toLowerCase()).join("|");
}

const SEVERITY_RANK: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };

/** Insert-or-merge by canonical (source, type, value) key -- same dedup rule the original
 * FastAPI InMemoryStore used: best (highest) severity wins, confidence takes the max, first_seen
 * takes the earliest, last_seen takes the latest. Returns whether a brand-new indicator was
 * created (true) or an existing one was merged into (false). */
export async function upsertIndicator(db: D1Database, input: Indicator, tenantId = input.tenant_id ?? "system"): Promise<boolean> {
  await ensureSchema(db);
  const key = canonicalKey(input);
  // Scoped by tenant as well as canonical key. Without the tenant clause, two tenants adding the
  // same value would collide on canonical_key and the second add would silently merge into the
  // first tenant's row (the UPDATE branch below never rewrites tenant_id), so one tenant's
  // indicator would vanish into another's. Scoping the *lookup* rather than folding tenant_id
  // into canonicalKey() keeps every already-stored key value valid -- no key rewrite, no
  // migration, and canonical_key was never declared UNIQUE so duplicates across tenants are fine.
  const existing = await db
    .prepare("SELECT * FROM indicators WHERE canonical_key = ? AND tenant_id = ?")
    .bind(key, tenantId)
    .first<IndicatorRow>();
  const now = new Date().toISOString();

  if (existing) {
    const merged: Indicator = {
      id: existing.id,
      value: existing.value,
      indicator_type: existing.indicator_type,
      threat_level: (SEVERITY_RANK[existing.threat_level.toLowerCase()] ?? 0) > (SEVERITY_RANK[input.threat_level.toLowerCase()] ?? 0) ? existing.threat_level : input.threat_level,
      confidence: Math.max(existing.confidence, input.confidence),
      source: existing.source,
      feed_source: input.feed_source ?? existing.feed_source,
      region: input.region ?? existing.region,
      first_seen: existing.first_seen && input.first_seen ? (existing.first_seen < input.first_seen ? existing.first_seen : input.first_seen) : input.first_seen ?? existing.first_seen,
      last_seen: existing.last_seen && input.last_seen ? (existing.last_seen > input.last_seen ? existing.last_seen : input.last_seen) : input.last_seen ?? existing.last_seen,
      ingested_at: input.ingested_at ?? now,
    };
    await db
      .prepare(
        `UPDATE indicators SET threat_level = ?, confidence = ?, feed_source = ?, region = ?, first_seen = ?, last_seen = ?, ingested_at = ? WHERE canonical_key = ? AND tenant_id = ?`
      )
      .bind(merged.threat_level, merged.confidence, merged.feed_source, merged.region, merged.first_seen, merged.last_seen, merged.ingested_at, key, tenantId)
      .run();
    return false;
  }

  const normalized: Indicator = { ...input, ingested_at: input.ingested_at ?? now };
  const priorById = await db.prepare("SELECT id FROM indicators WHERE id = ?").bind(normalized.id).first<{ id: string }>();
  await db
    .prepare(
      `INSERT INTO indicators
        (id, tenant_id, canonical_key, value, indicator_type, threat_level, confidence, source, feed_source, region, first_seen, last_seen, ingested_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      normalized.id,
      tenantId,
      key,
      normalized.value,
      normalized.indicator_type,
      normalized.threat_level,
      normalized.confidence,
      normalized.source,
      normalized.feed_source,
      normalized.region,
      normalized.first_seen,
      normalized.last_seen,
      normalized.ingested_at
    )
    .run();
  return priorById === null;
}

/**
 * `tenantId` semantics, deliberately fail-closed: omit it and you get shared ("system") IOCs only;
 * pass a tenant and you get that tenant's own indicators plus the shared feed ones; pass `null`
 * -- which only tenantFilter() produces, and only for a cross-tenant platform operator -- to see
 * every tenant's. Defaulting to shared-only means a caller who forgets to pass a tenant under-
 * fetches rather than leaking another tenant's indicators.
 */
export async function listIndicators(
  db: D1Database,
  opts: { source?: string; maxAgeHours: number; tenantId?: string | null } = { maxAgeHours: 168 }
): Promise<Indicator[]> {
  await ensureSchema(db);
  const clauses: string[] = [];
  const binds: unknown[] = [];
  if (opts.tenantId !== null) {
    if (opts.tenantId === undefined) {
      clauses.push("tenant_id = 'system'");
    } else {
      clauses.push("(tenant_id = ? OR tenant_id = 'system')");
      binds.push(opts.tenantId);
    }
  }
  if (opts.source) {
    clauses.push("LOWER(source) = LOWER(?)");
    binds.push(opts.source);
  }
  if (opts.maxAgeHours > 0) {
    const cutoff = new Date(Date.now() - opts.maxAgeHours * 3_600_000).toISOString();
    clauses.push("(COALESCE(last_seen, first_seen, ingested_at) >= ? OR COALESCE(last_seen, first_seen, ingested_at) IS NULL)");
    binds.push(cutoff);
  }
  const where = clauses.length > 0 ? ` WHERE ${clauses.join(" AND ")}` : "";
  const { results } = await db
    .prepare(`SELECT * FROM indicators${where} ORDER BY COALESCE(last_seen, ingested_at) DESC`)
    .bind(...binds)
    .all<IndicatorRow>();
  return (results ?? []).map(toIndicator);
}

export async function indicatorSourceCounts(
  db: D1Database,
  opts: { source?: string; maxAgeHours: number; tenantId?: string | null }
): Promise<Record<string, number>> {
  const indicators = await listIndicators(db, opts);
  const counts: Record<string, number> = {};
  for (const indicator of indicators) {
    const bucket = (indicator.feed_source || indicator.source || "Unknown").trim();
    counts[bucket] = (counts[bucket] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(counts).sort((a, b) => b[1] - a[1]));
}

/** Same fail-closed `tenantId` semantics as listIndicators() above. */
export async function getIndicator(db: D1Database, id: string, tenantId?: string | null): Promise<Indicator | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM indicators WHERE id = ?").bind(id).first<IndicatorRow>();
  if (!row) return null;
  const owner = row.tenant_id ?? "system";
  if (tenantId !== null && owner !== "system" && owner !== tenantId) return null;
  return toIndicator(row);
}

// ---- feed sync state ----

export interface FeedSyncState {
  feed: string;
  last_synced_at: string | null;
  fetched: number;
  last_error: string | null;
}

/** Called once per feed after each sync attempt (manual trigger or cron) so real status is
 * queryable later -- no fabricated "scheduler enabled" claims, this reflects what actually ran. */
export async function recordFeedSync(db: D1Database, feed: string, fetched: number, error: string | null): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare(
      `INSERT INTO feed_sync_state (feed, last_synced_at, fetched, last_error)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(feed) DO UPDATE SET last_synced_at = excluded.last_synced_at, fetched = excluded.fetched, last_error = excluded.last_error`
    )
    .bind(feed, new Date().toISOString(), fetched, error)
    .run();
}

export async function listFeedSyncState(db: D1Database): Promise<FeedSyncState[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM feed_sync_state ORDER BY feed").all<FeedSyncState>();
  return results ?? [];
}

// ---- council reviews ----

export interface CouncilReview {
  id: string;
  tenant_id?: string;
  /** The subject this review is about. Named for indicators because that is all it held when the
   * table was created; `subject_kind` says what it actually points at. */
  indicator_id: string;
  subject_kind?: string;
  query: string;
  synthesis: string | null;
  /** escalate | contain | monitor | dismiss, or null when the chairman produced no verdict line. */
  verdict?: string | null;
  consensus_score: number | null;
  verification_score: number | null;
  session_id: string | null;
  created_at: string;
  raw: Record<string, unknown>;
}

interface CouncilReviewRow {
  id: string;
  tenant_id?: string;
  indicator_id: string;
  subject_kind?: string | null;
  query: string;
  synthesis: string | null;
  verdict?: string | null;
  consensus_score: number | null;
  verification_score: number | null;
  session_id: string | null;
  created_at: string;
  raw_json: string;
}

function toCouncilReview(row: CouncilReviewRow): CouncilReview {
  // subject_kind is NULL on rows written before the column existed; those are all indicators.
  const { raw_json, subject_kind, ...rest } = row;
  return { ...rest, subject_kind: subject_kind ?? "indicator", tenant_id: rest.tenant_id ?? "system", raw: JSON.parse(raw_json) };
}

/** Persists one council-api deliberation record against an indicator -- the deliberation itself
 * (fan-out/rank/synthesize/verify) runs in council-api; this just keeps a queryable local copy so
 * the dashboard doesn't need to round-trip to council-api on every page load. */
export async function recordCouncilReview(db: D1Database, input: Omit<CouncilReview, "created_at">, tenantId = input.tenant_id ?? "system"): Promise<CouncilReview> {
  await ensureSchema(db);
  const created_at = new Date().toISOString();
  await db
    .prepare(
      `INSERT INTO council_reviews (id, tenant_id, indicator_id, subject_kind, query, synthesis, verdict, consensus_score, verification_score, session_id, created_at, raw_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      input.id,
      tenantId,
      input.indicator_id,
      input.subject_kind ?? "indicator",
      input.query,
      input.synthesis,
      input.verdict ?? null,
      input.consensus_score,
      input.verification_score,
      input.session_id,
      created_at,
      JSON.stringify(input.raw)
    )
    .run();
  return { ...input, tenant_id: tenantId, subject_kind: input.subject_kind ?? "indicator", created_at };
}

export async function listCouncilReviews(
  db: D1Database, indicatorId?: string, tenantId: string | null = "system", includeBashir = false
): Promise<CouncilReview[]> {
  await ensureSchema(db);
  const clauses: string[] = [];
  const binds: unknown[] = [];
  if (indicatorId) {
    clauses.push("indicator_id = ?");
    binds.push(indicatorId);
  }
  if (tenantId !== null) {
    clauses.push("tenant_id = ?");
    binds.push(tenantId);
  }
  if (!includeBashir) clauses.push("subject_kind IS NOT 'bashir'");
  const where = clauses.length > 0 ? ` WHERE ${clauses.join(" AND ")}` : "";
  const limit = indicatorId ? "" : " LIMIT 200";
  const { results } = await db.prepare(`SELECT * FROM council_reviews${where} ORDER BY created_at DESC${limit}`).bind(...binds).all<CouncilReviewRow>();
  return (results ?? []).map(toCouncilReview);
}

/**
 * The newest review for each of the given subjects.
 *
 * This is what makes re-selecting an already-enriched indicator free: the page asks for the whole
 * selection in one call, paints whatever is cached, and only spends a deliberation on the gaps.
 * Same fail-closed tenant semantics as listIndicators() -- omitting tenantId gets you the shared
 * 'system' scope, and only an explicit null crosses tenants.
 */
export async function listLatestCouncilReviews(
  db: D1Database,
  subjectIds: string[],
  tenantId: string | null = "system",
  subjectKind = "indicator"
): Promise<Record<string, CouncilReview>> {
  await ensureSchema(db);
  if (subjectIds.length === 0) return {};
  const clauses = [`indicator_id IN (${subjectIds.map(() => "?").join(",")})`, "(subject_kind = ? OR subject_kind IS NULL)"];
  const binds: unknown[] = [...subjectIds, subjectKind];
  if (tenantId !== null) {
    clauses.push("tenant_id = ?");
    binds.push(tenantId);
  }
  const { results } = await db
    .prepare(`SELECT * FROM council_reviews WHERE ${clauses.join(" AND ")} ORDER BY created_at DESC`)
    .bind(...binds)
    .all<CouncilReviewRow>();
  const latest: Record<string, CouncilReview> = {};
  // Ordered newest-first, so the first row seen for a subject is the one to keep.
  for (const row of results ?? []) {
    if (!latest[row.indicator_id]) latest[row.indicator_id] = toCouncilReview(row);
  }
  return latest;
}

/** Deliberations this tenant has spent today (UTC). */
export async function countCouncilSpend(db: D1Database, tenantId: string, day: string): Promise<number> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT deliberations FROM council_spend WHERE tenant_id = ? AND day = ?").bind(tenantId, day).first<{ deliberations: number }>();
  return row?.deliberations ?? 0;
}

/** Record one spent deliberation and return the new total. Counted at dispatch, not on success:
 * a deliberation that errors after the models ran has still cost the money. */
export async function recordCouncilSpend(db: D1Database, tenantId: string, day: string): Promise<number> {
  await ensureSchema(db);
  await db
    .prepare(
      `INSERT INTO council_spend (tenant_id, day, deliberations) VALUES (?, ?, 1)
       ON CONFLICT(tenant_id, day) DO UPDATE SET deliberations = deliberations + 1`
    )
    .bind(tenantId, day)
    .run();
  return countCouncilSpend(db, tenantId, day);
}

// ---- evidence lookups by id ----
//
// Used to hydrate a situation's linked records. Each takes the same `tenantId` semantics as the
// list functions above: a tenant string scopes to that tenant, `null` (cross-tenant operator only)
// does not filter. Nothing here defaults to unscoped.

export async function listDashboardEventsByIds(db: D1Database, ids: string[], tenantId: string | null): Promise<DashboardEvent[]> {
  await ensureSchema(db);
  if (ids.length === 0) return [];
  const placeholders = ids.map(() => "?").join(",");
  const stmt = tenantId === null
    ? db.prepare(`SELECT * FROM dashboard_events WHERE event_id IN (${placeholders}) ORDER BY ts DESC`).bind(...ids)
    : db.prepare(`SELECT * FROM dashboard_events WHERE event_id IN (${placeholders}) AND tenant_id = ? ORDER BY ts DESC`).bind(...ids, tenantId);
  const { results } = await stmt.all<DashboardEventRow>();
  return (results ?? []).map(toDashboardEvent);
}

export async function listWorkflowResultsByIds(db: D1Database, ids: string[], tenantId: string | null): Promise<WorkflowResult[]> {
  await ensureSchema(db);
  if (ids.length === 0) return [];
  const placeholders = ids.map(() => "?").join(",");
  const stmt = tenantId === null
    ? db.prepare(`SELECT * FROM workflow_results WHERE id IN (${placeholders}) ORDER BY started_at DESC`).bind(...ids)
    : db.prepare(`SELECT * FROM workflow_results WHERE id IN (${placeholders}) AND tenant_id = ? ORDER BY started_at DESC`).bind(...ids, tenantId);
  const { results } = await stmt.all<WorkflowResultRow>();
  return (results ?? []).map(toWorkflowResult);
}

/** Same visibility rule as getIndicator(): a tenant sees its own indicators plus the shared feed ones. */
export async function listIndicatorsByIds(db: D1Database, ids: string[], tenantId: string | null): Promise<Indicator[]> {
  await ensureSchema(db);
  if (ids.length === 0) return [];
  const placeholders = ids.map(() => "?").join(",");
  const stmt = tenantId === null
    ? db.prepare(`SELECT * FROM indicators WHERE id IN (${placeholders})`).bind(...ids)
    : db.prepare(`SELECT * FROM indicators WHERE id IN (${placeholders}) AND (tenant_id = ? OR tenant_id = 'system')`).bind(...ids, tenantId);
  const { results } = await stmt.all<IndicatorRow>();
  return (results ?? []).map(toIndicator);
}

// ---- operational situations ----

interface SituationRow {
  id: string;
  tenant_id: string;
  customer_id: string;
  title: string;
  category: string;
  severity: string;
  confidence: number;
  status: string;
  entities: string;
  source_systems: string;
  alert_ids: string;
  duplicate_alert_ids: string;
  indicator_ids: string;
  workflow_result_ids: string;
  council_review_ids: string;
  decision_audit_ids: string;
  case_id: string | null;
  grouping_reasons: string;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
}

function toSituation(row: SituationRow): OperationalSituation {
  return {
    id: row.id,
    tenant_id: row.tenant_id,
    correlation_id: row.id,
    customer_id: row.customer_id,
    title: row.title,
    category: row.category,
    severity: row.severity as OperationalSituation["severity"],
    confidence: row.confidence,
    status: row.status as OperationalSituation["status"],
    entities: JSON.parse(row.entities),
    source_systems: JSON.parse(row.source_systems),
    alert_ids: JSON.parse(row.alert_ids),
    duplicate_alert_ids: JSON.parse(row.duplicate_alert_ids),
    indicator_ids: JSON.parse(row.indicator_ids),
    workflow_result_ids: JSON.parse(row.workflow_result_ids),
    council_review_ids: JSON.parse(row.council_review_ids),
    decision_audit_ids: JSON.parse(row.decision_audit_ids),
    case_id: row.case_id,
    grouping_reasons: JSON.parse(row.grouping_reasons),
    first_seen: row.first_seen,
    last_seen: row.last_seen,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

/** Writes a situation whole. Validates first: a malformed situation must never reach D1, because
 * every later read trusts the stored shape. The tenant clause on the UPDATE branch means an id
 * collision across tenants cannot overwrite another tenant's row. */
export async function upsertSituation(db: D1Database, situation: OperationalSituation): Promise<void> {
  const problems = validateSituation(situation);
  if (problems.length > 0) throw new StoreError(`invalid situation: ${problems.join("; ")}`);
  await ensureSchema(db);
  await db
    .prepare(
      `INSERT INTO situations
        (id, tenant_id, customer_id, title, category, severity, confidence, status, entities, source_systems,
         alert_ids, duplicate_alert_ids, indicator_ids, workflow_result_ids, council_review_ids, decision_audit_ids,
         case_id, grouping_reasons, first_seen, last_seen, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
        customer_id = excluded.customer_id, title = excluded.title, category = excluded.category,
        severity = excluded.severity, confidence = excluded.confidence, status = excluded.status,
        entities = excluded.entities, source_systems = excluded.source_systems, alert_ids = excluded.alert_ids,
        duplicate_alert_ids = excluded.duplicate_alert_ids, indicator_ids = excluded.indicator_ids,
        workflow_result_ids = excluded.workflow_result_ids, council_review_ids = excluded.council_review_ids,
        decision_audit_ids = excluded.decision_audit_ids, case_id = excluded.case_id,
        grouping_reasons = excluded.grouping_reasons, first_seen = excluded.first_seen, last_seen = excluded.last_seen,
        updated_at = excluded.updated_at
       WHERE situations.tenant_id = excluded.tenant_id`
    )
    .bind(
      situation.id,
      situation.tenant_id,
      situation.customer_id,
      situation.title,
      situation.category,
      situation.severity,
      situation.confidence,
      situation.status,
      JSON.stringify(situation.entities),
      JSON.stringify(situation.source_systems),
      JSON.stringify(situation.alert_ids),
      JSON.stringify(situation.duplicate_alert_ids),
      JSON.stringify(situation.indicator_ids),
      JSON.stringify(situation.workflow_result_ids),
      JSON.stringify(situation.council_review_ids),
      JSON.stringify(situation.decision_audit_ids),
      situation.case_id,
      JSON.stringify(situation.grouping_reasons),
      situation.first_seen,
      situation.last_seen,
      situation.created_at,
      situation.updated_at
    )
    .run();
}

/** Fail-closed like getIndicator(): another tenant's situation reads as not found. */
export async function getSituation(db: D1Database, id: string, tenantId: string | null): Promise<OperationalSituation | null> {
  await ensureSchema(db);
  const row = tenantId === null
    ? await db.prepare("SELECT * FROM situations WHERE id = ?").bind(id).first<SituationRow>()
    : await db.prepare("SELECT * FROM situations WHERE id = ? AND tenant_id = ?").bind(id, tenantId).first<SituationRow>();
  return row ? toSituation(row) : null;
}

export async function listSituations(
  db: D1Database,
  tenantId: string | null,
  opts: { status?: string; limit?: number } = {}
): Promise<OperationalSituation[]> {
  await ensureSchema(db);
  const clauses: string[] = [];
  const binds: unknown[] = [];
  if (tenantId !== null) {
    clauses.push("tenant_id = ?");
    binds.push(tenantId);
  }
  if (opts.status) {
    clauses.push("status = ?");
    binds.push(opts.status);
  }
  const where = clauses.length > 0 ? ` WHERE ${clauses.join(" AND ")}` : "";
  const limit = Math.min(Math.max(opts.limit ?? 500, 1), 1000);
  const { results } = await db.prepare(`SELECT * FROM situations${where} ORDER BY last_seen DESC LIMIT ${limit}`).bind(...binds).all<SituationRow>();
  return (results ?? []).map(toSituation);
}

/** The situations an incoming alert may join: this tenant and customer, not closed, active inside
 * the correlation window. Newest first, which is also the tie-break order matchSituation() wants. */
export async function listCorrelationCandidates(db: D1Database, tenantId: string, customerId: string, sinceIso: string): Promise<OperationalSituation[]> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT * FROM situations WHERE tenant_id = ? AND customer_id = ? AND status != 'closed' AND last_seen >= ? ORDER BY last_seen DESC")
    .bind(tenantId, customerId, sinceIso)
    .all<SituationRow>();
  return (results ?? []).map(toSituation);
}

export interface CorrelationOutcome {
  situation: OperationalSituation;
  /** "new" opened a situation; "related" grouped into one; "duplicate" grouped and suppressed. */
  outcome: "new" | "related" | "duplicate";
  reason: string;
}

/**
 * Route an ingested alert to its situation and persist the result. This is the single entry point
 * every alert-ingest path calls, so grouping happens the same way whether the alert came from a
 * SIEM webhook, a simulation, or a manual submit.
 */
export async function correlateDashboardEvent(
  db: D1Database,
  event: DashboardEvent,
  tenantId: string,
  opts: CorrelationOptions = { windowHours: DEFAULT_CORRELATION_WINDOW_HOURS }
): Promise<CorrelationOutcome> {
  const now = opts.now ?? new Date();
  const since = new Date(now.getTime() - opts.windowHours * 3_600_000).toISOString();
  const candidates = await listCorrelationCandidates(db, tenantId, event.customer_id, since);
  const match = matchSituation(event, candidates, tenantId, { ...opts, now });
  if (match.kind === "new") {
    const situation = newSituation(event, tenantId, match.reason, now);
    await upsertSituation(db, situation);
    return { situation, outcome: "new", reason: match.reason };
  }
  const situation = foldAlert(match.situation, event, match, now);
  await upsertSituation(db, situation);
  return { situation, outcome: match.kind, reason: match.reason };
}

export type SituationLinkField = "indicator_ids" | "workflow_result_ids" | "council_review_ids" | "decision_audit_ids";

/** Append ids to one of the situation's link lists, skipping ones already present. Returns the
 * updated situation, or null when the situation isn't visible to this tenant. */
export async function linkToSituation(
  db: D1Database,
  id: string,
  tenantId: string | null,
  field: SituationLinkField,
  ids: string[],
  now: Date = new Date()
): Promise<OperationalSituation | null> {
  const situation = await getSituation(db, id, tenantId);
  if (!situation) return null;
  const merged = [...situation[field]];
  for (const value of ids) if (!merged.includes(value)) merged.push(value);
  if (merged.length === situation[field].length) return situation;
  const updated = { ...situation, [field]: merged, updated_at: now.toISOString() };
  await upsertSituation(db, updated);
  return updated;
}

export async function setSituationStatus(
  db: D1Database,
  id: string,
  tenantId: string | null,
  status: OperationalSituation["status"],
  now: Date = new Date()
): Promise<{ ok: true; situation: OperationalSituation } | { ok: false; reason: "not_found" | "illegal_transition"; situation?: OperationalSituation }> {
  const situation = await getSituation(db, id, tenantId);
  if (!situation) return { ok: false, reason: "not_found" };
  if (!canTransition(situation.status, status)) return { ok: false, reason: "illegal_transition", situation };
  const updated = { ...situation, status, updated_at: now.toISOString() };
  await upsertSituation(db, updated);
  return { ok: true, situation: updated };
}

/** The operational-relief numbers MVP 1 promises to report, computed from what is actually stored.
 * "Alerts grouped" counts alerts an analyst did not have to open separately: every alert beyond
 * the first in each situation. Duplicates are the subset of those that were exact repeats. */
export interface ReliefMetrics {
  raw_alerts: number;
  situations: number;
  situations_open: number;
  situations_acknowledged: number;
  situations_closed: number;
  alerts_grouped: number;
  duplicates_suppressed: number;
  /** raw_alerts -> situations, as a fraction of raw alerts removed from the queue. 0 when nothing is stored. */
  queue_reduction: number;
  situations_with_council_review: number;
  situations_with_policy_decision: number;
  situations_with_workflow_run: number;
}

export async function getReliefMetrics(db: D1Database, tenantId: string | null): Promise<ReliefMetrics> {
  const [events, situations] = await Promise.all([listDashboardEvents(db, tenantId), listSituations(db, tenantId, { limit: 1000 })]);
  const rawAlerts = events.length;
  const grouped = situations.reduce((sum, s) => sum + Math.max(0, s.alert_ids.length - 1), 0);
  const duplicates = situations.reduce((sum, s) => sum + s.duplicate_alert_ids.length, 0);
  const byStatus = (status: string) => situations.filter((s) => s.status === status).length;
  return {
    raw_alerts: rawAlerts,
    situations: situations.length,
    situations_open: byStatus("open"),
    situations_acknowledged: byStatus("acknowledged"),
    situations_closed: byStatus("closed"),
    alerts_grouped: grouped,
    duplicates_suppressed: duplicates,
    queue_reduction: rawAlerts > 0 ? Math.round(((rawAlerts - situations.length) / rawAlerts) * 1000) / 1000 : 0,
    situations_with_council_review: situations.filter((s) => s.council_review_ids.length > 0).length,
    situations_with_policy_decision: situations.filter((s) => s.decision_audit_ids.length > 0).length,
    situations_with_workflow_run: situations.filter((s) => s.workflow_result_ids.length > 0).length,
  };
}

// ---- summary ----

export async function getSummary(db: D1Database, tenantId: string | null = "system"): Promise<DashboardSummary> {
  const events = await listDashboardEvents(db, tenantId);
  const workflows = await listWorkflowResults(db, tenantId);
  const severityCounts: Record<string, number> = {};
  for (const e of events) {
    const s = e.severity.toLowerCase();
    severityCounts[s] = (severityCounts[s] ?? 0) + 1;
  }
  return {
    total_events: events.length,
    active_threats: events.filter((e) => e.category.toLowerCase() === "threat" && e.status.toLowerCase() === "active").length,
    high_severity_alerts: (severityCounts.high ?? 0) + (severityCounts.critical ?? 0),
    open_incidents: events.filter((e) => ["incident", "case"].includes(e.category.toLowerCase()) && e.status.toLowerCase() !== "closed").length,
    assets_at_risk: events.filter((e) => e.category.toLowerCase() === "vulnerability").length,
    workflow_runs: workflows.length,
    workflow_failures: workflows.filter((w) => ["failed", "error"].includes(w.status.toLowerCase())).length,
  };
}

// ---- analyst verdicts (Bashir) ----

/** Record (or replace) the analyst's verdict on a situation. Latest wins: changing your mind is
 * normal, and Bashir should learn from the current call, not the first one. */
export async function recordVerdict(db: D1Database, input: Omit<SituationVerdict, "decided_at"> & { decided_at?: string }): Promise<SituationVerdict> {
  await ensureSchema(db);
  const row: SituationVerdict = { ...input, note: input.note ?? null, decided_by: input.decided_by ?? null, decided_at: input.decided_at ?? new Date().toISOString() };
  await db
    .prepare(
      "INSERT INTO situation_verdicts (tenant_id, situation_id, verdict, note, decided_by, decided_at) VALUES (?, ?, ?, ?, ?, ?) " +
        "ON CONFLICT(tenant_id, situation_id) DO UPDATE SET verdict = excluded.verdict, note = excluded.note, decided_by = excluded.decided_by, decided_at = excluded.decided_at"
    )
    .bind(row.tenant_id, row.situation_id, row.verdict, row.note, row.decided_by, row.decided_at)
    .run();
  return row;
}

export async function listVerdicts(db: D1Database, tenantId: string | null): Promise<Map<string, SituationVerdict>> {
  await ensureSchema(db);
  const { results } = tenantId === null
    ? await db.prepare("SELECT * FROM situation_verdicts").all<SituationVerdict>()
    : await db.prepare("SELECT * FROM situation_verdicts WHERE tenant_id = ?").bind(tenantId).all<SituationVerdict>();
  return new Map((results ?? []).map((r) => [r.situation_id, r]));
}

// ---- bulk feed writes ----

const BULK_CHUNK = 100;
const RANK_SQL = (col: string) => `(CASE lower(${col}) WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END)`;

/** The same merge rule as upsertIndicator (highest severity, max confidence, earliest first_seen,
 * latest last_seen), as one INSERT ... ON CONFLICT per row, sent to D1 in batches. Thousands of
 * rows per sync instead of a hundred, with no read before each write. */
const BULK_UPSERT_SQL = `INSERT INTO indicators
    (id, tenant_id, canonical_key, value, indicator_type, threat_level, confidence, source, feed_source, region, first_seen, last_seen, ingested_at)
   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
   ON CONFLICT(tenant_id, canonical_key) DO UPDATE SET
     threat_level = CASE WHEN ${RANK_SQL("indicators.threat_level")} > ${RANK_SQL("excluded.threat_level")} THEN indicators.threat_level ELSE excluded.threat_level END,
     confidence = MAX(indicators.confidence, excluded.confidence),
     feed_source = COALESCE(excluded.feed_source, indicators.feed_source),
     region = COALESCE(excluded.region, indicators.region),
     first_seen = CASE WHEN indicators.first_seen IS NULL THEN excluded.first_seen WHEN excluded.first_seen IS NULL THEN indicators.first_seen ELSE MIN(indicators.first_seen, excluded.first_seen) END,
     last_seen = CASE WHEN indicators.last_seen IS NULL THEN excluded.last_seen WHEN excluded.last_seen IS NULL THEN indicators.last_seen ELSE MAX(indicators.last_seen, excluded.last_seen) END,
     ingested_at = excluded.ingested_at
   -- Only write when something an analyst would see changed. last_seen counts at day granularity,
   -- so a feed that re-lists the same entry every six hours writes it at most once a day.
   WHERE ${RANK_SQL("excluded.threat_level")} > ${RANK_SQL("indicators.threat_level")}
      OR excluded.confidence > indicators.confidence
      OR (excluded.feed_source IS NOT NULL AND excluded.feed_source IS NOT indicators.feed_source)
      OR (excluded.region IS NOT NULL AND excluded.region IS NOT indicators.region)
      OR (excluded.first_seen IS NOT NULL AND (indicators.first_seen IS NULL OR excluded.first_seen < indicators.first_seen))
      OR (excluded.last_seen IS NOT NULL AND (indicators.last_seen IS NULL OR substr(excluded.last_seen, 1, 10) > substr(indicators.last_seen, 1, 10)))`;

export interface BulkUpsertResult {
  /** Distinct rows processed, excluding entries deferred by the budget. */
  rows: number;
  /** Rows D1 reports as written (inserts, real updates and their index entries). */
  written: number;
  /** True when the write budget ran out before every row was offered. */
  stopped: boolean;
}

export async function bulkUpsertIndicators(
  db: D1Database,
  indicators: Indicator[],
  opts: { tenantId?: string; budget?: { remaining: number } } = {}
): Promise<BulkUpsertResult> {
  await ensureSchema(db);
  const tenantId = opts.tenantId ?? "system";
  // One row per canonical key per call: a feed listing the same value twice must not make one
  // batch conflict with itself.
  const unique = new Map<string, Indicator>();
  for (const i of indicators) unique.set(canonicalKey(i), i);
  const rows = [...unique.entries()];
  const now = new Date().toISOString();
  let written = 0;
  for (let start = 0; start < rows.length; start += BULK_CHUNK) {
    // A chunk can write up to 3 rows per indicator (the row and its two index entries).
    if (opts.budget && opts.budget.remaining < BULK_CHUNK * 3) return { rows: start, written, stopped: true };
    const slice = rows.slice(start, start + BULK_CHUNK);
    const chunk = slice.map(([key, i]) =>
      db
        .prepare(BULK_UPSERT_SQL)
        .bind(i.id, tenantId, key, i.value, i.indicator_type, i.threat_level, i.confidence, i.source, i.feed_source, i.region, i.first_seen, i.last_seen, i.ingested_at ?? now)
    );
    let chunkWritten = 0;
    try {
      const results = (await db.batch(chunk)) as Array<{ meta?: { rows_written?: number; changes?: number } }>;
      for (const r of results ?? []) chunkWritten += Number(r?.meta?.rows_written ?? r?.meta?.changes ?? 0);
    } catch {
      // Without the unique index (or on an id collision) the batch fails as a whole; fall back to
      // the row-by-row merge so one bad row costs speed, not the sync.
      for (const [, i] of slice) {
        try {
          await upsertIndicator(db, i, tenantId);
          chunkWritten += 3;
        } catch {
          // skip the row; the feed's sync state still records the run
        }
      }
    }
    written += chunkWritten;
    if (opts.budget) opts.budget.remaining -= chunkWritten;
  }
  return { rows: rows.length, written, stopped: false };
}

// ---- feed write budget ----

export async function feedWritesToday(db: D1Database, day = new Date().toISOString().slice(0, 10)): Promise<number> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT rows_written FROM feed_write_budget WHERE day = ?").bind(day).first<{ rows_written: number }>();
  return Number(row?.rows_written ?? 0);
}

export async function addFeedWrites(db: D1Database, rows: number, day = new Date().toISOString().slice(0, 10)): Promise<void> {
  if (rows <= 0) return;
  await db
    .prepare("INSERT INTO feed_write_budget (day, rows_written) VALUES (?, ?) ON CONFLICT(day) DO UPDATE SET rows_written = rows_written + excluded.rows_written")
    .bind(day, rows)
    .run();
}

// ---- reputation lists ----

export interface IntelList {
  name: string;
  source: string;
  family: string | null;
  kind: "ip" | "cidr";
  threat_level: string;
  confidence: number;
  items: string[];
  updated_at: string;
}

export async function saveIntelList(db: D1Database, list: Omit<IntelList, "updated_at">): Promise<void> {
  await ensureSchema(db);
  const items = [...new Set(list.items)].sort();
  await db
    .prepare(
      "INSERT INTO intel_lists (name, source, family, kind, threat_level, confidence, items, item_count, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) " +
        "ON CONFLICT(name) DO UPDATE SET source = excluded.source, family = excluded.family, kind = excluded.kind, threat_level = excluded.threat_level, confidence = excluded.confidence, items = excluded.items, item_count = excluded.item_count, updated_at = excluded.updated_at"
    )
    .bind(list.name, list.source, list.family, list.kind, list.threat_level, list.confidence, JSON.stringify(items), items.length, new Date().toISOString())
    .run();
  listCache = null;
}

let listCache: { at: number; lists: Array<IntelList & { set: Set<string> }> } | null = null;

/** Every reputation list, parsed, cached per isolate for 15 minutes (a handful of row reads). */
export async function loadIntelLists(db: D1Database): Promise<Array<IntelList & { set: Set<string> }>> {
  if (listCache && Date.now() - listCache.at < 15 * 60_000) return listCache.lists;
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT * FROM intel_lists").all<Omit<IntelList, "items"> & { items: string }>();
  const lists = (results ?? []).map((r) => {
    let items: string[] = [];
    try {
      items = JSON.parse(r.items) as string[];
    } catch {
      items = [];
    }
    return { ...r, items, set: new Set(items) } as IntelList & { set: Set<string> };
  });
  listCache = { at: Date.now(), lists };
  return lists;
}

/** Drop shared rows a feed no longer lists. List feeds stamp every row with the sync time, so a
 * row older than the retention window has fallen off the list. */
export async function pruneFeedIndicators(db: D1Database, source: string, olderThanIso: string): Promise<number> {
  await ensureSchema(db);
  const result = await db
    .prepare("DELETE FROM indicators WHERE tenant_id = 'system' AND source = ? AND COALESCE(last_seen, ingested_at) < ?")
    .bind(source, olderThanIso)
    .run();
  return Number((result as { meta?: { changes?: number } }).meta?.changes ?? 0);
}

export async function countIndicators(db: D1Database, tenantId: string | null): Promise<number> {
  await ensureSchema(db);
  const row = tenantId === null
    ? await db.prepare("SELECT COUNT(*) AS n FROM indicators").first<{ n: number }>()
    : await db.prepare("SELECT COUNT(*) AS n FROM indicators WHERE tenant_id = ? OR tenant_id = 'system'").bind(tenantId).first<{ n: number }>();
  let listed = 0;
  try {
    listed = (await loadIntelLists(db)).reduce((n, l) => n + l.items.length, 0);
  } catch {
    // lists are optional; the row count still stands
  }
  return Number(row?.n ?? 0) + listed;
}

// ---- intel recall ----

export interface IntelHit {
  kind: string;
  value: string;
  indicator: Indicator;
}

/** Indicators matching a situation's IP, domain, URL and hash entities, visible to the tenant
 * (its own plus the shared feeds). One indexed query per entity, at most 5 hits each. */
export async function findIndicatorsForEntities(db: D1Database, tenantId: string, entities: SituationEntity[]): Promise<IntelHit[]> {
  await ensureSchema(db);
  const wanted = entities.filter((e) => INTEL_KINDS.has(e.kind)).slice(0, 12);
  const perEntity = await Promise.all(
    wanted.map(async (entity) => {
      const q = entityQuery(entity);
      if (!q) return [] as IntelHit[];
      const { results } = await db
        .prepare(`SELECT * FROM indicators /* intel */ WHERE (tenant_id = ? OR tenant_id = 'system') AND ${q.sql} ORDER BY confidence DESC LIMIT 5`)
        .bind(tenantId, ...q.binds)
        .all<IndicatorRow>();
      return (results ?? []).filter((r) => matchesEntity(entity, r.value)).map((r) => ({ kind: entity.kind, value: entity.value, indicator: toIndicator(r) }));
    })
  );
  const hits = perEntity.flat();
  // Reputation lists: exact IPs from the IP lists, and netblock membership from the CIDR lists.
  const ips = wanted.filter((e) => e.kind === "ip");
  if (ips.length) {
    let lists: Array<IntelList & { set: Set<string> }> = [];
    try {
      lists = await loadIntelLists(db);
    } catch {
      lists = [];
    }
    for (const e of ips) {
      for (const l of lists) {
        const hit = l.kind === "ip" ? (l.set.has(e.value) ? e.value : null) : (l.items.find((c) => ipInCidr(e.value, c)) ?? null);
        if (!hit) continue;
        hits.push({
          kind: e.kind,
          value: e.value,
          indicator: {
            id: `${l.name}:${hit}`, value: hit, indicator_type: l.kind, threat_level: l.threat_level, confidence: l.confidence,
            source: l.source, feed_source: l.family, region: null, first_seen: null, last_seen: l.updated_at, ingested_at: l.updated_at,
          },
        });
      }
    }
  }
  return hits;
}

/** Test seam: suites that use a fresh database need the next call to create the schema again. */
export function resetSchemaCacheForTests(): void {
  schemaReady = false;
  schemaInit = null;
  listCache = null;
}

// ---- sample situations ----

/** Live feed values for the sample alerts, so intel recall finds real matches. Newest first. */
export async function pickSampleIntel(db: D1Database): Promise<{ c2Ip: string | null; c2Domain: string | null; phishUrl: string | null }> {
  await ensureSchema(db);
  const one = async (type: string, sources: string[]) => {
    const row = await db
      .prepare(`SELECT value FROM indicators /* sample-pick */ WHERE tenant_id = 'system' AND indicator_type = ? AND source IN (${sources.map(() => "?").join(",")}) ORDER BY COALESCE(last_seen, ingested_at) DESC LIMIT 1`)
      .bind(type, ...sources)
      .first<{ value: string }>();
    return row?.value ?? null;
  };
  const [ipPort, domain, url] = await Promise.all([
    one("ip:port", ["Feodo Tracker", "ThreatFox"]),
    one("domain", ["ThreatFox"]),
    one("url", ["OpenPhish", "URLhaus"]),
  ]);
  return { c2Ip: ipPort ? ipPort.split(":")[0] : null, c2Domain: domain, phishUrl: url };
}

/** Remove a tenant's sample situations, their alerts and verdicts. Only rows the samples marked
 * as theirs: event ids starting "sample-" and situations listing the sample source. */
export async function deleteSamples(db: D1Database, tenantId: string, sampleSource: string, eventPrefix = `sample-${tenantId}-`): Promise<number> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT id FROM situations WHERE tenant_id = ? AND source_systems LIKE ?")
    .bind(tenantId, `%"${sampleSource}"%`)
    .all<{ id: string }>();
  const ids = (results ?? []).map((r) => r.id);
  for (let i = 0; i < ids.length; i += 50) {
    const chunk = ids.slice(i, i + 50);
    const marks = chunk.map(() => "?").join(",");
    await db.prepare(`DELETE FROM situation_verdicts WHERE tenant_id = ? AND situation_id IN (${marks})`).bind(tenantId, ...chunk).run();
    await db.prepare(`DELETE FROM situations WHERE tenant_id = ? AND id IN (${marks})`).bind(tenantId, ...chunk).run();
  }
  await db.prepare("DELETE FROM dashboard_events WHERE tenant_id = ? AND event_id LIKE ?").bind(tenantId, `${eventPrefix}%`).run();
  return ids.length;
}

/* ---------- SecOps lab runs (lab.ts) ---------- */

interface LabRunRow {
  id: string;
  tenant_id: string;
  scenario: string;
  speed: number;
  noise: number;
  started_at: string;
  emitted: number;
  total: number;
  status: LabRun["status"];
  intel: string;
}

function toLabRun(r: LabRunRow): LabRun {
  let intel: LabRun["intel"] = { c2Ip: null, c2Domain: null, phishUrl: null };
  try {
    intel = { ...intel, ...JSON.parse(r.intel) };
  } catch {
    // keep the fallbacks
  }
  return { id: r.id, tenant_id: r.tenant_id, scenario: r.scenario, speed: Number(r.speed), noise: !!r.noise, started_at: r.started_at, emitted: Number(r.emitted), total: Number(r.total), status: r.status, intel };
}

export async function createLabRun(db: D1Database, run: LabRun): Promise<LabRun> {
  await ensureSchema(db);
  await db
    .prepare("INSERT INTO lab_runs (id, tenant_id, scenario, speed, noise, started_at, emitted, total, status, intel, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(run.id, run.tenant_id, run.scenario, run.speed, run.noise ? 1 : 0, run.started_at, run.emitted, run.total, run.status, JSON.stringify(run.intel), run.started_at)
    .run();
  return run;
}

export async function listLabRuns(db: D1Database, tenantId: string, opts: { status?: LabRun["status"] } = {}): Promise<LabRun[]> {
  await ensureSchema(db);
  const { results } = opts.status
    ? await db.prepare("SELECT * FROM lab_runs WHERE tenant_id = ? AND status = ? ORDER BY started_at DESC").bind(tenantId, opts.status).all<LabRunRow>()
    : await db.prepare("SELECT * FROM lab_runs WHERE tenant_id = ? ORDER BY started_at DESC LIMIT 20").bind(tenantId).all<LabRunRow>();
  return (results ?? []).map(toLabRun);
}

/**
 * Moves a run's `emitted` from `from` to `to`, only if nobody else has. Two tabs polling the lab
 * at once both see the same due items; the one whose update lands owns them and ingests them, the
 * other ingests nothing. Returns whether this caller won.
 */
export async function claimLabItems(db: D1Database, runId: string, tenantId: string, from: number, to: number, status: LabRun["status"], now: Date): Promise<boolean> {
  await ensureSchema(db);
  const res = await db
    .prepare("UPDATE lab_runs SET emitted = ?, status = ?, updated_at = ? WHERE id = ? AND tenant_id = ? AND emitted = ? AND status = 'running'")
    .bind(to, status, now.toISOString(), runId, tenantId, from)
    .run();
  return Number(res.meta?.changes ?? 0) > 0;
}

export async function stopLabRun(db: D1Database, runId: string, tenantId: string, now: Date): Promise<boolean> {
  await ensureSchema(db);
  const res = await db.prepare("UPDATE lab_runs SET status = 'stopped', updated_at = ? WHERE id = ? AND tenant_id = ? AND status = 'running'").bind(now.toISOString(), runId, tenantId).run();
  return Number(res.meta?.changes ?? 0) > 0;
}

/** Removes every lab run, lab situation, verdict and alert in the tenant. */
export async function deleteLab(db: D1Database, tenantId: string, labSource: string): Promise<{ runs: number; situations: number }> {
  await ensureSchema(db);
  const situations = await deleteSamples(db, tenantId, labSource, `lab-${tenantId}-`);
  const res = await db.prepare("DELETE FROM lab_runs WHERE tenant_id = ?").bind(tenantId).run();
  return { runs: Number(res.meta?.changes ?? 0), situations };
}

/** Which situation each lab alert landed in, and the verdicts on those situations. */
export async function labSituationIndex(db: D1Database, tenantId: string, labSource: string): Promise<{ byAlert: Map<string, string>; verdicts: Map<string, { verdict: string; decided_at: string }> }> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT id, alert_ids FROM situations WHERE tenant_id = ? AND source_systems LIKE ?")
    .bind(tenantId, `%"${labSource}"%`)
    .all<{ id: string; alert_ids: string }>();
  const byAlert = new Map<string, string>();
  for (const r of results ?? []) {
    try {
      for (const a of JSON.parse(r.alert_ids) as string[]) byAlert.set(a, r.id);
    } catch {
      // a malformed row maps nothing
    }
  }
  const all = await listVerdicts(db, tenantId);
  const verdicts = new Map<string, { verdict: string; decided_at: string }>();
  for (const id of new Set(byAlert.values())) {
    const v = all.get(id);
    if (v) verdicts.set(id, { verdict: v.verdict, decided_at: v.decided_at });
  }
  return { byAlert, verdicts };
}
