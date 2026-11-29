/**
 * Minimal in-memory stand-in for the Workers D1 binding -- covers only the query shapes
 * store.ts actually issues, across its four tables (workflow_results, dashboard_events,
 * indicators, feed_sync_state). Not a general SQL engine.
 */
export interface WorkflowResultRow {
  id: string;
  tenant_id: string;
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

export interface DashboardEventRow {
  event_id: string;
  tenant_id: string;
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

export interface IndicatorRow {
  id: string;
  tenant_id: string;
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

export interface GeoCacheRow {
  ip: string;
  lat: number;
  lng: number;
  country: string | null;
  city: string | null;
  provider: string;
  fetched_at: string;
}

export interface FeedSyncStateRow {
  feed: string;
  last_synced_at: string | null;
  fetched: number;
  last_error: string | null;
}

export interface CouncilReviewRow {
  id: string;
  tenant_id: string;
  indicator_id: string;
  subject_kind: string;
  query: string;
  synthesis: string | null;
  verdict: string | null;
  consensus_score: number | null;
  verification_score: number | null;
  session_id: string | null;
  created_at: string;
  raw_json: string;
}

export interface SituationRow {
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

/** Parses the placeholders inside `col IN (?,?,…)` so the id list can be sliced off the binds. */
function inListSize(sql: string, column: string): number {
  const match = new RegExp(`${column} IN \\(([^)]*)\\)`, "i").exec(sql);
  return (match?.[1] ?? "").split(",").filter((s) => s.trim() === "?").length;
}

class FakeStatement {
  constructor(
    private readonly db: FakeD1,
    private readonly sql: string,
    private readonly binds: unknown[] = []
  ) {}

  bind(...values: unknown[]): FakeStatement {
    return new FakeStatement(this.db, this.sql, values);
  }

  async run(): Promise<{ success: true }> {
    const sql = this.sql.trim();
    if (/^(CREATE TABLE|ALTER TABLE|CREATE INDEX)/i.test(sql)) return { success: true };

    if (/^INSERT INTO workflow_results/i.test(sql)) {
      const [id, tenant_id, workflow_name, source_event_id, status, started_at, completed_at, decisions, actions_taken, errors, ticket_id, dashboard_event_id] =
        this.binds as [string, string, string, string | null, string, string, string | null, string, string, string, string | null, string | null];
      const row: WorkflowResultRow = { id, tenant_id, workflow_name, source_event_id, status, started_at, completed_at, decisions, actions_taken, errors, ticket_id, dashboard_event_id };
      const idx = this.db.workflowResults.findIndex((r) => r.id === id);
      if (idx >= 0) this.db.workflowResults[idx] = row;
      else this.db.workflowResults.push(row);
      return { success: true };
    }

    if (/^INSERT INTO dashboard_events/i.test(sql)) {
      const [event_id, tenant_id, ts, customer_id, category, title, severity, confidence, source_systems, status, summary, linked_records] =
        this.binds as [string, string, string, string, string, string, string, number, string, string, string, string];
      const row: DashboardEventRow = { event_id, tenant_id, ts, customer_id, category, title, severity, confidence, source_systems, status, summary, linked_records };
      const idx = this.db.dashboardEvents.findIndex((r) => r.event_id === event_id);
      if (idx >= 0) this.db.dashboardEvents[idx] = row;
      else this.db.dashboardEvents.push(row);
      return { success: true };
    }

    if (/^UPDATE indicators SET/i.test(sql)) {
      const [threat_level, confidence, feed_source, region, first_seen, last_seen, ingested_at, canonical_key, tenant_id] =
        this.binds as [string, number, string | null, string | null, string | null, string | null, string, string, string];
      const row = this.db.indicators.find((r) => r.canonical_key === canonical_key && r.tenant_id === tenant_id);
      if (row) Object.assign(row, { threat_level, confidence, feed_source, region, first_seen, last_seen, ingested_at });
      return { success: true };
    }

    if (/^INSERT INTO indicators/i.test(sql)) {
      const [id, tenant_id, canonical_key, value, indicator_type, threat_level, confidence, source, feed_source, region, first_seen, last_seen, ingested_at] =
        this.binds as [string, string, string, string, string, string, number, string, string | null, string | null, string | null, string | null, string | null];
      this.db.indicators.push({ id, tenant_id, canonical_key, value, indicator_type, threat_level, confidence, source, feed_source, region, first_seen, last_seen, ingested_at });
      return { success: true };
    }

    if (/^INSERT INTO geo_cache/i.test(sql)) {
      const [ip, lat, lng, country, city, provider, fetched_at] = this.binds as [string, number, number, string | null, string | null, string, string];
      const idx = this.db.geoCache.findIndex((r) => r.ip === ip);
      const row: GeoCacheRow = { ip, lat, lng, country, city, provider, fetched_at };
      // The real statement is an upsert (ON CONFLICT DO UPDATE), so replace rather than duplicate.
      if (idx >= 0) this.db.geoCache[idx] = row;
      else this.db.geoCache.push(row);
      return { success: true };
    }

    if (/^INSERT INTO feed_sync_state/i.test(sql)) {
      const [feed, last_synced_at, fetched, last_error] = this.binds as [string, string | null, number, string | null];
      const idx = this.db.feedSyncState.findIndex((r) => r.feed === feed);
      const row: FeedSyncStateRow = { feed, last_synced_at, fetched, last_error };
      if (idx >= 0) this.db.feedSyncState[idx] = row;
      else this.db.feedSyncState.push(row);
      return { success: true };
    }

    // Positional, so it MUST track the column list in store.ts's INSERT exactly. Appending a
    // column there without updating here mis-assigns every field after it -- silently, with the
    // suite still green. If you add one, add it here in the same position.
    if (/^INSERT INTO council_reviews/i.test(sql)) {
      const [id, tenant_id, indicator_id, subject_kind, query, synthesis, verdict, consensus_score, verification_score, session_id, created_at, raw_json] =
        this.binds as [string, string, string, string, string, string | null, string | null, number | null, number | null, string | null, string, string];
      this.db.councilReviews.push({ id, tenant_id, indicator_id, subject_kind, query, synthesis, verdict, consensus_score, verification_score, session_id, created_at, raw_json });
      return { success: true };
    }

    if (/^INSERT INTO council_spend/i.test(sql)) {
      const [tenant_id, day] = this.binds as [string, string];
      const existing = this.db.councilSpend.find((r) => r.tenant_id === tenant_id && r.day === day);
      if (existing) existing.deliberations += 1;
      else this.db.councilSpend.push({ tenant_id, day, deliberations: 1 });
      return { success: true };
    }

    if (/^INSERT INTO feed_write_budget/i.test(sql)) {
      const [day, n] = this.binds as [string, number];
      this.db.feedWrites.set(day, (this.db.feedWrites.get(day) ?? 0) + n);
      return { success: true };
    }
    if (/^INSERT INTO intel_lists/i.test(sql)) {
      const [name, source, family, kind, threat_level, confidence, items, item_count, updated_at] = this.binds as [string, string, string | null, string, string, number, string, number, string];
      this.db.intelLists.set(name, { name, source, family, kind, threat_level, confidence, items, item_count, updated_at });
      return { success: true };
    }
    if (/^INSERT INTO situation_verdicts/i.test(sql)) {
      const [tenant_id, situation_id, verdict, note, decided_by, decided_at] = this.binds as [string, string, string, string | null, string | null, string];
      const row = { tenant_id, situation_id, verdict, note, decided_by, decided_at };
      const idx = this.db.verdicts.findIndex((r) => r.tenant_id === tenant_id && r.situation_id === situation_id);
      if (idx < 0) this.db.verdicts.push(row);
      else this.db.verdicts[idx] = row;
      return { success: true };
    }

    // Positional like council_reviews above: must track store.ts's column order exactly.
    if (/^INSERT INTO situations/i.test(sql)) {
      const [
        id, tenant_id, customer_id, title, category, severity, confidence, status, entities, source_systems,
        alert_ids, duplicate_alert_ids, indicator_ids, workflow_result_ids, council_review_ids, decision_audit_ids,
        case_id, grouping_reasons, first_seen, last_seen, created_at, updated_at,
      ] = this.binds as [string, string, string, string, string, string, number, string, string, string, string, string, string, string, string, string, string | null, string, string, string, string, string];
      const row: SituationRow = { id, tenant_id, customer_id, title, category, severity, confidence, status, entities, source_systems, alert_ids, duplicate_alert_ids, indicator_ids, workflow_result_ids, council_review_ids, decision_audit_ids, case_id, grouping_reasons, first_seen, last_seen, created_at, updated_at };
      const idx = this.db.situations.findIndex((r) => r.id === id);
      if (idx < 0) this.db.situations.push(row);
      // The real statement's UPDATE branch is guarded by `WHERE situations.tenant_id = excluded.tenant_id`:
      // a colliding id from another tenant is a no-op, never an overwrite.
      else if (this.db.situations[idx].tenant_id === tenant_id) this.db.situations[idx] = { ...row, created_at: this.db.situations[idx].created_at };
      return { success: true };
    }

    throw new Error(`FakeD1: unsupported statement for .run(): ${sql}`);
  }

  async first<T = Record<string, unknown>>(): Promise<T | null> {
    const sql = this.sql.trim();
    if (/^SELECT deliberations FROM council_spend WHERE tenant_id = \? AND day = \?/i.test(sql)) {
      const [tenant_id, day] = this.binds as [string, string];
      const row = this.db.councilSpend.find((r) => r.tenant_id === tenant_id && r.day === day);
      return (row ? { deliberations: row.deliberations } : null) as T | null;
    }
    if (/^SELECT id FROM workflow_results WHERE id = \?/i.test(sql)) {
      const row = this.db.workflowResults.find((r) => r.id === this.binds[0] && (!sql.includes("tenant_id = ?") || r.tenant_id === this.binds[1]));
      return (row ? { id: row.id } : null) as T | null;
    }
    if (/^SELECT \* FROM workflow_results WHERE id = \?/i.test(sql)) {
      return (this.db.workflowResults.find((r) => r.id === this.binds[0]) as unknown as T) ?? null;
    }
    if (/^SELECT event_id FROM dashboard_events WHERE event_id = \?/i.test(sql)) {
      const row = this.db.dashboardEvents.find((r) => r.event_id === this.binds[0] && (!sql.includes("tenant_id = ?") || r.tenant_id === this.binds[1]));
      return (row ? { event_id: row.event_id } : null) as T | null;
    }
    if (/^SELECT \* FROM indicators WHERE canonical_key = \?/i.test(sql)) {
      const wantedTenant = sql.includes("tenant_id = ?") ? this.binds[1] : undefined;
      return (
        (this.db.indicators.find(
          (r) => r.canonical_key === this.binds[0] && (wantedTenant === undefined || r.tenant_id === wantedTenant)
        ) as unknown as T) ?? null
      );
    }
    if (/^SELECT rows_written FROM feed_write_budget/i.test(sql)) {
      const n = this.db.feedWrites.get(this.binds[0] as string);
      return (n === undefined ? null : { rows_written: n }) as unknown as T;
    }
    if (/^SELECT COUNT\(\*\) AS n FROM indicators/i.test(sql)) {
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[0] : null;
      return { n: this.db.indicators.filter((r) => tenantId === null || r.tenant_id === tenantId || r.tenant_id === "system").length } as unknown as T;
    }
    if (/^SELECT id FROM indicators WHERE id = \?/i.test(sql)) {
      const row = this.db.indicators.find((r) => r.id === this.binds[0]);
      return (row ? { id: row.id } : null) as T | null;
    }
    if (/^SELECT \* FROM indicators WHERE id = \?/i.test(sql)) {
      return (this.db.indicators.find((r) => r.id === this.binds[0]) as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM geo_cache WHERE ip = \?/i.test(sql)) {
      return (this.db.geoCache.find((r) => r.ip === this.binds[0]) as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM situations WHERE id = \?/i.test(sql)) {
      const row = this.db.situations.find((r) => r.id === this.binds[0] && (!sql.includes("tenant_id = ?") || r.tenant_id === this.binds[1]));
      return (row as unknown as T) ?? null;
    }
    throw new Error(`FakeD1: unsupported statement for .first(): ${sql}`);
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
    const sql = this.sql.trim();

    // The by-id lookups come before the generic table scans below, whose prefixes they share.
    // No lab runs in the fake: the lab is tested on real SQLite (test/lab.test.ts).
    if (/^SELECT \* FROM lab_runs/i.test(sql)) return { results: [] };
    if (/^SELECT \* FROM dashboard_events WHERE event_id IN \(/i.test(sql)) {
      const n = inListSize(sql, "event_id");
      const ids = this.binds.slice(0, n);
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[n] : null;
      const results = this.db.dashboardEvents
        .filter((r) => ids.includes(r.event_id) && (tenantId === null || r.tenant_id === tenantId))
        .sort((a, b) => b.ts.localeCompare(a.ts));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM workflow_results WHERE id IN \(/i.test(sql)) {
      const n = inListSize(sql, "id");
      const ids = this.binds.slice(0, n);
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[n] : null;
      const results = this.db.workflowResults
        .filter((r) => ids.includes(r.id) && (tenantId === null || r.tenant_id === tenantId))
        .sort((a, b) => b.started_at.localeCompare(a.started_at));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM indicators WHERE id IN \(/i.test(sql)) {
      const n = inListSize(sql, "id");
      const ids = this.binds.slice(0, n);
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[n] : null;
      const results = this.db.indicators.filter((r) => ids.includes(r.id) && (tenantId === null || r.tenant_id === tenantId || r.tenant_id === "system"));
      return { results: results as unknown as T[] };
    }
    // listCorrelationCandidates
    if (/^SELECT \* FROM situations WHERE tenant_id = \? AND customer_id = \? AND status != 'closed' AND last_seen >= \?/i.test(sql)) {
      const [tenantId, customerId, since] = this.binds as [string, string, string];
      const results = this.db.situations
        .filter((r) => r.tenant_id === tenantId && r.customer_id === customerId && r.status !== "closed" && r.last_seen >= since)
        .sort((a, b) => b.last_seen.localeCompare(a.last_seen));
      return { results: results as unknown as T[] };
    }
    // listSituations: [WHERE tenant_id = ?] [AND status = ?] ORDER BY last_seen DESC LIMIT n
    if (/^SELECT \* FROM situations/i.test(sql)) {
      let bindIndex = 0;
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[bindIndex++] : null;
      const status = sql.includes("status = ?") ? this.binds[bindIndex++] : null;
      const limit = Number(/LIMIT (\d+)/i.exec(sql)?.[1] ?? 1000);
      const results = [...this.db.situations]
        .filter((r) => (tenantId === null || r.tenant_id === tenantId) && (status === null || r.status === status))
        .sort((a, b) => b.last_seen.localeCompare(a.last_seen))
        .slice(0, limit);
      return { results: results as unknown as T[] };
    }

    if (/^SELECT \* FROM workflow_results/i.test(sql)) {
      const results = [...this.db.workflowResults]
        .filter((r) => !sql.includes("tenant_id = ?") || r.tenant_id === this.binds[0])
        .sort((a, b) => b.started_at.localeCompare(a.started_at));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM dashboard_events/i.test(sql)) {
      const results = [...this.db.dashboardEvents]
        .filter((r) => !sql.includes("tenant_id = ?") || r.tenant_id === this.binds[0])
        .sort((a, b) => b.ts.localeCompare(a.ts));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM indicators/i.test(sql)) {
      let rows = [...this.db.indicators];
      let bindIndex = 0;
      // Must come first -- listIndicators() pushes the tenant clause before source/recency, so
      // its placeholder occupies bind 0 whenever it's present. Test the two-tenant form BEFORE the
      // system-only form: "(tenant_id = ? OR tenant_id = 'system')" also contains the substring
      // "tenant_id = 'system'", so checking the shorter pattern first would swallow both cases and
      // silently narrow every tenant-scoped read to shared rows only.
      if (sql.includes("(tenant_id = ? OR tenant_id = 'system')")) {
        const wanted = this.binds[bindIndex++];
        rows = rows.filter((r) => r.tenant_id === wanted || r.tenant_id === "system");
      } else if (sql.includes("tenant_id = 'system'")) {
        rows = rows.filter((r) => r.tenant_id === "system");
      }
      if (sql.includes("LOWER(source) = LOWER(?)")) {
        const wanted = String(this.binds[bindIndex++]).toLowerCase();
        rows = rows.filter((r) => r.source.toLowerCase() === wanted);
      }
      if (sql.includes("COALESCE(last_seen, first_seen, ingested_at) >=")) {
        const cutoff = String(this.binds[bindIndex++]);
        rows = rows.filter((r) => {
          const ref = r.last_seen ?? r.first_seen ?? r.ingested_at;
          return !ref || ref >= cutoff;
        });
      }
      rows.sort((a, b) => (b.last_seen ?? b.ingested_at ?? "").localeCompare(a.last_seen ?? a.ingested_at ?? ""));
      return { results: rows as unknown as T[] };
    }
    if (/^SELECT \* FROM feed_sync_state ORDER BY feed/i.test(sql)) {
      const results = [...this.db.feedSyncState].sort((a, b) => a.feed.localeCompare(b.feed));
      return { results: results as unknown as T[] };
    }
    // listLatestCouncilReviews: WHERE indicator_id IN (?,?,…) AND (subject_kind = ? OR subject_kind IS NULL) [AND tenant_id = ?]
    if (/^SELECT \* FROM council_reviews WHERE indicator_id IN \(/i.test(sql)) {
      const idCount = (sql.match(/indicator_id IN \(([^)]*)\)/i)?.[1] ?? "").split(",").filter((s) => s.trim() === "?").length;
      const ids = this.binds.slice(0, idCount);
      const subjectKind = this.binds[idCount];
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[idCount + 1] : null;
      const results = this.db.councilReviews
        .filter((r) => ids.includes(r.indicator_id))
        .filter((r) => (r.subject_kind ?? "indicator") === subjectKind)
        .filter((r) => tenantId === null || r.tenant_id === tenantId)
        .sort((a, b) => b.created_at.localeCompare(a.created_at));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM council_reviews WHERE indicator_id = \?(?: AND tenant_id = \?)?(?: AND subject_kind IS NOT 'bashir')? ORDER BY created_at DESC/i.test(sql)) {
      let bindIndex = 0;
      const wanted = this.binds[bindIndex++];
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[bindIndex++] : null;
      const results = this.db.councilReviews
        .filter((r) => r.indicator_id === wanted && (tenantId === null || r.tenant_id === tenantId))
        .filter((r) => !sql.includes("IS NOT 'bashir'") || r.subject_kind !== "bashir")
        .sort((a, b) => b.created_at.localeCompare(a.created_at));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM council_reviews WHERE (?:tenant_id = \? AND )?subject_kind IS NOT 'bashir' ORDER BY created_at DESC/i.test(sql)) {
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[0] : null;
      const results = [...this.db.councilReviews]
        .filter((r) => r.subject_kind !== "bashir")
        .filter((r) => tenantId === null || r.tenant_id === tenantId)
        .sort((a, b) => b.created_at.localeCompare(a.created_at));
      return { results: results as unknown as T[] };
    }

    if (/^SELECT \* FROM intel_lists/i.test(sql)) {
      return { results: [...this.db.intelLists.values()] as unknown as T[] };
    }
    if (/^SELECT \* FROM situation_verdicts/i.test(sql)) {
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[0] : null;
      return { results: this.db.verdicts.filter((r) => tenantId === null || r.tenant_id === tenantId) as unknown as T[] };
    }

    throw new Error(`FakeD1: unsupported statement for .all(): ${sql}`);
  }
}

export class FakeD1 {
  workflowResults: WorkflowResultRow[] = [];
  dashboardEvents: DashboardEventRow[] = [];
  indicators: IndicatorRow[] = [];
  feedSyncState: FeedSyncStateRow[] = [];
  geoCache: GeoCacheRow[] = [];
  councilReviews: CouncilReviewRow[] = [];
  councilSpend: Array<{ tenant_id: string; day: string; deliberations: number }> = [];
  situations: SituationRow[] = [];
  feedWrites = new Map<string, number>();
  intelLists = new Map<string, Record<string, unknown>>();
  verdicts: Array<{ tenant_id: string; situation_id: string; verdict: string; note: string | null; decided_by: string | null; decided_at: string }> = [];

  prepare(sql: string): FakeStatement {
    return new FakeStatement(this, sql);
  }
}
