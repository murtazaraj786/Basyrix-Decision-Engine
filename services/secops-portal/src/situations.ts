/**
 * Operational situations: the canonical MVP 1 record that turns many low-context alerts into one
 * evidence-backed thing an analyst works.
 *
 * This module is pure -- no D1, no fetch. It defines the `OperationalSituation` shape, validates
 * it, and decides deterministically whether an incoming alert (a `DashboardEvent`) belongs to an
 * existing situation or opens a new one. Persistence lives in store.ts; the HTTP surface in
 * index.ts. Keeping the correlation rules here means they can be unit-tested exhaustively and read
 * in one place, which matters because every grouping decision has to be *explainable* to the
 * analyst ("why is this alert in here?") -- the product promise is fewer situations, not hidden
 * alerts.
 *
 * Correlation is deliberately rule-based, not model-based. Grouping alerts is the step that
 * decides what an analyst never sees individually, so it has to be reproducible and auditable.
 * AI summarises and prioritises the situation afterwards (see the context packet in index.ts);
 * it does not decide the grouping.
 *
 * The situation's `id` doubles as its `correlation_id`. Every downstream call -- a Council
 * review, a policy decision or workflow run in services/secops-api, the workflow result that
 * comes back over the bridge -- carries this id, so the whole investigation can be joined on one
 * value across every service without a lookup table.
 */
import type { DashboardEvent } from "./store";

export type Severity = "low" | "medium" | "high" | "critical";
export type SituationStatus = "open" | "acknowledged" | "closed";
export type EntityKind = "user" | "host" | "ip" | "domain" | "url" | "hash" | "incident" | "finding" | "case";

export interface SituationEntity {
  kind: EntityKind;
  value: string;
}

export interface OperationalSituation {
  /** `sit-<uuid>`. Stable for the life of the investigation. */
  id: string;
  tenant_id: string;
  /** Always equal to `id`. Spelled out as its own field so a consumer looking for the standard
   * cross-service join key finds it under the standard name. */
  correlation_id: string;
  customer_id: string;
  title: string;
  category: string;
  severity: Severity;
  /** Highest confidence of any grouped alert. */
  confidence: number;
  status: SituationStatus;
  entities: SituationEntity[];
  source_systems: string[];
  /** Every alert folded into this situation, in arrival order, duplicates included. */
  alert_ids: string[];
  /** The subset of `alert_ids` that were exact repeats of an alert already here. Kept so the
   * relief metrics can say how much noise was removed, and the analyst can still see them. */
  duplicate_alert_ids: string[];
  indicator_ids: string[];
  workflow_result_ids: string[];
  council_review_ids: string[];
  /** Audit ids returned by services/secops-api for policy decisions and runs made from here. */
  decision_audit_ids: string[];
  case_id: string | null;
  /** One human-readable line per grouping decision, in order. The first is always why the
   * situation was opened; each later one says why an alert was folded in. */
  grouping_reasons: string[];
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
}

export const SEVERITIES: readonly Severity[] = ["low", "medium", "high", "critical"];
export const SITUATION_STATUSES: readonly SituationStatus[] = ["open", "acknowledged", "closed"];
const SEVERITY_RANK: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 };

/** Unknown severities rank lowest rather than being rejected: an upstream system's own label is
 * evidence too, and a situation should still open for it. `validateSituation` is the strict one. */
export function normalizeSeverity(value: unknown): Severity {
  const s = String(value ?? "").trim().toLowerCase();
  return (SEVERITIES as readonly string[]).includes(s) ? (s as Severity) : "low";
}

export function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

/**
 * Which `linked_records` keys mean which entity. Upstream systems disagree on naming (Sentinel
 * says `UserPrincipalName`, Defender says `AccountUpn`, Torq passes through whatever the playbook
 * author typed), so this is a tolerant map rather than a schema. Matching is on the lower-cased
 * key with `_`, `-`, `.` and spaces removed, so `user_principal_name`, `UserPrincipalName` and
 * `user-principal-name` all land on `user`.
 */
const ENTITY_KEYS: Record<string, EntityKind> = {
  user: "user",
  username: "user",
  userprincipalname: "user",
  upn: "user",
  account: "user",
  accountupn: "user",
  accountname: "user",
  userid: "user",
  principal: "user",
  host: "host",
  hostname: "host",
  device: "host",
  devicename: "host",
  computer: "host",
  computername: "host",
  machine: "host",
  ip: "ip",
  ipaddress: "ip",
  srcip: "ip",
  sourceip: "ip",
  dstip: "ip",
  destinationip: "ip",
  clientip: "ip",
  remoteip: "ip",
  domain: "domain",
  fqdn: "domain",
  url: "url",
  hash: "hash",
  filehash: "hash",
  sha256: "hash",
  sha1: "hash",
  md5: "hash",
  incidentid: "incident",
  incident: "incident",
  findingid: "finding",
  finding: "finding",
  caseid: "case",
  case: "case",
  ticketid: "case",
};

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[\s_.-]/g, "");
}

function normalizeEntityValue(kind: EntityKind, value: string): string {
  const trimmed = value.trim();
  // Case matters for nothing in this list: UPNs, hostnames, hashes and URLs are all compared
  // case-insensitively by the systems that emit them, and two spellings of one account must group.
  return kind === "url" ? trimmed : trimmed.toLowerCase();
}

/** The entities an alert names, deduplicated, in a stable order. Values that aren't strings or
 * numbers are ignored: a nested object under `user` is a shape this can't interpret, and guessing
 * would produce an entity nobody typed. */
export function extractEntities(linkedRecords: Record<string, unknown> | null | undefined): SituationEntity[] {
  const out: SituationEntity[] = [];
  const seen = new Set<string>();
  for (const [key, raw] of Object.entries(linkedRecords ?? {})) {
    const kind = ENTITY_KEYS[normalizeKey(key)];
    if (!kind) continue;
    const values = Array.isArray(raw) ? raw : [raw];
    for (const v of values) {
      if (typeof v !== "string" && typeof v !== "number") continue;
      const value = normalizeEntityValue(kind, String(v));
      if (!value) continue;
      const token = `${kind}|${value}`;
      if (seen.has(token)) continue;
      seen.add(token);
      out.push({ kind, value });
    }
  }
  return out;
}

function entityToken(e: SituationEntity): string {
  return `${e.kind}|${e.value}`;
}

function sameSet(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  const set = new Set(a);
  return b.every((x) => set.has(x));
}

function normalizedTitle(title: string): string {
  return title.trim().toLowerCase().replace(/\s+/g, " ");
}

function normalizedSources(sources: string[] | undefined): string[] {
  return [...new Set((sources ?? []).map((s) => s.trim().toLowerCase()).filter(Boolean))].sort();
}

export interface CorrelationOptions {
  /** How far back a situation stays a grouping candidate, measured from its `last_seen`. An
   * alert that arrives later than this after the situation's last activity opens a new one --
   * the same user tripping the same rule a week apart is two investigations, not one. */
  windowHours: number;
  /** Injected so tests are deterministic. */
  now?: Date;
}

export const DEFAULT_CORRELATION_WINDOW_HOURS = 24;

export type CorrelationMatch =
  | { kind: "duplicate"; situation: OperationalSituation; reason: string }
  | { kind: "related"; situation: OperationalSituation; reason: string }
  | { kind: "new"; reason: string };

/**
 * Decide where an alert belongs.
 *
 * Rules, in priority order, evaluated only against candidates in the same tenant and customer that
 * are not closed and whose `last_seen` is inside the window:
 *
 *  1. Duplicate -- same normalised title, same set of source systems and the same entities as an
 *     alert already grouped. This is the noise the product promises to remove; the alert is kept
 *     in `alert_ids` *and* recorded in `duplicate_alert_ids`.
 *  2. Related -- shares at least one entity (a user, host, IP, hash, incident, finding or case)
 *     with the situation. Category is deliberately not a grouping key on its own: two unrelated
 *     "threat" alerts must not merge just because both are threats.
 *  3. Otherwise the alert opens a new situation.
 *
 * Where several candidates match, the most recently active wins, so a long-running situation
 * absorbs its follow-ups rather than spawning a sibling.
 */
export function matchSituation(
  event: DashboardEvent,
  candidates: OperationalSituation[],
  tenantId: string,
  opts: CorrelationOptions = { windowHours: DEFAULT_CORRELATION_WINDOW_HOURS }
): CorrelationMatch {
  const now = opts.now ?? new Date();
  const cutoff = new Date(now.getTime() - opts.windowHours * 3_600_000).toISOString();
  const eventEntities = extractEntities(event.linked_records).map(entityToken);
  const eventTitle = normalizedTitle(event.title);
  const eventSources = normalizedSources(event.source_systems);

  const eligible = candidates
    // Belt and braces: the store already scopes candidates to the tenant, but a grouping decision
    // that could ever bridge tenants is the one mistake this module must be incapable of.
    .filter((s) => s.tenant_id === tenantId && s.customer_id === event.customer_id)
    .filter((s) => s.status !== "closed" && s.last_seen >= cutoff)
    .sort((a, b) => b.last_seen.localeCompare(a.last_seen));

  for (const situation of eligible) {
    const situationEntities = situation.entities.map(entityToken);
    if (
      normalizedTitle(situation.title) === eventTitle &&
      sameSet(normalizedSources(situation.source_systems), eventSources) &&
      sameSet(situationEntities, eventEntities)
    ) {
      return {
        kind: "duplicate",
        situation,
        reason: `duplicate of ${situation.alert_ids[0]}: identical title, sources and entities within ${opts.windowHours}h`,
      };
    }
  }

  for (const situation of eligible) {
    const shared = situation.entities.filter((e) => eventEntities.includes(entityToken(e)));
    if (shared.length > 0) {
      const described = shared.map((e) => `${e.kind} '${e.value}'`).join(", ");
      return {
        kind: "related",
        situation,
        reason: `shares ${described} with ${situation.alert_ids.length} earlier alert${situation.alert_ids.length === 1 ? "" : "s"} within ${opts.windowHours}h`,
      };
    }
  }

  return {
    kind: "new",
    reason:
      eventEntities.length > 0
        ? `no open situation shares ${extractEntities(event.linked_records).map((e) => `${e.kind} '${e.value}'`).join(", ")} within ${opts.windowHours}h`
        : `alert names no entities to correlate on; opened as its own situation`,
  };
}

export function newSituation(event: DashboardEvent, tenantId: string, reason: string, now: Date = new Date(), id = `sit-${crypto.randomUUID()}`): OperationalSituation {
  const ts = now.toISOString();
  return {
    id,
    tenant_id: tenantId,
    correlation_id: id,
    customer_id: event.customer_id,
    title: event.title,
    category: event.category,
    severity: normalizeSeverity(event.severity),
    confidence: clampConfidence(event.confidence),
    status: "open",
    entities: extractEntities(event.linked_records),
    source_systems: [...new Set(event.source_systems ?? [])],
    alert_ids: [event.event_id],
    duplicate_alert_ids: [],
    indicator_ids: [],
    workflow_result_ids: [],
    council_review_ids: [],
    decision_audit_ids: [],
    case_id: null,
    grouping_reasons: [`opened by ${event.event_id}: ${reason}`],
    first_seen: event.timestamp,
    last_seen: event.timestamp,
    created_at: ts,
    updated_at: ts,
  };
}

/**
 * Fold an alert into a situation. Severity and confidence only ever ratchet up -- a later
 * low-severity duplicate must not soften a critical situation -- and the title stays as the
 * opening alert's so the queue row doesn't rename itself under the analyst. Returns a new object;
 * the input is not mutated.
 */
export function foldAlert(situation: OperationalSituation, event: DashboardEvent, match: Exclude<CorrelationMatch, { kind: "new" }>, now: Date = new Date()): OperationalSituation {
  if (situation.alert_ids.includes(event.event_id)) return situation; // re-ingest of a known alert
  const entities = [...situation.entities];
  const seen = new Set(entities.map(entityToken));
  for (const e of extractEntities(event.linked_records)) {
    if (!seen.has(entityToken(e))) {
      seen.add(entityToken(e));
      entities.push(e);
    }
  }
  return {
    ...situation,
    severity: maxSeverity(situation.severity, normalizeSeverity(event.severity)),
    confidence: Math.max(situation.confidence, clampConfidence(event.confidence)),
    entities,
    source_systems: [...new Set([...situation.source_systems, ...(event.source_systems ?? [])])],
    alert_ids: [...situation.alert_ids, event.event_id],
    duplicate_alert_ids: match.kind === "duplicate" ? [...situation.duplicate_alert_ids, event.event_id] : situation.duplicate_alert_ids,
    grouping_reasons: [...situation.grouping_reasons, `${match.kind === "duplicate" ? "suppressed" : "grouped"} ${event.event_id}: ${match.reason}`],
    first_seen: event.timestamp < situation.first_seen ? event.timestamp : situation.first_seen,
    last_seen: event.timestamp > situation.last_seen ? event.timestamp : situation.last_seen,
    updated_at: now.toISOString(),
  };
}

function clampConfidence(value: unknown): number {
  const n = typeof value === "number" && Number.isFinite(value) ? value : 0;
  return Math.min(1, Math.max(0, n));
}

/** Legal status moves. Closed can be reopened (an analyst was wrong, or the attacker came back)
 * but it goes back to `open`, not straight to `acknowledged` -- someone has to pick it up again. */
const STATUS_TRANSITIONS: Record<SituationStatus, readonly SituationStatus[]> = {
  open: ["acknowledged", "closed"],
  acknowledged: ["closed", "open"],
  closed: ["open"],
};

export function canTransition(from: SituationStatus, to: SituationStatus): boolean {
  return STATUS_TRANSITIONS[from]?.includes(to) ?? false;
}

/**
 * Strict validation of the canonical record. Used at the storage boundary and on anything that
 * arrives from outside this Worker. Returns the list of problems; empty means valid.
 */
export function validateSituation(value: unknown): string[] {
  const errors: string[] = [];
  if (typeof value !== "object" || value === null || Array.isArray(value)) return ["situation must be an object"];
  const s = value as Record<string, unknown>;
  const nonEmpty = (field: string) => {
    if (typeof s[field] !== "string" || (s[field] as string).trim() === "") errors.push(`${field} must be a non-empty string`);
  };
  for (const f of ["id", "tenant_id", "correlation_id", "customer_id", "title", "category", "first_seen", "last_seen", "created_at", "updated_at"]) nonEmpty(f);
  if (typeof s.id === "string" && typeof s.correlation_id === "string" && s.id !== s.correlation_id) errors.push("correlation_id must equal id");
  if (!(SEVERITIES as readonly unknown[]).includes(s.severity)) errors.push(`severity must be one of ${SEVERITIES.join("|")}`);
  if (!(SITUATION_STATUSES as readonly unknown[]).includes(s.status)) errors.push(`status must be one of ${SITUATION_STATUSES.join("|")}`);
  if (typeof s.confidence !== "number" || !Number.isFinite(s.confidence) || s.confidence < 0 || s.confidence > 1) errors.push("confidence must be a number between 0 and 1");
  const stringArray = (field: string) => {
    const v = s[field];
    if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) errors.push(`${field} must be an array of strings`);
  };
  for (const f of ["source_systems", "alert_ids", "duplicate_alert_ids", "indicator_ids", "workflow_result_ids", "council_review_ids", "decision_audit_ids", "grouping_reasons"]) stringArray(f);
  if (Array.isArray(s.alert_ids) && s.alert_ids.length === 0) errors.push("alert_ids must contain at least one alert");
  if (Array.isArray(s.alert_ids) && Array.isArray(s.duplicate_alert_ids)) {
    const all = new Set(s.alert_ids as unknown[]);
    if ((s.duplicate_alert_ids as unknown[]).some((d) => !all.has(d))) errors.push("duplicate_alert_ids must be a subset of alert_ids");
  }
  if (!Array.isArray(s.entities)) errors.push("entities must be an array");
  else {
    for (const e of s.entities as unknown[]) {
      const rec = e as Record<string, unknown> | null;
      if (!rec || typeof rec !== "object" || !(Object.values(ENTITY_KEYS) as string[]).includes(String(rec.kind)) || typeof rec.value !== "string" || rec.value === "") {
        errors.push("each entity needs a known kind and a non-empty string value");
        break;
      }
    }
  }
  if (s.case_id !== null && typeof s.case_id !== "string") errors.push("case_id must be a string or null");
  return errors;
}
