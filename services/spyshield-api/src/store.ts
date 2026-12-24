/**
 * Scans, enrolled fleet devices, retro-hunt alerts, and rate-limit counters.
 *
 * Privacy posture, enforced here rather than promised in a policy:
 * - Only the minimized artifacts a scan submitted are stored (see types.ts Artifacts) -- never
 *   raw logs, messages or media. They are kept so retro-hunt can re-check old scans when a new
 *   campaign is published, and are dropped after ARTIFACT_RETENTION_DAYS; the verdict stays.
 * - Location is country-level only (Cloudflare's request.cf.country), used solely for the
 *   aggregate God's Eye view. No IP address is stored; rate limiting keys on a salted hash.
 * - A user can delete any scan of theirs outright.
 */
import { FAMILY_SCHEMA } from "./family-schema";
import type { Artifacts, DetectionResult, Device, Platform, ScanSubmission, Verdict } from "./types";

export const ARTIFACT_RETENTION_DAYS = 180;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, subject TEXT NOT NULL, platform TEXT NOT NULL, source TEXT NOT NULL,
    device_json TEXT NOT NULL, artifacts_json TEXT, result_json TEXT NOT NULL, verdict TEXT NOT NULL, score INTEGER NOT NULL,
    families_json TEXT NOT NULL DEFAULT '[]', country TEXT, enrollment_id TEXT, created_at TEXT NOT NULL, retro_at TEXT)`,
  "CREATE INDEX IF NOT EXISTS scans_tenant_created ON scans (tenant_id, created_at)",
  "CREATE INDEX IF NOT EXISTS scans_subject_created ON scans (subject, created_at)",
  `CREATE TABLE IF NOT EXISTS enrollments (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, label TEXT NOT NULL, code_hash TEXT NOT NULL UNIQUE,
    webhook_url TEXT, webhook_secret TEXT, forward_secops INTEGER NOT NULL DEFAULT 1,
    created_by TEXT NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT)`,
  `CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, subject TEXT NOT NULL, scan_id TEXT NOT NULL, title TEXT NOT NULL,
    verdict TEXT NOT NULL, created_at TEXT NOT NULL, read_at TEXT)`,
  `CREATE TRIGGER IF NOT EXISTS scans_delete_alerts AFTER DELETE ON scans BEGIN DELETE FROM alerts WHERE scan_id = OLD.id AND tenant_id = OLD.tenant_id AND subject = OLD.subject; END`,
  `CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, window_start TEXT NOT NULL, count INTEGER NOT NULL)`,
  // Last delivery per enrollment and destination. A new table rather than new columns on
  // enrollments: both Shield Workers share this database, and CREATE IF NOT EXISTS is safe to run
  // from either, in any order, while older code that does not know the table keeps working.
  `CREATE TABLE IF NOT EXISTS enrollment_deliveries (
    enrollment_id TEXT NOT NULL, destination TEXT NOT NULL, ok INTEGER NOT NULL, status INTEGER, detail TEXT NOT NULL,
    kind TEXT NOT NULL, at TEXT NOT NULL, last_ok_at TEXT, fail_streak INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (enrollment_id, destination))`,
  ...FAMILY_SCHEMA,
];

let ready = new WeakSet<object>();
export async function ensureSchema(db: D1Database): Promise<void> {
  if (ready.has(db)) return;
  for (const s of SCHEMA) await db.prepare(s).run();
  ready.add(db);
}
/** Test hook. */
export function resetSchemaCache(): void {
  ready = new WeakSet();
}

export interface ScanRecord {
  id: string;
  tenant_id: string;
  subject: string;
  platform: Platform;
  source: ScanSubmission["source"];
  device: Device;
  result: DetectionResult;
  verdict: Verdict;
  score: number;
  families: string[];
  country: string | null;
  enrollment_id: string | null;
  created_at: string;
  retro_at: string | null;
}

interface ScanRow {
  id: string;
  tenant_id: string;
  subject: string;
  platform: Platform;
  source: ScanSubmission["source"];
  device_json: string;
  artifacts_json: string | null;
  result_json: string;
  verdict: Verdict;
  score: number;
  families_json: string;
  country: string | null;
  enrollment_id: string | null;
  created_at: string;
  retro_at: string | null;
}

function toRecord(r: ScanRow): ScanRecord {
  return {
    id: r.id,
    tenant_id: r.tenant_id,
    subject: r.subject,
    platform: r.platform,
    source: r.source,
    device: JSON.parse(r.device_json),
    result: JSON.parse(r.result_json),
    verdict: r.verdict,
    score: r.score,
    families: JSON.parse(r.families_json || "[]"),
    country: r.country,
    enrollment_id: r.enrollment_id,
    created_at: r.created_at,
    retro_at: r.retro_at,
  };
}

export function familiesOf(result: DetectionResult): string[] {
  return [...new Set(result.findings.filter((f) => f.kind === "ioc" && f.family).map((f) => f.family!))];
}

export async function saveScan(
  db: D1Database,
  input: { tenant_id: string; subject: string; submission: ScanSubmission; result: DetectionResult; country: string | null; enrollment_id: string | null }
): Promise<ScanRecord> {
  await ensureSchema(db);
  const id = `scan_${crypto.randomUUID()}`;
  const created_at = new Date().toISOString();
  const families = familiesOf(input.result);
  await db
    .prepare(
      `INSERT INTO scans (id, tenant_id, subject, platform, source, device_json, artifacts_json, result_json, verdict, score, families_json, country, enrollment_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      id,
      input.tenant_id,
      input.subject,
      input.submission.platform,
      input.submission.source,
      JSON.stringify(input.submission.device ?? {}),
      JSON.stringify(input.submission.artifacts),
      JSON.stringify(input.result),
      input.result.verdict,
      input.result.score,
      JSON.stringify(families),
      input.country,
      input.enrollment_id,
      created_at
    )
    .run();
  return {
    id,
    tenant_id: input.tenant_id,
    subject: input.subject,
    platform: input.submission.platform,
    source: input.submission.source,
    device: input.submission.device ?? {},
    result: input.result,
    verdict: input.result.verdict,
    score: input.result.score,
    families,
    country: input.country,
    enrollment_id: input.enrollment_id,
    created_at,
    retro_at: null,
  };
}

/** Who may see which scans: a consumer sees their own; an enterprise tenant sees its whole fleet
 * (its users' scans plus enrolled devices); a platform admin (tenant null) sees everything. */
export interface Scope {
  tenant_id: string | null;
  subject: string | null;
}

function scopeClause(scope: Scope): { sql: string; binds: string[] } {
  const parts: string[] = [];
  const binds: string[] = [];
  if (scope.tenant_id !== null) (parts.push("tenant_id = ?"), binds.push(scope.tenant_id));
  if (scope.subject !== null) (parts.push("subject = ?"), binds.push(scope.subject));
  return { sql: parts.length ? `WHERE ${parts.join(" AND ")}` : "", binds };
}

export async function listScans(db: D1Database, scope: Scope, limit: number): Promise<ScanRecord[]> {
  await ensureSchema(db);
  const { sql, binds } = scopeClause(scope);
  const { results } = await db.prepare(`SELECT * FROM scans ${sql} ORDER BY created_at DESC LIMIT ?`).bind(...binds, limit).all<ScanRow>();
  return (results ?? []).map(toRecord);
}

export async function getScan(db: D1Database, id: string, scope: Scope): Promise<ScanRecord | null> {
  await ensureSchema(db);
  const { sql, binds } = scopeClause(scope);
  const row = await db.prepare(`SELECT * FROM scans ${sql ? `${sql} AND` : "WHERE"} id = ?`).bind(...binds, id).first<ScanRow>();
  return row ? toRecord(row) : null;
}

/** One SQLite statement validates every selected ID and deletes only the caller's
 * non-enrolled personal scans. The shared trigger removes their associated alerts atomically. */
export async function deleteOwnedScans(db: D1Database, tenant: string, subject: string, ids: string[] | null): Promise<number> {
  await ensureSchema(db);
  const owned = "tenant_id = ? AND subject = ? AND enrollment_id IS NULL";
  const stmt = ids === null
    ? db.prepare(`DELETE FROM scans WHERE ${owned}`).bind(tenant, subject)
    : db.prepare(`DELETE FROM scans WHERE ${owned} AND id IN (SELECT value FROM json_each(?))
      AND (SELECT COUNT(*) FROM scans WHERE ${owned} AND id IN (SELECT value FROM json_each(?))) = ?`)
      .bind(tenant, subject, JSON.stringify(ids), tenant, subject, JSON.stringify(ids), ids.length);
  const res = await stmt.run();
  if (ids === null) {
    // Clean up legacy orphan alerts without removing alerts attached to any newer scan.
    await db.prepare("DELETE FROM alerts WHERE tenant_id = ? AND subject = ? AND NOT EXISTS (SELECT 1 FROM scans WHERE scans.id = alerts.scan_id AND scans.tenant_id = alerts.tenant_id AND scans.subject = alerts.subject)").bind(tenant, subject).run();
  }
  return Number(res.meta?.changes ?? 0);
}

/** Scans still holding artifacts, oldest-checked first -- the retro-hunt work queue. */
export async function scansForRetrohunt(db: D1Database, limit: number): Promise<(ScanRecord & { artifacts: Artifacts })[]> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT * FROM scans WHERE artifacts_json IS NOT NULL ORDER BY COALESCE(retro_at, created_at) ASC LIMIT ?")
    .bind(limit)
    .all<ScanRow>();
  return (results ?? []).map((r) => ({ ...toRecord(r), artifacts: JSON.parse(r.artifacts_json!) }));
}

export async function updateScanResult(db: D1Database, id: string, result: DetectionResult): Promise<void> {
  await db
    .prepare("UPDATE scans SET result_json = ?, verdict = ?, score = ?, families_json = ?, retro_at = ? WHERE id = ?")
    .bind(JSON.stringify(result), result.verdict, result.score, JSON.stringify(familiesOf(result)), new Date().toISOString(), id)
    .run();
}

export async function markRetroChecked(db: D1Database, id: string): Promise<void> {
  await db.prepare("UPDATE scans SET retro_at = ? WHERE id = ?").bind(new Date().toISOString(), id).run();
}

export async function expireArtifacts(db: D1Database, now = Date.now()): Promise<void> {
  await ensureSchema(db);
  const cutoff = new Date(now - ARTIFACT_RETENTION_DAYS * 86_400_000).toISOString();
  await db.prepare("UPDATE scans SET artifacts_json = NULL WHERE created_at < ? AND artifacts_json IS NOT NULL").bind(cutoff).run();
}

/** Everything Basyrix Shield holds about one person: their scans, alerts and rate-limit counter.
 * Scoped to the subject, never the tenant, so a business user deleting their account doesn't
 * take the company's enrolled-fleet scans with them. */
export async function deleteSubjectData(db: D1Database, subject: string): Promise<{ scans: number; alerts: number }> {
  await ensureSchema(db);
  const changes = (r: unknown) => Number((r as { meta?: { changes?: number } }).meta?.changes ?? 0);
  const alerts = changes(await db.prepare("DELETE FROM alerts WHERE subject = ?").bind(subject).run());
  const scans = changes(await db.prepare("DELETE FROM scans WHERE subject = ?").bind(subject).run());
  await db.prepare("DELETE FROM rate_limits WHERE key = ?").bind(`scan:${subject}`).run();
  return { scans, alerts };
}

// ---- alerts -------------------------------------------------------------------------------------

export async function addAlert(db: D1Database, a: { tenant_id: string; subject: string; scan_id: string; title: string; verdict: Verdict }) {
  await ensureSchema(db);
  const row = { id: `alert_${crypto.randomUUID()}`, created_at: new Date().toISOString(), read_at: null as string | null, ...a };
  await db
    .prepare("INSERT INTO alerts (id, tenant_id, subject, scan_id, title, verdict, created_at) SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM scans WHERE id = ? AND tenant_id = ? AND subject = ?)")
    .bind(row.id, row.tenant_id, row.subject, row.scan_id, row.title, row.verdict, row.created_at, row.scan_id, row.tenant_id, row.subject)
    .run();
  return row;
}

export async function listAlerts(db: D1Database, scope: Scope) {
  await ensureSchema(db);
  const { sql, binds } = scopeClause(scope);
  const { results } = await db.prepare(`SELECT * FROM alerts ${sql} ORDER BY created_at DESC LIMIT 100`).bind(...binds).all();
  return results ?? [];
}

export async function markAlertRead(db: D1Database, id: string, scope: Scope): Promise<boolean> {
  await ensureSchema(db);
  const { sql, binds } = scopeClause(scope);
  const res = await db.prepare(`UPDATE alerts SET read_at = ? ${sql ? `${sql} AND` : "WHERE"} id = ?`).bind(new Date().toISOString(), ...binds, id).run();
  return Number((res as { meta?: { changes?: number } }).meta?.changes ?? 0) > 0;
}

// ---- enrollments (enterprise fleet devices) ------------------------------------------------------

export interface Enrollment {
  id: string;
  tenant_id: string;
  label: string;
  webhook_url: string | null;
  forward_secops: boolean;
  created_by: string;
  created_at: string;
  revoked_at: string | null;
}

interface EnrollmentRow extends Omit<Enrollment, "forward_secops"> {
  forward_secops: number;
  code_hash: string;
  webhook_secret: string | null;
}

export async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomToken(bytes = 24): string {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const publicEnrollment = (r: EnrollmentRow): Enrollment => ({
  id: r.id,
  tenant_id: r.tenant_id,
  label: r.label,
  webhook_url: r.webhook_url,
  forward_secops: Boolean(r.forward_secops),
  created_by: r.created_by,
  created_at: r.created_at,
  revoked_at: r.revoked_at,
});

/** Returns the enrollment code and webhook secret exactly once; only hashes/ciphertext-free
 * secrets are kept (the webhook secret must be stored to sign, the code need not be). */
export async function createEnrollment(
  db: D1Database,
  input: { tenant_id: string; label: string; webhook_url: string | null; forward_secops: boolean; created_by: string }
): Promise<Enrollment & { code: string; webhook_secret: string | null }> {
  await ensureSchema(db);
  const code = `ss_enr_${randomToken()}`;
  const webhook_secret = input.webhook_url ? `ss_whs_${randomToken()}` : null;
  const row: EnrollmentRow = {
    id: `enr_${crypto.randomUUID()}`,
    tenant_id: input.tenant_id,
    label: input.label,
    code_hash: await sha256Hex(code),
    webhook_url: input.webhook_url,
    webhook_secret,
    forward_secops: input.forward_secops ? 1 : 0,
    created_by: input.created_by,
    created_at: new Date().toISOString(),
    revoked_at: null,
  };
  await db
    .prepare(
      "INSERT INTO enrollments (id, tenant_id, label, code_hash, webhook_url, webhook_secret, forward_secops, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )
    .bind(row.id, row.tenant_id, row.label, row.code_hash, row.webhook_url, row.webhook_secret, row.forward_secops, row.created_by, row.created_at)
    .run();
  return { ...publicEnrollment(row), code, webhook_secret };
}

export async function enrollmentByCode(db: D1Database, code: string): Promise<(Enrollment & { webhook_secret: string | null }) | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM enrollments WHERE code_hash = ? AND revoked_at IS NULL").bind(await sha256Hex(code)).first<EnrollmentRow>();
  return row ? { ...publicEnrollment(row), webhook_secret: row.webhook_secret } : null;
}

export async function enrollmentById(db: D1Database, id: string): Promise<(Enrollment & { webhook_secret: string | null }) | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM enrollments WHERE id = ?").bind(id).first<EnrollmentRow>();
  return row ? { ...publicEnrollment(row), webhook_secret: row.webhook_secret } : null;
}

export type DeliveryDestination = "secops" | "webhook";
export interface DeliveryState {
  ok: boolean;
  status: number | null;
  detail: string;
  /** What triggered the last attempt. */
  kind: "scan" | "retrohunt" | "test";
  at: string;
  last_ok_at: string | null;
  /** Consecutive failed attempts; 0 after a success. */
  fail_streak: number;
}

export async function listEnrollments(db: D1Database, tenantId: string | null): Promise<(Enrollment & { delivery: Partial<Record<DeliveryDestination, DeliveryState>> })[]> {
  await ensureSchema(db);
  const { results } = tenantId === null
    ? await db.prepare("SELECT * FROM enrollments ORDER BY created_at DESC").all<EnrollmentRow>()
    : await db.prepare("SELECT * FROM enrollments WHERE tenant_id = ? ORDER BY created_at DESC").bind(tenantId).all<EnrollmentRow>();
  const { results: dels } = tenantId === null
    ? await db.prepare("SELECT * FROM enrollment_deliveries").all<DeliveryRow>()
    : await db.prepare("SELECT d.* FROM enrollment_deliveries d JOIN enrollments e ON e.id = d.enrollment_id WHERE e.tenant_id = ?").bind(tenantId).all<DeliveryRow>();
  const by = new Map<string, Partial<Record<DeliveryDestination, DeliveryState>>>();
  for (const d of dels ?? []) {
    const m = by.get(d.enrollment_id) ?? {};
    m[d.destination] = { ok: Boolean(d.ok), status: d.status, detail: d.detail, kind: d.kind, at: d.at, last_ok_at: d.last_ok_at, fail_streak: d.fail_streak };
    by.set(d.enrollment_id, m);
  }
  return (results ?? []).map((r) => ({ ...publicEnrollment(r), delivery: by.get(r.id) ?? {} }));
}

interface DeliveryRow extends Omit<DeliveryState, "ok"> { enrollment_id: string; destination: DeliveryDestination; ok: number }

/** Records the latest attempt for one enrollment and destination; keeps the last success time and
 * a run of consecutive failures so the UI can say "failing since". */
export async function recordDelivery(
  db: D1Database,
  enrollmentId: string,
  destination: DeliveryDestination,
  d: { ok: boolean; status: number | null; detail: string },
  kind: DeliveryState["kind"],
  now = new Date().toISOString(),
): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare(
      `INSERT INTO enrollment_deliveries (enrollment_id, destination, ok, status, detail, kind, at, last_ok_at, fail_streak)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, CASE WHEN ?3 = 1 THEN ?7 END, CASE WHEN ?3 = 1 THEN 0 ELSE 1 END)
       ON CONFLICT(enrollment_id, destination) DO UPDATE SET
         ok = excluded.ok, status = excluded.status, detail = excluded.detail, kind = excluded.kind, at = excluded.at,
         last_ok_at = CASE WHEN excluded.ok = 1 THEN excluded.at ELSE enrollment_deliveries.last_ok_at END,
         fail_streak = CASE WHEN excluded.ok = 1 THEN 0 ELSE enrollment_deliveries.fail_streak + 1 END`
    )
    .bind(enrollmentId, destination, d.ok ? 1 : 0, d.status, d.detail.slice(0, 200), kind, now)
    .run();
}

export async function revokeEnrollment(db: D1Database, id: string, tenantId: string | null): Promise<boolean> {
  await ensureSchema(db);
  const res = tenantId === null
    ? await db.prepare("UPDATE enrollments SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").bind(new Date().toISOString(), id).run()
    : await db.prepare("UPDATE enrollments SET revoked_at = ? WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL").bind(new Date().toISOString(), id, tenantId).run();
  return Number((res as { meta?: { changes?: number } }).meta?.changes ?? 0) > 0;
}

// ---- rate limiting -------------------------------------------------------------------------------

/** Fixed-window counter. Returns false once `max` is exceeded within `windowSeconds`. */
export async function allow(db: D1Database, key: string, max: number, windowSeconds: number, now = Date.now()): Promise<boolean> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT window_start, count FROM rate_limits WHERE key = ?").bind(key).first<{ window_start: string; count: number }>();
  if (!row || Date.parse(row.window_start) + windowSeconds * 1000 <= now) {
    await db
      .prepare("INSERT INTO rate_limits (key, window_start, count) VALUES (?, ?, 1) ON CONFLICT(key) DO UPDATE SET window_start = excluded.window_start, count = 1")
      .bind(key, new Date(now).toISOString())
      .run();
    return true;
  }
  if (row.count >= max) return false;
  await db.prepare("UPDATE rate_limits SET count = count + 1 WHERE key = ?").bind(key).run();
  return true;
}
