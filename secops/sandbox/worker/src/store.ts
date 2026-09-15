/**
 * Persistence for the sandbox Worker. Five tables:
 *
 *   submissions      the triage queue -- one row per artefact, the open-shaped record kept as JSON
 *                    (the Express app treated it as a bag the routes grew freely; mirroring every
 *                    field as a column would just be a second schema to keep in step) with the
 *                    handful of columns the list/filter paths need pulled out alongside it.
 *   browser_results  normalised summary per Browser Run capture, keyed by engine_job_id.
 *   evidence         small binary evidence (screenshots) as base64 text -- never the sample.
 *   browser_budget   per-UTC-day ledger of browser seconds used and captures in flight. This is
 *                    what keeps Browser Run inside the plan's included allowance: see
 *                    reserveBrowserSlot.
 *   sandbox_jobs     the poll queue for the self-hosted CAPE box (see engines/cape.ts).
 */
export class StoreError extends Error {}

// ---- submissions ----

export interface SubmissionRecord {
  id: string;
  tenant_id: string;
  sampleName: string;
  source: string;
  sha256: string;
  notes: string;
  /** The SecOps case this artefact came from, if the dashboard's Sandbox tab supplied one. */
  source_case_id: string | null;
  artifact_type: string;
  url: string;
  sensitive: boolean;
  requested_engine: string;
  fileName: string | null;
  fileMimeType: string | null;
  fileSizeBytes: number | null;
  status: string;
  riskScore: number | null;
  iocs: unknown[];
  intelligence: unknown;
  mainPlatform: { published: boolean; target: string; caseUrl: string };
  selected_engine: string | null;
  routing_reason: string | null;
  fallback_used: boolean | null;
  blocked_reason: string | null;
  engine_job_id: string | null;
  engine_status: string | null;
  verdict: string | null;
  confidence: number | null;
  normalized_summary: unknown;
  evidence_refs: unknown[];
  analysis_result: unknown;
  parent_id?: string | null;
  createdUtc: string;
  updatedUtc: string;
}

// ---- jobs ----

export type JobStatus = "pending" | "leased" | "completed" | "failed" | "cancelled";

export interface JobPayload {
  artifact_type: string;
  url: string | null;
  sha256: string | null;
  sampleName: string | null;
  fileName: string | null;
  fileMimeType: string | null;
  fileSizeBytes: number | null;
}

export interface SandboxJob {
  id: string;
  tenant_id: string;
  submission_id: string | null;
  engine: string;
  status: JobStatus;
  payload: JobPayload;
  result: Record<string, unknown> | null;
  leased_by: string | null;
  lease_expires_at: string | null;
  attempts: number;
  created_at: string;
  updated_at: string;
}

// ---- evidence / browser results ----

export interface EvidenceRow {
  id: string;
  tenant_id: string;
  engine_job_id: string;
  submission_id: string | null;
  evidence_type: string;
  file_name: string;
  content_type: string;
  body_b64: string;
  created_at: string;
}

export interface BrowserBudget {
  day: string;
  seconds_used: number;
  captures: number;
  inflight: number;
  daily_budget_seconds: number;
  remaining_seconds: number;
  max_inflight: number;
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS submissions (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', status TEXT NOT NULL,
    selected_engine TEXT, parent_id TEXT, created_utc TEXT NOT NULL, updated_utc TEXT NOT NULL,
    record TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_submissions_tenant_created ON submissions(tenant_id, created_utc DESC)`,
  `CREATE TABLE IF NOT EXISTS browser_results (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', submission_id TEXT,
    summary_json TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', engine_job_id TEXT NOT NULL,
    submission_id TEXT, evidence_type TEXT NOT NULL, file_name TEXT NOT NULL,
    content_type TEXT NOT NULL, body_b64 TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_evidence_job ON evidence(engine_job_id)`,
  `CREATE TABLE IF NOT EXISTS browser_budget (
    day TEXT PRIMARY KEY, seconds_used REAL NOT NULL DEFAULT 0, captures INTEGER NOT NULL DEFAULT 0,
    inflight INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sandbox_jobs (
    id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL DEFAULT 'system', submission_id TEXT,
    engine TEXT NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL, result TEXT,
    leased_by TEXT, lease_expires_at TEXT, attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_jobs_status_created ON sandbox_jobs(status, created_at)`,
];

let schemaReady = false;
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  for (const stmt of SCHEMA) await db.prepare(stmt).run();
  schemaReady = true;
}

/** Test hook: the schema flag is module-level, so a fresh FakeD1 per test needs it re-armed. */
export function _resetSchemaForTests(): void {
  schemaReady = false;
}

export function utcDay(now = new Date()): string {
  return now.toISOString().slice(0, 10);
}

// ---- submissions ----

interface SubmissionRow {
  id: string;
  record: string;
}

export async function upsertSubmission(db: D1Database, rec: SubmissionRecord): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare(
      `INSERT INTO submissions (id, tenant_id, status, selected_engine, parent_id, created_utc, updated_utc, record)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET status = excluded.status, selected_engine = excluded.selected_engine,
         parent_id = excluded.parent_id, updated_utc = excluded.updated_utc, record = excluded.record`
    )
    .bind(rec.id, rec.tenant_id, rec.status, rec.selected_engine, rec.parent_id ?? null, rec.createdUtc, rec.updatedUtc, JSON.stringify(rec))
    .run();
}

/** tenantId null = cross-tenant reader (platform operator); otherwise scoped to that tenant. */
export async function getSubmission(db: D1Database, id: string, tenantId: string | null): Promise<SubmissionRecord | null> {
  await ensureSchema(db);
  const row = tenantId === null
    ? await db.prepare("SELECT id, record FROM submissions WHERE id = ?").bind(id).first<SubmissionRow>()
    : await db.prepare("SELECT id, record FROM submissions WHERE id = ? AND tenant_id = ?").bind(id, tenantId).first<SubmissionRow>();
  return row ? (JSON.parse(row.record) as SubmissionRecord) : null;
}

export async function listSubmissions(db: D1Database, tenantId: string | null): Promise<SubmissionRecord[]> {
  await ensureSchema(db);
  const { results } = tenantId === null
    ? await db.prepare("SELECT id, record FROM submissions ORDER BY created_utc DESC").all<SubmissionRow>()
    : await db.prepare("SELECT id, record FROM submissions WHERE tenant_id = ? ORDER BY created_utc DESC").bind(tenantId).all<SubmissionRow>();
  return results.map((r) => JSON.parse(r.record) as SubmissionRecord);
}

export async function listChildSubmissions(db: D1Database, parentId: string): Promise<SubmissionRecord[]> {
  await ensureSchema(db);
  const { results } = await db.prepare("SELECT id, record FROM submissions WHERE parent_id = ? ORDER BY created_utc DESC").bind(parentId).all<SubmissionRow>();
  return results.map((r) => JSON.parse(r.record) as SubmissionRecord);
}

export async function deleteSubmission(db: D1Database, id: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("DELETE FROM submissions WHERE id = ?").bind(id).run();
}

// ---- browser budget ----

interface BudgetRow {
  day: string;
  seconds_used: number;
  captures: number;
  inflight: number;
}

async function readBudgetRow(db: D1Database, day: string): Promise<BudgetRow> {
  const now = new Date().toISOString();
  await db.prepare("INSERT INTO browser_budget (day, seconds_used, captures, inflight, updated_at) VALUES (?, 0, 0, 0, ?) ON CONFLICT(day) DO NOTHING").bind(day, now).run();
  const row = await db.prepare("SELECT day, seconds_used, captures, inflight FROM browser_budget WHERE day = ?").bind(day).first<BudgetRow>();
  return row ?? { day, seconds_used: 0, captures: 0, inflight: 0 };
}

export type SlotReservation = { ok: true } | { ok: false; reason: "browser_budget_exhausted" | "browser_concurrency_limit" };

/**
 * The cost guard in front of every Browser Run launch. A capture is only admitted when (a) fewer
 * than maxInflight are already running and (b) today's used seconds plus a full-timeout reservation
 * for every in-flight capture *including this one* still fits under the daily budget. Charging the
 * reservation up-front (rather than the eventual actual duration) means two captures racing on the
 * last few seconds of budget can't both squeeze through.
 *
 * The increment is an optimistic UPDATE guarded on the inflight value just read; a lost race
 * (changes = 0) is reported as the concurrency limit rather than retried, so a burst of parallel
 * submissions degrades to "try again" instead of over-admitting.
 */
export async function reserveBrowserSlot(
  db: D1Database,
  day: string,
  limits: { dailyBudgetSeconds: number; maxInflight: number; captureTimeoutMs: number }
): Promise<SlotReservation> {
  await ensureSchema(db);
  const row = await readBudgetRow(db, day);
  if (row.inflight >= limits.maxInflight) return { ok: false, reason: "browser_concurrency_limit" };
  const reservationSeconds = limits.captureTimeoutMs / 1000;
  if (row.seconds_used + (row.inflight + 1) * reservationSeconds > limits.dailyBudgetSeconds) {
    return { ok: false, reason: "browser_budget_exhausted" };
  }
  const res = await db
    .prepare("UPDATE browser_budget SET inflight = inflight + 1, updated_at = ? WHERE day = ? AND inflight = ?")
    .bind(new Date().toISOString(), day, row.inflight)
    .run();
  if (!res.meta || res.meta.changes === 0) return { ok: false, reason: "browser_concurrency_limit" };
  return { ok: true };
}

export async function releaseBrowserSlot(db: D1Database, day: string, secondsUsed: number): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare("UPDATE browser_budget SET inflight = MAX(inflight - 1, 0), seconds_used = seconds_used + ?, captures = captures + 1, updated_at = ? WHERE day = ?")
    .bind(Math.max(0, secondsUsed), new Date().toISOString(), day)
    .run();
}

export async function getBrowserBudget(db: D1Database, day: string, limits: { dailyBudgetSeconds: number; maxInflight: number }): Promise<BrowserBudget> {
  await ensureSchema(db);
  const row = await readBudgetRow(db, day);
  return {
    day,
    seconds_used: row.seconds_used,
    captures: row.captures,
    inflight: row.inflight,
    daily_budget_seconds: limits.dailyBudgetSeconds,
    remaining_seconds: Math.max(0, limits.dailyBudgetSeconds - row.seconds_used),
    max_inflight: limits.maxInflight,
  };
}

/** A capture whose invocation died mid-flight never released its slot. Any ledger row not touched
 * in `staleBefore` can't have a live capture behind it (captures are bounded by the timeout), so
 * its inflight count is a leak, not a fact -- zero it. Runs from the cron. */
export async function resetStaleInflight(db: D1Database, staleBefore: string): Promise<number> {
  await ensureSchema(db);
  const res = await db.prepare("UPDATE browser_budget SET inflight = 0, updated_at = ? WHERE inflight > 0 AND updated_at < ?").bind(new Date().toISOString(), staleBefore).run();
  return res.meta?.changes ?? 0;
}

// ---- browser results + evidence ----

export async function saveBrowserResult(db: D1Database, input: { id: string; tenant_id: string; submission_id: string | null; summary: Record<string, unknown> }): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare("INSERT INTO browser_results (id, tenant_id, submission_id, summary_json, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET summary_json = excluded.summary_json")
    .bind(input.id, input.tenant_id, input.submission_id, JSON.stringify(input.summary), new Date().toISOString())
    .run();
}

export async function getBrowserResult(db: D1Database, id: string): Promise<Record<string, unknown> | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT summary_json FROM browser_results WHERE id = ?").bind(id).first<{ summary_json: string }>();
  return row ? (JSON.parse(row.summary_json) as Record<string, unknown>) : null;
}

export async function deleteBrowserResult(db: D1Database, id: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("DELETE FROM browser_results WHERE id = ?").bind(id).run();
}

export async function saveEvidence(db: D1Database, row: EvidenceRow): Promise<void> {
  await ensureSchema(db);
  await db
    .prepare("INSERT INTO evidence (id, tenant_id, engine_job_id, submission_id, evidence_type, file_name, content_type, body_b64, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(row.id, row.tenant_id, row.engine_job_id, row.submission_id, row.evidence_type, row.file_name, row.content_type, row.body_b64, row.created_at)
    .run();
}

export type EvidenceMeta = Omit<EvidenceRow, "body_b64">;

export async function listEvidence(db: D1Database, engineJobId: string): Promise<EvidenceMeta[]> {
  await ensureSchema(db);
  const { results } = await db
    .prepare("SELECT id, tenant_id, engine_job_id, submission_id, evidence_type, file_name, content_type, created_at FROM evidence WHERE engine_job_id = ? ORDER BY created_at")
    .bind(engineJobId)
    .all<EvidenceMeta>();
  return results;
}

export async function getEvidence(db: D1Database, id: string): Promise<EvidenceRow | null> {
  await ensureSchema(db);
  return db.prepare("SELECT * FROM evidence WHERE id = ?").bind(id).first<EvidenceRow>();
}

export async function deleteEvidenceForJob(db: D1Database, engineJobId: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("DELETE FROM evidence WHERE engine_job_id = ?").bind(engineJobId).run();
}

// ---- jobs (CAPE poll queue) ----

interface JobRow extends Omit<SandboxJob, "payload" | "result"> {
  payload: string;
  result: string | null;
}

function toJob(row: JobRow): SandboxJob {
  return { ...row, payload: JSON.parse(row.payload) as JobPayload, result: row.result ? (JSON.parse(row.result) as Record<string, unknown>) : null };
}

export async function createJob(db: D1Database, input: { id: string; tenant_id: string; submission_id: string | null; engine: string; payload: JobPayload }): Promise<void> {
  await ensureSchema(db);
  const now = new Date().toISOString();
  await db
    .prepare("INSERT INTO sandbox_jobs (id, tenant_id, submission_id, engine, status, payload, result, leased_by, lease_expires_at, attempts, created_at, updated_at) VALUES (?, ?, ?, ?, 'pending', ?, NULL, NULL, NULL, 0, ?, ?)")
    .bind(input.id, input.tenant_id, input.submission_id, input.engine, JSON.stringify(input.payload), now, now)
    .run();
}

export async function getJob(db: D1Database, id: string): Promise<SandboxJob | null> {
  await ensureSchema(db);
  const row = await db.prepare("SELECT * FROM sandbox_jobs WHERE id = ?").bind(id).first<JobRow>();
  return row ? toJob(row) : null;
}

export async function listJobs(db: D1Database, tenantId: string | null): Promise<SandboxJob[]> {
  await ensureSchema(db);
  const { results } = tenantId === null
    ? await db.prepare("SELECT * FROM sandbox_jobs ORDER BY created_at DESC").all<JobRow>()
    : await db.prepare("SELECT * FROM sandbox_jobs WHERE tenant_id = ? ORDER BY created_at DESC").bind(tenantId).all<JobRow>();
  return results.map(toJob);
}

/**
 * Hand the oldest pending job to a poller. The lease is an optimistic UPDATE guarded on
 * status = 'pending', so two pollers racing for the same row get exactly one winner; the loser
 * simply sees "no work" and polls again.
 */
export async function claimJob(db: D1Database, workerId: string, leaseSeconds: number, now = new Date()): Promise<SandboxJob | null> {
  await ensureSchema(db);
  const candidate = await db.prepare("SELECT * FROM sandbox_jobs WHERE status = 'pending' ORDER BY created_at LIMIT 1").first<JobRow>();
  if (!candidate) return null;
  const expires = new Date(now.getTime() + leaseSeconds * 1000).toISOString();
  const res = await db
    .prepare("UPDATE sandbox_jobs SET status = 'leased', leased_by = ?, lease_expires_at = ?, attempts = attempts + 1, updated_at = ? WHERE id = ? AND status = 'pending'")
    .bind(workerId, expires, now.toISOString(), candidate.id)
    .run();
  if (!res.meta || res.meta.changes === 0) return null;
  return getJob(db, candidate.id);
}

export async function completeJob(db: D1Database, id: string, status: "completed" | "failed", result: Record<string, unknown>): Promise<boolean> {
  await ensureSchema(db);
  const res = await db
    .prepare("UPDATE sandbox_jobs SET status = ?, result = ?, updated_at = ? WHERE id = ? AND status = 'leased'")
    .bind(status, JSON.stringify(result), new Date().toISOString(), id)
    .run();
  return Boolean(res.meta && res.meta.changes > 0);
}

/** Cancel only while still pending -- a leased job is already on a detonation box. */
export async function completeJobIfCancelled(db: D1Database, id: string): Promise<boolean> {
  await ensureSchema(db);
  const res = await db.prepare("UPDATE sandbox_jobs SET status = 'cancelled', updated_at = ? WHERE id = ? AND status = 'pending'").bind(new Date().toISOString(), id).run();
  return Boolean(res.meta && res.meta.changes > 0);
}

export async function deleteJob(db: D1Database, id: string): Promise<void> {
  await ensureSchema(db);
  await db.prepare("DELETE FROM sandbox_jobs WHERE id = ?").bind(id).run();
}

/** Leases whose box went quiet go back to pending; after maxAttempts they're failed rather than
 * bouncing forever. Runs from the cron. */
export async function expireLeases(db: D1Database, nowIso: string, maxAttempts: number): Promise<{ requeued: number; failed: number }> {
  await ensureSchema(db);
  const failed = await db
    .prepare("UPDATE sandbox_jobs SET status = 'failed', result = ?, updated_at = ? WHERE status = 'leased' AND lease_expires_at < ? AND attempts >= ?")
    .bind(JSON.stringify({ error: "lease_expired_max_attempts" }), nowIso, nowIso, maxAttempts)
    .run();
  const requeued = await db
    .prepare("UPDATE sandbox_jobs SET status = 'pending', leased_by = NULL, lease_expires_at = NULL, updated_at = ? WHERE status = 'leased' AND lease_expires_at < ?")
    .bind(nowIso, nowIso)
    .run();
  return { requeued: requeued.meta?.changes ?? 0, failed: failed.meta?.changes ?? 0 };
}
