import { Hono } from "hono";
import { cors } from "hono/cors";
import { buildEnginesStatus, getEngineConfig, isBrowserConfigured, type EngineConfig } from "./config";
import { completesSynchronously, getEngine, type RegistryOptions } from "./engines";
import type { EngineContext, EvidenceRef, Summary } from "./engines/types";
import type { Env } from "./env";
import { route } from "./router";
import {
  claimJob,
  completeJob,
  deleteSubmission,
  expireLeases,
  getBrowserBudget,
  getEvidence,
  getJob,
  getSubmission,
  listChildSubmissions,
  listJobs,
  listSubmissions,
  resetStaleInflight,
  upsertSubmission,
  utcDay,
  type SubmissionRecord,
} from "./store";
import { authenticate, requireSurfaceAccess, tenantFilter } from "../../../../services/shared/auth";
import type { AuthContext } from "../../../../services/shared/auth";

export const SERVICE = "sandbox-api";
export const VERSION = "0.1.0";

/** Uploads are hashed and described, never stored -- but they still transit Worker memory, so
 * bound them well under the isolate's 128 MB. */
export const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
/** How long a CAPE poller has to detonate and report before the job is handed to someone else. */
export const JOB_LEASE_SECONDS = 15 * 60;
export const JOB_MAX_ATTEMPTS = 3;

type Variables = { auth: AuthContext };
const app = new Hono<{ Bindings: Env; Variables: Variables }>();

/** Test seam so the browser engine can be exercised without a Browser Run binding. Production
 * never sets this. */
export const registryOptions: RegistryOptions = {};

// The SecOps dashboard (a separate static Pages site) and secops-portal (via service binding)
// are the callers; wildcard origin is deliberate and safe for the same reason it is in
// secops/soc-monitor/worker: Hono's default cors() never sets Allow-Credentials, so a browser
// won't attach the session cookie cross-origin. Do not add `credentials: true`.
app.use("*", cors());

app.get("/health", (c) => c.json({ status: "ok", service: SERVICE }));
app.get("/api/health", (c) => c.json({ status: "ok", service: SERVICE, engine_mode: getEngineConfig(c.env).mode }));
app.get("/version", (c) => c.json({ version: VERSION }));

/** Fail-closed shared-secret check for the CAPE poller. No dev-key fallback: an unset secret
 * means no poller is expected, and every claim is refused. */
function pollerAuthorised(expected: string | undefined, provided: string | undefined): boolean {
  if (!expected || !provided) return false;
  return provided.length === expected.length && provided === expected;
}

function isPollerPath(path: string): boolean {
  return path === "/jobs/claim" || /^\/jobs\/[^/]+\/result$/.test(path);
}

app.use("*", async (c, next) => {
  if (c.req.method === "OPTIONS" || isPollerPath(c.req.path)) {
    await next();
    return;
  }
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  const need = c.req.method === "GET" ? "read" : "write";
  const accessError = requireSurfaceAccess(c, auth, "secops", need);
  if (accessError) return accessError;
  c.set("auth", auth);
  await next();
});

function engineContext(c: { env: Env; get(key: "auth"): AuthContext }): EngineContext & { cfg: EngineConfig } {
  return { env: c.env, db: c.env.SANDBOX_DB, cfg: getEngineConfig(c.env), tenantId: c.get("auth").tenant_id };
}

// ---- status ----

app.get("/api/engines/status", (c) => c.json({ engines: buildEnginesStatus(getEngineConfig(c.env)) }));

app.get("/api/browser/budget", async (c) => {
  const cfg = getEngineConfig(c.env);
  const budget = await getBrowserBudget(c.env.SANDBOX_DB, utcDay(), cfg.browser);
  return c.json({ ...budget, configured: isBrowserConfigured(cfg), capture_timeout_ms: cfg.browser.captureTimeoutMs });
});

app.get("/api/ops/overview", async (c) => {
  const cfg = getEngineConfig(c.env);
  const items = await listSubmissions(c.env.SANDBOX_DB, tenantFilter(c.get("auth")));
  const byStatus: Record<string, number> = {};
  const byVerdict: Record<string, number> = {};
  const byEngine: Record<string, number> = {};
  for (const item of items) {
    byStatus[item.status || "unknown"] = (byStatus[item.status || "unknown"] ?? 0) + 1;
    byVerdict[item.verdict || "pending"] = (byVerdict[item.verdict || "pending"] ?? 0) + 1;
    byEngine[item.selected_engine || "unrouted"] = (byEngine[item.selected_engine || "unrouted"] ?? 0) + 1;
  }
  const lastUpdatedUtc = items.map((i) => i.updatedUtc || i.createdUtc).filter(Boolean).sort().at(-1) ?? null;
  return c.json({
    queue: {
      total: items.length,
      queued: byStatus.queued ?? 0,
      analyzed: byStatus.analyzed ?? 0,
      sensitive: items.filter((i) => i.sensitive).length,
      byStatus,
      byVerdict,
      byEngine,
      lastUpdatedUtc,
    },
    engines: buildEnginesStatus(cfg),
    browser_budget: await getBrowserBudget(c.env.SANDBOX_DB, utcDay(), cfg.browser),
  });
});

// ---- submissions ----

async function sha256Hex(bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

interface SubmissionFields {
  sampleName?: string;
  source?: string;
  sha256?: string;
  notes?: string;
  source_case_id?: string;
  artifact_type?: string;
  url?: string;
  sensitive?: boolean | string;
  requested_engine?: string;
}

function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

app.post("/api/submissions", async (c) => {
  const contentType = c.req.header("content-type") ?? "";
  let fields: SubmissionFields = {};
  let file: File | null = null;
  if (contentType.includes("multipart/form-data")) {
    const body = await c.req.parseBody();
    const f = body.file;
    if (f instanceof File) file = f;
    fields = {
      sampleName: str(body.sampleName),
      source: str(body.source),
      sha256: str(body.sha256),
      notes: str(body.notes),
      source_case_id: str(body.source_case_id),
      artifact_type: str(body.artifact_type),
      url: str(body.url),
      sensitive: str(body.sensitive),
      requested_engine: str(body.requested_engine),
    };
  } else {
    fields = (await c.req.json().catch(() => ({}))) as SubmissionFields;
  }

  if (!fields.sampleName || !fields.source) return c.json({ error: "sampleName and source are required." }, 400);
  if (file && file.size > MAX_UPLOAD_BYTES) return c.json({ error: `file exceeds ${MAX_UPLOAD_BYTES} bytes` }, 413);

  // The upload is hashed and described here and then dropped: this service never persists a
  // sample. Engines that need bytes (the CAPE poller) fetch them from where the analyst staged
  // the file; the job carries the hash so the box can prove it got the right one.
  let sha256 = fields.sha256 || "unknown";
  if (file) sha256 = await sha256Hex(await file.arrayBuffer());

  const fileName = file ? file.name : null;
  const resolvedType = (() => {
    if (fields.artifact_type && fields.artifact_type !== "unknown") return fields.artifact_type.toLowerCase();
    if (fileName) return fileName.split(".").pop()?.toLowerCase() || "unknown";
    if (fields.url) return "url";
    return "unknown";
  })();

  const now = new Date().toISOString();
  const record: SubmissionRecord = {
    id: crypto.randomUUID().replace(/-/g, "").slice(0, 10),
    tenant_id: c.get("auth").tenant_id,
    sampleName: fields.sampleName,
    source: fields.source,
    sha256,
    notes: fields.notes ?? "",
    source_case_id: fields.source_case_id || null,
    artifact_type: resolvedType,
    url: fields.url ?? "",
    sensitive: fields.sensitive === true || fields.sensitive === "true",
    requested_engine: fields.requested_engine ?? "",
    fileName,
    fileMimeType: file ? file.type || "application/octet-stream" : null,
    fileSizeBytes: file ? file.size : null,
    status: "queued",
    riskScore: null,
    iocs: [],
    intelligence: null,
    mainPlatform: { published: false, target: "", caseUrl: "" },
    selected_engine: null,
    routing_reason: null,
    fallback_used: null,
    blocked_reason: null,
    engine_job_id: null,
    engine_status: null,
    verdict: null,
    confidence: null,
    normalized_summary: null,
    evidence_refs: [],
    analysis_result: null,
    createdUtc: now,
    updatedUtc: now,
  };
  await upsertSubmission(c.env.SANDBOX_DB, record);
  return c.json(record, 201);
});

app.get("/api/submissions", async (c) => c.json(await listSubmissions(c.env.SANDBOX_DB, tenantFilter(c.get("auth")))));

app.get("/api/submissions/:id", async (c) => {
  const existing = await getSubmission(c.env.SANDBOX_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  return existing ? c.json(existing) : c.json({ error: "Submission not found." }, 404);
});

/** The analyze pipeline from the Express app, minus its in-process ZIP expansion (that needed the
 * bytes on disk; a zip routes to the file group like any other file now). */
async function analyzeSubmission(existing: SubmissionRecord, ctx: EngineContext, options: { requested_engine?: string } = {}): Promise<SubmissionRecord> {
  const routing = route(
    {
      artifact_type: existing.artifact_type || "unknown",
      url: existing.url || "",
      sha256: existing.sha256 || "",
      fileName: existing.fileName || "",
      requested_engine: options.requested_engine || existing.requested_engine || "",
      sensitive: existing.sensitive || false,
    },
    ctx.cfg
  );
  const engine = getEngine(routing.selected_engine, ctx, registryOptions);

  let engineJobResult: { engine_job_id: string | null; status: string } = { engine_job_id: null, status: "not_submitted" };
  let normalizedSummary: Summary | null = null;
  let evidenceRefs: EvidenceRef[] = [];
  try {
    engineJobResult = await engine.submit({
      artifact_type: existing.artifact_type,
      url: existing.url,
      sha256: existing.sha256,
      sampleName: existing.sampleName,
      source: existing.source,
      fileName: existing.fileName,
      fileMimeType: existing.fileMimeType,
      fileSizeBytes: existing.fileSizeBytes,
      submission_id: existing.id,
    });
    const finished = ["completed", "failed"].includes(engineJobResult.status);
    if (engineJobResult.engine_job_id && (finished || completesSynchronously(engine))) {
      normalizedSummary = await engine.getSummary(engineJobResult.engine_job_id);
      evidenceRefs = await engine.getEvidence(engineJobResult.engine_job_id, existing.id);
    }
  } catch (error) {
    console.error(`[engine:${routing.selected_engine}] error during analyze:`, error instanceof Error ? error.message : error);
    engineJobResult = { engine_job_id: null, status: "engine_error" };
  }

  const ok: Summary | null = normalizedSummary && !normalizedSummary.error ? normalizedSummary : null;
  return {
    ...existing,
    status: "analyzed",
    riskScore: ok && typeof ok.risk_score === "number" ? ok.risk_score : existing.riskScore,
    selected_engine: routing.selected_engine,
    routing_reason: routing.routing_reason,
    fallback_used: routing.fallback_used,
    blocked_reason: routing.blocked_reason,
    engine_job_id: engineJobResult.engine_job_id,
    engine_status: engineJobResult.status,
    verdict: ok ? ok.verdict : null,
    confidence: ok ? ok.confidence : null,
    normalized_summary: normalizedSummary,
    evidence_refs: evidenceRefs,
    analysis_result: {
      engine: routing.selected_engine,
      engine_job_id: engineJobResult.engine_job_id,
      status: engineJobResult.status,
      verdict: ok ? ok.verdict : null,
      confidence: ok ? ok.confidence : null,
      summary: ok ? (ok.summary ?? null) : null,
      evidence_refs: evidenceRefs,
    },
    updatedUtc: new Date().toISOString(),
  };
}

app.post("/api/submissions/:id/analyze", async (c) => {
  const existing = await getSubmission(c.env.SANDBOX_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  if (!existing) return c.json({ error: "Submission not found." }, 404);
  const body = (await c.req.json().catch(() => ({}))) as { requested_engine?: string };
  const updated = await analyzeSubmission(existing, engineContext(c), { requested_engine: body.requested_engine });
  await upsertSubmission(c.env.SANDBOX_DB, updated);
  return c.json(updated);
});

/** For engines that finish later (the CAPE queue): report the job's current state and, the first
 * time it is seen completed, pull the verdict into the submission. */
app.get("/api/submissions/:id/task-status", async (c) => {
  const existing = await getSubmission(c.env.SANDBOX_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  if (!existing) return c.json({ error: "not found" }, 404);
  if (!existing.engine_job_id || !existing.selected_engine) {
    return c.json({ submission_status: existing.status, engine_job_id: null, status: null });
  }
  const ctx = engineContext(c);
  const engine = getEngine(existing.selected_engine, ctx, registryOptions);
  const taskStatus = await engine.getStatus(existing.engine_job_id);
  const needsRefresh = existing.verdict == null || existing.engine_status === "submitted" || existing.engine_status === "running";
  if ((taskStatus.status === "completed" || taskStatus.status === "failed") && needsRefresh) {
    const summary = await engine.getSummary(existing.engine_job_id);
    const evidence = await engine.getEvidence(existing.engine_job_id, existing.id);
    const ok = !summary.error;
    const updated: SubmissionRecord = {
      ...existing,
      status: "analyzed",
      verdict: ok ? summary.verdict : null,
      confidence: ok ? summary.confidence : null,
      normalized_summary: ok ? summary : existing.normalized_summary,
      evidence_refs: evidence,
      engine_status: taskStatus.status,
      analysis_result: {
        engine: existing.selected_engine,
        engine_job_id: existing.engine_job_id,
        status: taskStatus.status,
        verdict: ok ? summary.verdict : null,
        confidence: ok ? summary.confidence : null,
        summary: ok ? (summary.summary ?? null) : null,
        evidence_refs: evidence,
      },
      updatedUtc: new Date().toISOString(),
    };
    await upsertSubmission(c.env.SANDBOX_DB, updated);
    return c.json({ submission_status: updated.status, ...taskStatus });
  }
  return c.json({ submission_status: existing.status, ...taskStatus });
});

app.delete("/api/submissions/:id", async (c) => {
  const existing = await getSubmission(c.env.SANDBOX_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  if (!existing) return c.json({ error: "not found" }, 404);
  const ctx = engineContext(c);
  const related = [existing, ...(await listChildSubmissions(c.env.SANDBOX_DB, existing.id))];
  const cleanup: { id: string; engine_job_id: string; cleaned: boolean; reason?: string }[] = [];
  for (const item of related) {
    if (item.selected_engine && item.engine_job_id) {
      const result = await getEngine(item.selected_engine, ctx, registryOptions).cleanup(item.engine_job_id);
      cleanup.push({ id: item.id, ...result });
      // Same contract as the Express app: an engine that couldn't purge keeps the queue item, so
      // nothing becomes orphaned engine-side.
      if (!result.cleaned && result.reason !== "engine_not_configured") {
        return c.json({ error: "backend purge failed; queue item was kept", cleanup }, 502);
      }
    }
  }
  for (const item of related) await deleteSubmission(c.env.SANDBOX_DB, item.id);
  return c.json({ deleted: true, id: existing.id, deleted_ids: related.map((i) => i.id), cleanup });
});

app.get("/api/submissions/:id/evidence/:evidenceId", async (c) => {
  const existing = await getSubmission(c.env.SANDBOX_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  if (!existing) return c.json({ error: "not found" }, 404);
  const row = await getEvidence(c.env.SANDBOX_DB, c.req.param("evidenceId"));
  if (!row || row.engine_job_id !== existing.engine_job_id) return c.json({ error: "not found" }, 404);
  const bytes = Uint8Array.from(atob(row.body_b64), (ch) => ch.charCodeAt(0));
  return new Response(bytes, {
    headers: {
      "content-type": row.content_type,
      "content-disposition": `inline; filename="${row.file_name}"`,
      "cache-control": "private, max-age=300",
    },
  });
});

// ---- CAPE poll queue ----

app.get("/api/jobs", async (c) => c.json(await listJobs(c.env.SANDBOX_DB, tenantFilter(c.get("auth")))));

app.post("/jobs/claim", async (c) => {
  if (!pollerAuthorised(c.env.CAPE_POLLER_KEY, c.req.header("x-api-key"))) return c.json({ detail: "Invalid poller key" }, 401);
  const body = (await c.req.json().catch(() => ({}))) as { worker_id?: string };
  const job = await claimJob(c.env.SANDBOX_DB, body.worker_id || "cape-poller", JOB_LEASE_SECONDS);
  if (!job) return c.body(null, 204);
  return c.json({ job, lease_seconds: JOB_LEASE_SECONDS });
});

app.post("/jobs/:id/result", async (c) => {
  if (!pollerAuthorised(c.env.CAPE_POLLER_KEY, c.req.header("x-api-key"))) return c.json({ detail: "Invalid poller key" }, 401);
  const id = c.req.param("id");
  const body = (await c.req.json().catch(() => null)) as { status?: string; result?: Record<string, unknown> } | null;
  if (!body || (body.status !== "completed" && body.status !== "failed")) return c.json({ error: "status must be completed or failed" }, 400);
  const job = await getJob(c.env.SANDBOX_DB, id);
  if (!job) return c.json({ error: "not found" }, 404);
  const accepted = await completeJob(c.env.SANDBOX_DB, id, body.status, body.result ?? {});
  if (!accepted) return c.json({ error: `job is ${job.status}, not leased` }, 409);
  return c.json({ accepted: true, id, status: body.status });
});

export default {
  fetch: app.fetch,
  async scheduled(_event: ScheduledEvent, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(runMaintenance(env));
  },
};

export async function runMaintenance(env: Env): Promise<{ requeued: number; failed: number; inflight_reset: number }> {
  const now = new Date();
  const leases = await expireLeases(env.SANDBOX_DB, now.toISOString(), JOB_MAX_ATTEMPTS);
  // Anything untouched for longer than a capture could possibly run is a leaked counter.
  const cfg = getEngineConfig(env);
  const staleBefore = new Date(now.getTime() - 4 * cfg.browser.captureTimeoutMs - 60_000).toISOString();
  const inflightReset = await resetStaleInflight(env.SANDBOX_DB, staleBefore);
  return { ...leases, inflight_reset: inflightReset };
}

export { app };
