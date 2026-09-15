/**
 * CapeEngine -- file detonation on a self-hosted CAPE box, poll-based.
 *
 * Unlike the Express app's adapter (which called a CAPE REST API the Worker would have to reach
 * inbound), this Worker never contacts CAPE. `submit` enqueues a job in D1; the CAPE box, wherever
 * it lives (a home lab, an on-demand Azure VM), polls `POST /jobs/claim` outward with the
 * CAPE_POLLER_KEY secret, detonates, and posts the verdict back to `POST /jobs/:id/result`. No
 * inbound ports, no static IP, no tunnel, and the box can be powered off between jobs -- work just
 * waits in the queue. That is the whole reason this engine is "configured" by the presence of the
 * poller key rather than a base URL.
 *
 * Sample bytes are not carried in the job (samples are never persisted here -- see README). The
 * job carries sha256, name, size and any URL; the poller fetches the sample from wherever the
 * analyst staged it. That hand-off is Tier 3 follow-up work and is documented, not hidden.
 */
import { isCapeConfigured } from "../config";
import { completeJobIfCancelled, createJob, deleteJob, getJob, type JobPayload } from "../store";
import type { Capabilities, Engine, EngineContext, EvidenceRef, StatusResult, SubmitInput, SubmitResult, Summary } from "./types";

const CAPE_TYPES = ["exe", "dll", "msi", "docm", "xlsm", "ps1", "js", "vbs", "html", "htm"];

export class CapeEngine implements Engine {
  readonly name = "cape";

  constructor(private readonly ctx: EngineContext) {}

  private configured(): boolean {
    return isCapeConfigured(this.ctx.cfg);
  }

  async submit(input: SubmitInput): Promise<SubmitResult> {
    if (!this.configured()) return { engine_job_id: null, status: "engine_not_configured", engine: this.name };
    const jobId = `cape-${crypto.randomUUID().slice(0, 8)}`;
    const payload: JobPayload = {
      artifact_type: input.artifact_type,
      url: input.url ?? null,
      sha256: input.sha256 ?? null,
      sampleName: input.sampleName ?? null,
      fileName: input.fileName ?? null,
      fileMimeType: input.fileMimeType ?? null,
      fileSizeBytes: input.fileSizeBytes ?? null,
    };
    await createJob(this.ctx.db, { id: jobId, tenant_id: this.ctx.tenantId, submission_id: input.submission_id ?? null, engine: this.name, payload });
    return { engine_job_id: jobId, status: "submitted", engine: this.name };
  }

  async getStatus(engineJobId: string): Promise<StatusResult> {
    if (!this.configured()) return { engine_job_id: engineJobId, status: "engine_not_configured" };
    const job = await getJob(this.ctx.db, engineJobId);
    if (!job) return { engine_job_id: engineJobId, status: "not_found" };
    // Queue states map onto the engine vocabulary: pending -> submitted, leased -> running.
    const status = job.status === "pending" ? "submitted" : job.status === "leased" ? "running" : job.status;
    return { engine_job_id: engineJobId, status, leased_by: job.leased_by, attempts: job.attempts };
  }

  async getSummary(engineJobId: string): Promise<Summary> {
    if (!this.configured()) return { engine: this.name, engine_job_id: engineJobId, status: "engine_not_configured", verdict: null, confidence: null, evidence_refs: [], error: "engine_not_configured" };
    const job = await getJob(this.ctx.db, engineJobId);
    if (!job) return { engine: this.name, engine_job_id: engineJobId, status: "not_found", verdict: null, confidence: null, evidence_refs: [], error: "job_not_found" };
    if (job.status !== "completed" || !job.result) {
      return { engine: this.name, engine_job_id: engineJobId, status: job.status, verdict: null, confidence: null, evidence_refs: [], error: "not_completed" };
    }
    const r = job.result;
    return {
      engine: this.name,
      engine_job_id: engineJobId,
      status: "completed",
      verdict: typeof r.verdict === "string" ? r.verdict : null,
      confidence: typeof r.confidence === "number" ? r.confidence : null,
      summary: typeof r.summary === "string" ? r.summary : null,
      malscore: r.malscore ?? null,
      signatures: Array.isArray(r.signatures) ? r.signatures : [],
      iocs: Array.isArray(r.iocs) ? r.iocs : [],
      report_url: typeof r.report_url === "string" ? r.report_url : null,
      evidence_refs: [],
      raw_engine_refs: { engine_job_id: engineJobId, leased_by: job.leased_by },
    };
  }

  async getEvidence(): Promise<EvidenceRef[]> {
    // Evidence stays on the CAPE box; the poller reports a report_url in the result instead of
    // shipping binaries into D1.
    return [];
  }

  async cancel(engineJobId: string) {
    if (!this.configured()) return { engine_job_id: engineJobId, cancelled: false, reason: "engine_not_configured" };
    const cancelled = await completeJobIfCancelled(this.ctx.db, engineJobId);
    return cancelled ? { engine_job_id: engineJobId, cancelled: true } : { engine_job_id: engineJobId, cancelled: false, reason: "job_not_pending" };
  }

  async cleanup(engineJobId: string) {
    if (!this.configured()) return { engine_job_id: engineJobId, cleaned: false, reason: "engine_not_configured" };
    await deleteJob(this.ctx.db, engineJobId);
    return { engine_job_id: engineJobId, cleaned: true };
  }

  async capabilities(): Promise<Capabilities> {
    return {
      engine: this.name,
      description: "CAPE dynamic analysis on a self-hosted Windows detonation box that polls this API for work.",
      supported_artifact_types: CAPE_TYPES,
      real_execution: true,
      requires_config: true,
      enabled: this.ctx.cfg.cape.enabled,
      configured: this.configured(),
    };
  }
}
