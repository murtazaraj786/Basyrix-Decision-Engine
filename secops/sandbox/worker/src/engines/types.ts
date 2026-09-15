/**
 * The engine adapter contract -- a typed port of secops/sandbox/engines/baseEngine.js. Every
 * engine implements the same lifecycle so the routes never care which backend ran a submission.
 */
import type { EngineConfig } from "../config";
import type { Env } from "../env";

export interface SubmitInput {
  artifact_type: string;
  url?: string;
  sha256?: string;
  sampleName?: string;
  source?: string;
  fileName?: string | null;
  fileMimeType?: string | null;
  fileSizeBytes?: number | null;
  /** The submission this job belongs to -- engines that persist results key evidence off it. */
  submission_id?: string;
}

export interface SubmitResult {
  engine_job_id: string | null;
  /** submitted | running | completed | failed | engine_not_configured | unsupported_artifact_type |
   * missing_url | invalid_url | browser_budget_exhausted | browser_concurrency_limit */
  status: string;
  engine: string;
}

export interface StatusResult {
  engine_job_id: string;
  /** submitted | running | completed | failed | cancelled | not_found | engine_not_configured */
  status: string;
  [key: string]: unknown;
}

export interface EvidenceRef {
  evidence_id: string;
  evidence_type: string;
  file_name: string;
  content_type: string;
  /** Backend-retrieval reference only. Never an analyst-facing link -- evidence is always
   * brokered through this API's /api/submissions/:id/evidence/:evidenceId. */
  storage_path: string;
}

export interface Summary {
  engine: string;
  engine_job_id: string;
  status: string;
  verdict: string | null;
  confidence: number | null;
  summary?: string | null;
  evidence_refs: EvidenceRef[];
  error?: string;
  [key: string]: unknown;
}

export interface Capabilities {
  engine: string;
  description: string;
  supported_artifact_types: string[];
  real_execution: boolean;
  requires_config: boolean;
  enabled?: boolean;
  configured?: boolean;
}

export interface Engine {
  readonly name: string;
  submit(input: SubmitInput): Promise<SubmitResult>;
  getStatus(engineJobId: string): Promise<StatusResult>;
  getSummary(engineJobId: string): Promise<Summary>;
  getEvidence(engineJobId: string, submissionId?: string): Promise<EvidenceRef[]>;
  cancel(engineJobId: string): Promise<{ engine_job_id: string; cancelled: boolean; reason?: string }>;
  cleanup(engineJobId: string): Promise<{ engine_job_id: string; cleaned: boolean; reason?: string }>;
  capabilities(): Promise<Capabilities>;
}

/** Everything an engine needs from the request that created it. Engines are constructed per
 * request (cheap -- no network in constructors), so env and the tenant are always current. */
export interface EngineContext {
  env: Env;
  db: D1Database;
  cfg: EngineConfig;
  tenantId: string;
}
