/**
 * AssemblylineEngine -- adapter scaffold for a remote Assemblyline 4 instance (file / hash /
 * document analysis). Carried over from secops/sandbox/engines/assemblylineEngine.js at the same
 * depth: every method returns a controlled engine_not_configured result until the engine is
 * enabled with a base URL, user, and API key. There is no free hosted Assemblyline, so this stays a
 * bring-your-own integration point; the static-triage Container (plan Tier 2) is the intended
 * replacement for the workload it would have covered.
 */
import { isAssemblylineConfigured } from "../config";
import type { Capabilities, Engine, EngineContext, EvidenceRef, StatusResult, SubmitInput, SubmitResult, Summary } from "./types";

export class AssemblylineEngine implements Engine {
  readonly name = "assemblyline";

  constructor(private readonly ctx: EngineContext) {}

  private configured(): boolean {
    return isAssemblylineConfigured(this.ctx.cfg);
  }

  async submit(_input: SubmitInput): Promise<SubmitResult> {
    if (!this.configured()) return { engine_job_id: null, status: "engine_not_configured", engine: this.name };
    // Real submission (POST {baseUrl}/api/v4/submit/ with x-user / x-apikey headers) lands when an
    // instance exists to test against; until then a configured-but-unimplemented engine says so
    // rather than pretending it ran.
    return { engine_job_id: null, status: "not_implemented", engine: this.name };
  }

  async getStatus(engineJobId: string): Promise<StatusResult> {
    return { engine_job_id: engineJobId, status: this.configured() ? "not_implemented" : "engine_not_configured" };
  }

  async getSummary(engineJobId: string): Promise<Summary> {
    return { engine: this.name, engine_job_id: engineJobId, status: "engine_not_configured", verdict: null, confidence: null, evidence_refs: [], error: this.configured() ? "not_implemented" : "engine_not_configured" };
  }

  async getEvidence(): Promise<EvidenceRef[]> {
    return [];
  }

  async cancel(engineJobId: string) {
    return { engine_job_id: engineJobId, cancelled: false, reason: "not_supported_by_engine" };
  }

  async cleanup(engineJobId: string) {
    return { engine_job_id: engineJobId, cleaned: false, reason: "not_implemented" };
  }

  async capabilities(): Promise<Capabilities> {
    return {
      engine: this.name,
      description: "Assemblyline 4 file / hash / document analysis (remote instance, bring your own).",
      supported_artifact_types: ["file", "pdf", "zip", "hash", "sha256", "unknown"],
      real_execution: false,
      requires_config: true,
      enabled: this.ctx.cfg.assemblyline.enabled,
      configured: this.configured(),
    };
  }
}
