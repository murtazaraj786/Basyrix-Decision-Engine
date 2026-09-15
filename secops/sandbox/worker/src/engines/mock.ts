/**
 * LocalMockEngine -- fully functional in-process mock for development and CI.
 *
 * Safety contract: never fetches URLs, never executes anything, deterministic fakes, zero config.
 * Jobs live in isolate memory only; that is fine for a mock whose whole job is to be harmless.
 */
import type { Capabilities, Engine, EvidenceRef, StatusResult, SubmitInput, SubmitResult, Summary } from "./types";

interface MockJob {
  engineJobId: string;
  input: SubmitInput;
  createdAt: number;
}

const MOCK_EVIDENCE: EvidenceRef[] = [
  { evidence_id: "mock-screenshot-1", evidence_type: "screenshot", file_name: "mock-screenshot.png", content_type: "image/png", storage_path: "mock://evidence/mock-screenshot.png" },
  { evidence_id: "mock-pcap-1", evidence_type: "network_capture", file_name: "mock-capture.pcap", content_type: "application/vnd.tcpdump.pcap", storage_path: "mock://evidence/mock-capture.pcap" },
];

export class LocalMockEngine implements Engine {
  readonly name = "localMockEngine";
  private readonly jobs = new Map<string, MockJob>();

  async submit(input: SubmitInput): Promise<SubmitResult> {
    const engineJobId = `mock-${crypto.randomUUID().slice(0, 8)}`;
    this.jobs.set(engineJobId, { engineJobId, input, createdAt: Date.now() });
    return { engine_job_id: engineJobId, status: "submitted", engine: this.name };
  }

  async getStatus(engineJobId: string): Promise<StatusResult> {
    const job = this.jobs.get(engineJobId);
    if (!job) return { engine_job_id: engineJobId, status: "not_found" };
    // Simulated progression: submitted -> running (1 s) -> completed (3 s).
    const ageMs = Date.now() - job.createdAt;
    const status = ageMs >= 3000 ? "completed" : ageMs >= 1000 ? "running" : "submitted";
    return { engine_job_id: engineJobId, status };
  }

  async getSummary(engineJobId: string): Promise<Summary> {
    if (!this.jobs.has(engineJobId)) {
      return { engine: this.name, engine_job_id: engineJobId, status: "not_found", verdict: null, confidence: null, evidence_refs: [], error: "job_not_found" };
    }
    return {
      engine: this.name,
      engine_job_id: engineJobId,
      status: "completed",
      verdict: "suspicious",
      confidence: 55,
      summary: "Mock analysis completed. No real sandbox engine was used.",
      iocs: [],
      evidence_refs: [MOCK_EVIDENCE[0]],
    };
  }

  async getEvidence(engineJobId: string): Promise<EvidenceRef[]> {
    return this.jobs.has(engineJobId) ? [...MOCK_EVIDENCE] : [];
  }

  async cancel(engineJobId: string) {
    if (!this.jobs.has(engineJobId)) return { engine_job_id: engineJobId, cancelled: false, reason: "job_not_found" };
    this.jobs.delete(engineJobId);
    return { engine_job_id: engineJobId, cancelled: true };
  }

  async cleanup(engineJobId: string) {
    this.jobs.delete(engineJobId);
    return { engine_job_id: engineJobId, cleaned: true };
  }

  async capabilities(): Promise<Capabilities> {
    return {
      engine: this.name,
      description: "Local mock engine for development and testing. Does not fetch URLs or execute files.",
      supported_artifact_types: ["url", "file", "exe", "dll", "msi", "docm", "xlsm", "ps1", "js", "vbs", "pdf", "zip", "hash", "sha256", "unknown"],
      real_execution: false,
      requires_config: false,
    };
  }
}
