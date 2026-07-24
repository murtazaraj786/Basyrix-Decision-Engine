export interface Env {
  /** D1-backed audit trail for this engine — every gate decision and every audit node write lands here. */
  AUDIT_DB: D1Database;
  /** Workers AI binding, used when the resolved reasoner provider is "workers_ai". */
  AI?: Ai;

  BASYRIX_LLM_PROVIDER?: "workers_ai" | "self_hosted" | "azure_foundry";
  BASYRIX_LLM_MODEL?: string;
  /** "auto" picks live reasoning when the resolved provider is configured, otherwise falls back to the deterministic mock reasoner. */
  BASYRIX_REASONER_MODE?: "auto" | "mock" | "live";

  BASYRIX_LLM_BASE_URL?: string;
  BASYRIX_LLM_API_KEY?: string;

  AZURE_FOUNDRY_ENDPOINT?: string;
  AZURE_FOUNDRY_API_KEY?: string;
  AZURE_FOUNDRY_API_VERSION?: string;

  /**
   * Comma-separated MVP API key bindings: key:tenant-id:role|role:subject.
   * When set, protected SecOps API routes fail closed unless a matching X-Api-Key or Bearer token
   * is supplied. This is the temporary deterministic boundary until Entra ID JWT validation lands.
   */
  BASYRIX_API_KEYS?: string;

  /** Base URL of secops/soc-monitor's FastAPI backend. Unset = bridge is a no-op (soc-monitor is
   * optional, best-effort telemetry — this engine's D1 audit trail is the real source of truth). */
  SOC_MONITOR_INGEST_URL?: string;
  /** Sent as X-Api-Key; must match soc-monitor's TORQ_INGEST_API_KEY env var. */
  SOC_MONITOR_INGEST_API_KEY?: string;

  /** Base URL of services/council-api's deployed Worker. When set, a halted (gate-denied) run on a
   * critical workflow is escalated to the LLM council for advisory review — best-effort, non-blocking. */
  COUNCIL_API_URL?: string;
}
