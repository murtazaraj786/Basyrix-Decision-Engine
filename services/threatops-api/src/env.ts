export interface Env {
  /** D1-backed audit trail for this engine — every gate decision and every audit node write lands here.
   * Also hosts the ThreatOps-specific asset inventory and findings tables (see threat-intel.ts) --
   * one dedicated database per engine, same convention as the other five DSL-engine services. */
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
}
