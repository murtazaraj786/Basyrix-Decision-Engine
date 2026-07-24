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

  /** GitHub PAT with public `search` scope, used by connectors/github-secret-scan.ts.
   * Connector is a documented no-op without it -- never fails the run, see that file. */
  GITHUB_TOKEN?: string;
  /** Keyword-searchable paste-dump index used by connectors/pastebin-scan.ts for discovery
   * (Pastebin's own official scraping API needs a static whitelisted IP, incompatible with
   * a Worker's dynamic outbound IPs -- see that file's doc comment). Defaults to psbdmp.ws. */
  PASTEBIN_SEARCH_API_URL?: string;
}
