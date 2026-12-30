import type { RateLimitEnv } from "../../shared/rate-limit";
export interface Env extends RateLimitEnv {
  /** D1-backed audit trail — every gate decision and every audit node write lands here. */
  AUDIT_DB: D1Database;
  /** Static assets binding — serves app/ (Decision Engine canvas + Hyper-Automation designer) for any route the API doesn't claim. */
  ASSETS: Fetcher;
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
