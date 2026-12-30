import type { AuthEnv } from "../../shared/auth";
import type { RateLimitEnv } from "../../shared/rate-limit";

export interface Env extends AuthEnv, RateLimitEnv {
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

  /** Native binding to secops-portal. Preferred over public fetch to avoid Worker-to-Worker 1042 loops. */
  SOC_MONITOR?: Fetcher;
  /** Public fallback URL for local development or deployments without the service binding. */
  SOC_MONITOR_INGEST_URL?: string;
  /** Sent as X-Api-Key; must match soc-monitor's TORQ_INGEST_API_KEY env var. */
  SOC_MONITOR_INGEST_API_KEY?: string;

  /** Native binding to council-api. Preferred over COUNCIL_API_URL: internal dispatch, no public hop. */
  COUNCIL_API?: Fetcher;
  /** Fallback base URL of services/council-api's deployed Worker (council-api has workers_dev off, so
   * this only works where a route exposes it). When a binding or URL is set, a halted (gate-denied) run on a
   * critical workflow is escalated to the LLM council for advisory review — best-effort, non-blocking. */
  COUNCIL_API_URL?: string;
  /** Secret. A council-api API key scoped to `council:deliberate` only (minted via auth-api POST /api-keys).
   * council-api rejects anonymous callers with 401, so escalation is skipped entirely when this is unset. */
  COUNCIL_API_KEY?: string;
}
