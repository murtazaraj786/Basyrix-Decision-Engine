import type { AuthEnv } from "../../shared/auth";
import type { RateLimitEnv } from "../../shared/rate-limit";

export interface Env extends AuthEnv, RateLimitEnv {
  SETUP_VAULT_KEY?: string;
  /** D1-backed record of every deliberation (responses, rankings, synthesis, gate decision) and every workspace. */
  COUNCIL_DB: D1Database;
  /** Workers AI binding, used when a member's resolved provider is "workers_ai". */
  AI?: Ai;

  BASYRIX_LLM_PROVIDER?: "workers_ai" | "self_hosted" | "azure_foundry" | "openrouter" | "anthropic" | "openai";
  BASYRIX_LLM_MODEL?: string;
  /** "auto" picks live reasoning when the resolved provider is configured, otherwise falls back to the deterministic mock reasoner. */
  BASYRIX_REASONER_MODE?: "auto" | "mock" | "live";
  /** Per-member call ceiling in ms (default 60000). Bounds a provider that hangs instead of answering — see reasoners.ts withTimeout(). */
  COUNCIL_MEMBER_TIMEOUT_MS?: string;

  BASYRIX_LLM_BASE_URL?: string;
  BASYRIX_LLM_API_KEY?: string;

  AZURE_FOUNDRY_ENDPOINT?: string;
  AZURE_FOUNDRY_API_KEY?: string;
  AZURE_FOUNDRY_API_VERSION?: string;

  OPENROUTER_API_KEY?: string;

  /**
   * Deployment-wide defaults for anthropic/openai, set via `wrangler secret put`. A caller may
   * also supply its own key per-request (POST body `api_keys: {anthropic, openai, openrouter}`) --
   * see index.ts's `withApiKeyOverrides`. Per-request keys are used only for that call and are
   * never written to D1 or logged; only the deliberation's members/responses/rankings persist.
   */
  ANTHROPIC_API_KEY?: string;
  OPENAI_API_KEY?: string;
}
