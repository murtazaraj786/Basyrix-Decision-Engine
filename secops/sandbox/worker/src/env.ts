import type { AuthEnv } from "../../../../services/shared/auth";

export interface Env extends AuthEnv {
  /** Submissions, browser-run results, evidence, the CAPE job queue, and the browser-time ledger. */
  SANDBOX_DB: D1Database;
  /** Browser Run binding -- the headless Chrome behind the `browser` engine. Absent in unit tests
   * and in any environment that hasn't enabled Browser Run; the engine then reports itself as
   * not configured rather than throwing. */
  BROWSER?: Fetcher;

  SANDBOX_ENGINE_MODE?: string;
  DEFAULT_ENGINE?: string;
  ALLOW_EXTERNAL_SUBMISSION?: string;

  BROWSER_ENABLED?: string;
  BROWSER_DAILY_BUDGET_SECONDS?: string;
  BROWSER_MAX_INFLIGHT?: string;
  BROWSER_CAPTURE_TIMEOUT_MS?: string;

  CAPE_ENABLED?: string;
  /** Shared secret the self-hosted CAPE box presents to claim jobs and post results. Without it the
   * `cape` engine is not configured -- there is nothing to hand a job to. */
  CAPE_POLLER_KEY?: string;

  ASSEMBLYLINE_ENABLED?: string;
  ASSEMBLYLINE_BASE_URL?: string;
  ASSEMBLYLINE_USER?: string;
  ASSEMBLYLINE_API_KEY?: string;
}
