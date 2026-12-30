import type { AuthEnv } from "../../shared/auth";
import type { RateLimitEnv } from "../../shared/rate-limit";

export interface Env extends AuthEnv, RateLimitEnv {
  /** D1-backed store of saved workflow definitions and their run history. */
  AUTOMATIONS_DB: D1Database;
}
