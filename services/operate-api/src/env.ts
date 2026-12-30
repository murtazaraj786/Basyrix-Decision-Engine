import type { AuthEnv } from "../../shared/auth";
import type { RateLimitEnv } from "../../shared/rate-limit";

export interface Env extends AuthEnv, RateLimitEnv {
  /** Basyrix Operate store: ledgers, versions, mappings, cases, audit (services/operate-api/src/store.ts). */
  OPERATE_DB: D1Database;
}
