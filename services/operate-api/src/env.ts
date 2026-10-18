import type { AuthEnv } from "../../shared/auth";

export interface Env extends AuthEnv {
  /** Basyrix Operate store: ledgers, versions, mappings, cases, audit (services/operate-api/src/store.ts). */
  OPERATE_DB: D1Database;
}
