import type { AuthEnv } from "../../shared/auth";

export interface Env extends AuthEnv {
  /** D1-backed store of saved workflow definitions and their run history. */
  AUTOMATIONS_DB: D1Database;
}
