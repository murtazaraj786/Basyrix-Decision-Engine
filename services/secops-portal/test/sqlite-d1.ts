/**
 * D1 over Node's built-in SQLite, for tests that need the real SQL: ON CONFLICT upserts, index
 * range lookups. Covers prepare().bind().all()/first()/run() and batch() (all-or-nothing, like D1).
 */
import { DatabaseSync } from "node:sqlite";

export function sqliteD1(): D1Database & { raw: DatabaseSync } {
  const raw = new DatabaseSync(":memory:");
  const prepare = (sql: string) => {
    let params: unknown[] = [];
    const stmt = {
      bind(...values: unknown[]) {
        params = values.map((value) => (typeof value === "boolean" ? Number(value) : value ?? null));
        return stmt;
      },
      async all<T>() {
        return { results: raw.prepare(sql).all(...(params as never[])) as T[], success: true, meta: {} };
      },
      async first<T>() {
        return (raw.prepare(sql).get(...(params as never[])) as T | undefined) ?? null;
      },
      async run() {
        const result = raw.prepare(sql).run(...(params as never[]));
        return { success: true, meta: { changes: Number(result.changes) } };
      },
      runSync() {
        return raw.prepare(sql).run(...(params as never[]));
      },
    };
    return stmt;
  };
  const batch = async (stmts: Array<{ runSync(): unknown }>) => {
    raw.exec("BEGIN");
    try {
      const out = stmts.map((s) => s.runSync() as { changes: number | bigint });
      raw.exec("COMMIT");
      return out.map((r) => ({ success: true, meta: { changes: Number(r.changes) } }));
    } catch (error) {
      raw.exec("ROLLBACK");
      throw error;
    }
  };
  return { prepare, batch, raw } as unknown as D1Database & { raw: DatabaseSync };
}
