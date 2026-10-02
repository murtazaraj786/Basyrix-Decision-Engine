/**
 * A real SQLite database behind the subset of the D1 API this service uses, so tests exercise the
 * actual SQL (upserts, aggregates, GROUP BY) instead of a hand-written fake that only knows the
 * query shapes it was taught. node:sqlite ships with Node 22, which CI already uses.
 */
import { DatabaseSync } from "node:sqlite";

type Value = string | number | null | bigint | Uint8Array;

class Statement {
  constructor(private readonly db: DatabaseSync, private readonly sql: string, private readonly params: Value[] = []) {}
  bind(...values: unknown[]): Statement {
    return new Statement(this.db, this.sql, values.map((v) => (v === undefined ? null : typeof v === "boolean" ? Number(v) : (v as Value))));
  }
  async run() {
    const info = this.db.prepare(this.sql).run(...this.params);
    return { success: true, meta: { changes: Number(info.changes) } };
  }
  async first<T>(): Promise<T | null> {
    return (this.db.prepare(this.sql).get(...this.params) as T | undefined) ?? null;
  }
  async all<T>(): Promise<{ results: T[] }> {
    return { results: this.db.prepare(this.sql).all(...this.params) as T[] };
  }
}

export class SqliteD1 {
  readonly db = new DatabaseSync(":memory:");
  prepare(sql: string) {
    return new Statement(this.db, sql);
  }
  async batch(statements: Statement[]) {
    const out = [];
    for (const s of statements) out.push(await s.run());
    return out;
  }
  asD1(): D1Database {
    return this as unknown as D1Database;
  }
}
