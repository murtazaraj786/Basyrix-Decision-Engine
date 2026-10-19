/**
 * A minimal D1 over Node's built-in SQLite, so access rules can be tested against the real SQL
 * rather than a mock that would agree with whatever the query says. Covers the subset this service
 * uses: prepare().bind().all()/first()/run().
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
    };
    return stmt;
  };
  const batch = async (statements: Array<{ run(): Promise<unknown> }>) => {
    raw.exec('BEGIN');
    try { const results = []; for (const statement of statements) results.push(await statement.run()); raw.exec('COMMIT'); return results; }
    catch (error) { raw.exec('ROLLBACK'); throw error; }
  };
  return { prepare, batch, raw } as unknown as D1Database & { raw: DatabaseSync };
}

/** The inbound tables auth-api owns (services/auth-api/src/inbox.ts), as mail-api reads them. */
export function createInboundTables(db: { raw: DatabaseSync }): void {
  db.raw.exec(`
    CREATE TABLE inbound_email (
      id TEXT PRIMARY KEY, message_id TEXT, from_address TEXT NOT NULL, to_address TEXT NOT NULL,
      subject TEXT, raw_size INTEGER NOT NULL, received_at TEXT NOT NULL,
      body_text TEXT, body_html TEXT, forwarded_at TEXT,
      header_from_address TEXT, header_from_name TEXT
    );
    CREATE INDEX inbound_email_to_lower ON inbound_email (lower(to_address));
    CREATE TABLE inbound_email_attachments (
      id TEXT PRIMARY KEY, email_id TEXT NOT NULL, filename TEXT NOT NULL, content_type TEXT NOT NULL,
      size INTEGER NOT NULL, r2_key TEXT NOT NULL, created_at TEXT NOT NULL
    );
  `);
}
