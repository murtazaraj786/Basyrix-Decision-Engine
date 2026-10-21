/**
 * Minimal in-memory stand-in for the Workers D1 binding, covering only the query
 * shapes council.ts, workspace.ts, and chat.ts actually issue. Not a SQL engine — each
 * prepared statement is matched by shape, not parsed. Three tables, all storing
 * their payload as a JSON blob (`record`/`data`) rather than a wide schema:
 * council_sessions is append-only like the other engines' audit table, but
 * workspaces and chat_threads are mutable, so they need an UPDATE path too.
 */
export interface SessionRow {
  session_id: string;
  tenant_id: string;
  ts: string;
  query: string;
  record: string;
}

export interface WorkspaceRow {
  workspace_id: string;
  tenant_id: string;
  ts: string;
  updated_at: string;
  data: string;
}

export interface ChatThreadRow {
  thread_id: string;
  tenant_id: string;
  ts: string;
  updated_at: string;
  data: string;
}

class FakeStatement {
  constructor(
    private readonly db: FakeD1,
    private readonly sql: string,
    private readonly binds: unknown[] = []
  ) {}

  bind(...values: unknown[]): FakeStatement {
    return new FakeStatement(this.db, this.sql, values);
  }

  async run(): Promise<{ success: true }> {
    const sql = this.sql.trim();
    if (/^(CREATE TABLE|ALTER TABLE)/i.test(sql)) return { success: true };

    if (/^INSERT INTO council_sessions/i.test(sql)) {
      const [session_id, tenant_id, ts, query, record] = this.binds as [string, string, string, string, string];
      this.db.sessions.push({ session_id, tenant_id, ts, query, record });
      return { success: true };
    }

    if (/^INSERT (OR IGNORE )?INTO workspaces/i.test(sql)) {
      const [workspace_id, tenant_id, ts, updated_at, data] = this.binds as [string, string, string, string, string];
      const isIgnore = /^INSERT OR IGNORE/i.test(sql);
      const exists = this.db.workspaces.some((w) => w.workspace_id === workspace_id && w.tenant_id === tenant_id);
      if (!(isIgnore && exists)) this.db.workspaces.push({ workspace_id, tenant_id, ts, updated_at, data });
      return { success: true };
    }

    if (/^UPDATE workspaces SET/i.test(sql)) {
      const [data, updated_at, workspace_id, tenant_id] = this.binds as [string, string, string, string | undefined];
      const row = this.db.workspaces.find((w) => w.workspace_id === workspace_id && (tenant_id === undefined || w.tenant_id === tenant_id));
      if (row) {
        row.data = data;
        row.updated_at = updated_at;
      }
      return { success: true };
    }

    if (/^INSERT (OR IGNORE )?INTO chat_threads/i.test(sql)) {
      const [thread_id, tenant_id, ts, updated_at, data] = this.binds as [string, string, string, string, string];
      const isIgnore = /^INSERT OR IGNORE/i.test(sql);
      const exists = this.db.chatThreads.some((t) => t.thread_id === thread_id && t.tenant_id === tenant_id);
      if (!(isIgnore && exists)) this.db.chatThreads.push({ thread_id, tenant_id, ts, updated_at, data });
      return { success: true };
    }

    if (/^UPDATE chat_threads SET/i.test(sql)) {
      const [data, updated_at, thread_id, tenant_id] = this.binds as [string, string, string, string | undefined];
      const row = this.db.chatThreads.find((t) => t.thread_id === thread_id && (tenant_id === undefined || t.tenant_id === tenant_id));
      if (row) {
        row.data = data;
        row.updated_at = updated_at;
      }
      return { success: true };
    }

    throw new Error(`FakeD1: unsupported statement for .run(): ${sql}`);
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
    const sql = this.sql.trim();
    if (/^SELECT session_id, ts, query, record FROM council_sessions WHERE tenant_id = \?/i.test(sql)) {
      const [tenant_id, limit] = this.binds as [string, number];
      const rows = this.db.sessions
        .filter((s) => s.tenant_id === tenant_id)
        .sort((a, b) => b.ts.localeCompare(a.ts))
        .slice(0, limit);
      return { results: rows as unknown as T[] };
    }
    throw new Error(`FakeD1: unsupported statement for .all(): ${sql}`);
  }

  async first<T = Record<string, unknown>>(): Promise<T | null> {
    const sql = this.sql.trim();
    if (/^SELECT \* FROM council_sessions WHERE session_id = \?/i.test(sql)) {
      const row = this.db.sessions.find((s) => s.session_id === this.binds[0] && (!sql.includes("tenant_id = ?") || s.tenant_id === this.binds[1]));
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM workspaces WHERE workspace_id = \?/i.test(sql)) {
      const row = this.db.workspaces.find((w) => w.workspace_id === this.binds[0] && (!sql.includes("tenant_id = ?") || w.tenant_id === this.binds[1]));
      return (row as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM chat_threads WHERE thread_id = \?/i.test(sql)) {
      const row = this.db.chatThreads.find((t) => t.thread_id === this.binds[0] && (!sql.includes("tenant_id = ?") || t.tenant_id === this.binds[1]));
      return (row as unknown as T) ?? null;
    }
    throw new Error(`FakeD1: unsupported statement for .first(): ${sql}`);
  }
}

export class FakeD1 {
  sessions: SessionRow[] = [];
  workspaces: WorkspaceRow[] = [];
  chatThreads: ChatThreadRow[] = [];

  prepare(sql: string): FakeStatement {
    return new FakeStatement(this, sql);
  }
}
