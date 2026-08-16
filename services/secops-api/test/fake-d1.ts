/**
 * Minimal in-memory stand-in for the Workers D1 binding, covering only the
 * query shapes engine.ts actually issues against the `audit` table. Not a
 * SQL engine — each prepared statement is matched by shape, not parsed.
 * Swap for @cloudflare/vitest-pool-workers + a real D1 binding if the audit
 * SQL surface grows past what this fake understands.
 */
export interface AuditRow {
  audit_id: string;
  tenant_id: string;
  ts: string;
  workflow_id: string | null;
  policy_id: string | null;
  policy_version: string | null;
  result: string;
  log_fields: string;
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
    if (/^INSERT INTO audit/i.test(sql)) {
      const [audit_id, tenant_id, ts, workflow_id, policy_id, policy_version, result, log_fields] = this.binds as [
        string,
        string,
        string,
        string | null,
        string | null,
        string | null,
        string,
        string,
      ];
      this.db.rows.push({ audit_id, tenant_id, ts, workflow_id, policy_id, policy_version, result, log_fields });
      return { success: true };
    }
    throw new Error(`FakeD1: unsupported statement for .run(): ${sql}`);
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
    const sql = this.sql.trim();
    if (/^SELECT \* FROM audit/i.test(sql)) {
      let rows = [...this.db.rows];
      const where = sql.match(/ WHERE (.+?) ORDER BY/i)?.[1];
      for (const [index, clause] of (where?.split(" AND ") ?? []).entries()) {
        const value = this.binds[index];
        if (clause === "workflow_id = ?") rows = rows.filter((r) => r.workflow_id === value);
        if (clause === "policy_id = ?") rows = rows.filter((r) => r.policy_id === value);
        if (clause === "tenant_id = ?") rows = rows.filter((r) => r.tenant_id === value);
      }
      rows.sort((a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0));
      return { results: rows as unknown as T[] };
    }
    if (/^SELECT policy_id, result, ts FROM audit WHERE policy_id IN/i.test(sql)) {
      const idCount = (sql.match(/IN \(([^)]*)\)/)?.[1] ?? "").split(",").length;
      const policyIds = this.binds.slice(0, idCount);
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[idCount] : null;
      const rows = this.db.rows
        .filter((r) => policyIds.includes(r.policy_id) && (tenantId === null || r.tenant_id === tenantId))
        .sort((a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0))
        .map((r) => ({ policy_id: r.policy_id, result: r.result, ts: r.ts }));
      return { results: rows as unknown as T[] };
    }
    throw new Error(`FakeD1: unsupported statement for .all(): ${sql}`);
  }

  async first<T = Record<string, unknown>>(): Promise<T | null> {
    const sql = this.sql.trim();
    if (/^SELECT MAX\(ts\) AS newest FROM audit WHERE policy_id = \?/i.test(sql)) {
      const policyId = this.binds[0];
      const tenantId = sql.includes("tenant_id = ?") ? this.binds[1] : null;
      const matching = this.db.rows.filter((r) => r.policy_id === policyId && (tenantId === null || r.tenant_id === tenantId));
      const newest = matching.reduce<string | null>((max, r) => (!max || r.ts > max ? r.ts : max), null);
      return { newest } as unknown as T;
    }
    throw new Error(`FakeD1: unsupported statement for .first(): ${sql}`);
  }
}

export class FakeD1 {
  rows: AuditRow[] = [];

  prepare(sql: string): FakeStatement {
    return new FakeStatement(this, sql);
  }
}
