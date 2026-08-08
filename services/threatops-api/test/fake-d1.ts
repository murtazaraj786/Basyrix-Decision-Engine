/**
 * Minimal in-memory stand-in for the Workers D1 binding, covering only the
 * query shapes engine.ts and threat-intel.ts actually issue (audit, assets,
 * findings tables). Not a SQL engine — each prepared statement is matched by
 * shape, not parsed. Swap for @cloudflare/vitest-pool-workers + a real D1
 * binding if the SQL surface grows past what this fake understands.
 */
export interface AuditRow {
  audit_id: string;
  ts: string;
  workflow_id: string | null;
  policy_id: string | null;
  policy_version: string | null;
  result: string;
  log_fields: string;
}

export interface AssetRow {
  id: string;
  tenant_id: string;
  type: string;
  value: string;
  criticality: string;
  tags: string;
  added_at: string;
}

export interface WatchlistRow {
  id: string;
  tenant_id: string;
  term: string;
  notes: string | null;
  added_at: string;
}

export interface FindingRow {
  id: string;
  tenant_id: string;
  category: string;
  source: string;
  raw_excerpt: string | null;
  matched_assets: string;
  ai: string;
  risk: string;
  status: string;
  created_at: string;
  recommended_workflow_id: string | null;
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
    if (/^CREATE TABLE/i.test(sql)) return { success: true };

    if (/^INSERT INTO audit/i.test(sql)) {
      const [audit_id, ts, workflow_id, policy_id, policy_version, result, log_fields] = this.binds as [
        string,
        string,
        string | null,
        string | null,
        string | null,
        string,
        string,
      ];
      this.db.auditRows.push({ audit_id, ts, workflow_id, policy_id, policy_version, result, log_fields });
      return { success: true };
    }

    if (/^INSERT INTO assets/i.test(sql)) {
      const [id, tenant_id, type, value, criticality, tags, added_at] = this.binds as [
        string,
        string,
        string,
        string,
        string,
        string,
        string,
      ];
      this.db.assetRows.push({ id, tenant_id, type, value, criticality, tags, added_at });
      return { success: true };
    }

    if (/^INSERT INTO findings/i.test(sql)) {
      const [id, tenant_id, category, source, raw_excerpt, matched_assets, ai, risk, status, created_at, recommended_workflow_id] =
        this.binds as [string, string, string, string, string | null, string, string, string, string, string, string | null];
      this.db.findingRows.push({
        id,
        tenant_id,
        category,
        source,
        raw_excerpt,
        matched_assets,
        ai,
        risk,
        status,
        created_at,
        recommended_workflow_id,
      });
      return { success: true };
    }

    if (/^DELETE FROM assets WHERE id = \?/i.test(sql)) {
      const id = this.binds[0];
      this.db.assetRows = this.db.assetRows.filter((r) => r.id !== id);
      return { success: true };
    }

    if (/^INSERT INTO watchlist/i.test(sql)) {
      const [id, tenant_id, term, notes, added_at] = this.binds as [string, string, string, string | null, string];
      this.db.watchlistRows.push({ id, tenant_id, term, notes, added_at });
      return { success: true };
    }

    if (/^DELETE FROM watchlist WHERE id = \?/i.test(sql)) {
      const id = this.binds[0];
      this.db.watchlistRows = this.db.watchlistRows.filter((r) => r.id !== id);
      return { success: true };
    }

    throw new Error(`FakeD1: unsupported statement for .run(): ${sql}`);
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
    const sql = this.sql.trim();

    if (/^SELECT \* FROM audit/i.test(sql)) {
      let rows = [...this.db.auditRows];
      let bindIndex = 0;
      if (sql.includes("workflow_id = ?")) {
        rows = rows.filter((r) => r.workflow_id === this.binds[bindIndex++]);
      }
      if (sql.includes("policy_id = ?")) {
        rows = rows.filter((r) => r.policy_id === this.binds[bindIndex++]);
      }
      rows.sort((a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0));
      return { results: rows as unknown as T[] };
    }

    if (/^SELECT \* FROM assets/i.test(sql)) {
      let rows = [...this.db.assetRows];
      if (sql.includes("tenant_id = ?")) rows = rows.filter((r) => r.tenant_id === this.binds[0]);
      rows.sort((a, b) => (a.added_at < b.added_at ? -1 : a.added_at > b.added_at ? 1 : 0));
      return { results: rows as unknown as T[] };
    }

    if (/^SELECT \* FROM findings/i.test(sql)) {
      const rows = [...this.db.findingRows].sort((a, b) => (a.created_at < b.created_at ? 1 : a.created_at > b.created_at ? -1 : 0));
      return { results: rows as unknown as T[] };
    }

    if (/^SELECT \* FROM watchlist WHERE id = \?/i.test(sql)) {
      const rows = this.db.watchlistRows.filter((r) => r.id === this.binds[0]);
      return { results: rows as unknown as T[] };
    }

    if (/^SELECT \* FROM watchlist/i.test(sql)) {
      let rows = [...this.db.watchlistRows];
      if (sql.includes("tenant_id = ?")) rows = rows.filter((r) => r.tenant_id === this.binds[0]);
      rows.sort((a, b) => (a.added_at < b.added_at ? -1 : a.added_at > b.added_at ? 1 : 0));
      return { results: rows as unknown as T[] };
    }

    throw new Error(`FakeD1: unsupported statement for .all(): ${sql}`);
  }

  async first<T = Record<string, unknown>>(): Promise<T | null> {
    const sql = this.sql.trim();

    if (/^SELECT MAX\(ts\) AS newest FROM audit WHERE policy_id = \?/i.test(sql)) {
      const policyId = this.binds[0];
      const matching = this.db.auditRows.filter((r) => r.policy_id === policyId);
      const newest = matching.reduce<string | null>((max, r) => (!max || r.ts > max ? r.ts : max), null);
      return { newest } as unknown as T;
    }

    if (/^SELECT \* FROM assets WHERE id = \?/i.test(sql)) {
      const row = this.db.assetRows.find((r) => r.id === this.binds[0]);
      return (row ?? null) as unknown as T | null;
    }

    if (/^SELECT \* FROM findings WHERE id = \?/i.test(sql)) {
      const row = this.db.findingRows.find((r) => r.id === this.binds[0]);
      return (row ?? null) as unknown as T | null;
    }

    throw new Error(`FakeD1: unsupported statement for .first(): ${sql}`);
  }
}

export class FakeD1 {
  auditRows: AuditRow[] = [];
  assetRows: AssetRow[] = [];
  findingRows: FindingRow[] = [];
  watchlistRows: WatchlistRow[] = [];

  /** @deprecated kept for callers written against the older audit-only fake; prefer .auditRows. */
  get rows(): AuditRow[] {
    return this.auditRows;
  }

  prepare(sql: string): FakeStatement {
    return new FakeStatement(this, sql);
  }
}
