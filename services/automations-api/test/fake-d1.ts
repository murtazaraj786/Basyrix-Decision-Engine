/**
 * Minimal in-memory stand-in for the Workers D1 binding -- covers only the query shapes
 * store.ts actually issues. Two tables: saved_workflows (mutable, one row per named workflow)
 * and workflow_runs (append-only, one row per logged run).
 */
export interface SavedWorkflowRow {
  id: string;
  tenant_id: string;
  name: string;
  trigger_event: string;
  workflow: string;
  created_at: string;
  updated_at: string;
}

export interface WorkflowRunRow {
  id: string;
  tenant_id: string;
  workflow_id: string;
  ts: string;
  halted: number;
  summary: string;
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

    if (/^INSERT INTO saved_workflows/i.test(sql)) {
      const [id, tenant_id, name, trigger_event, workflow, created_at, updated_at] = this.binds as [string, string, string, string, string, string, string];
      this.db.workflows.push({ id, tenant_id, name, trigger_event, workflow, created_at, updated_at });
      return { success: true };
    }

    if (/^UPDATE saved_workflows SET/i.test(sql)) {
      const [name, trigger_event, workflow, updated_at, id, tenant_id] = this.binds as [string, string, string, string, string, string | undefined];
      const row = this.db.workflows.find((w) => w.id === id && (tenant_id === undefined || w.tenant_id === tenant_id));
      if (row) Object.assign(row, { name, trigger_event, workflow, updated_at });
      return { success: true };
    }

    if (/^DELETE FROM saved_workflows/i.test(sql)) {
      const [id, tenant_id] = this.binds as [string, string | undefined];
      this.db.workflows = this.db.workflows.filter((w) => !(w.id === id && (tenant_id === undefined || w.tenant_id === tenant_id)));
      return { success: true };
    }

    if (/^DELETE FROM workflow_runs/i.test(sql)) {
      const [workflowId, tenant_id] = this.binds as [string, string | undefined];
      this.db.runs = this.db.runs.filter((r) => !(r.workflow_id === workflowId && (tenant_id === undefined || r.tenant_id === tenant_id)));
      return { success: true };
    }

    if (/^INSERT INTO workflow_runs/i.test(sql)) {
      const [id, tenant_id, workflow_id, ts, halted, summary] = this.binds as [string, string, string, string, number, string];
      this.db.runs.push({ id, tenant_id, workflow_id, ts, halted, summary });
      return { success: true };
    }

    throw new Error(`FakeD1: unsupported statement for .run(): ${sql}`);
  }

  async first<T = Record<string, unknown>>(): Promise<T | null> {
    const sql = this.sql.trim();
    if (/^SELECT \* FROM saved_workflows WHERE id = \?/i.test(sql)) {
      const row = this.db.workflows.find((w) => w.id === this.binds[0] && (!sql.includes("tenant_id = ?") || w.tenant_id === this.binds[1]));
      return (row as unknown as T) ?? null;
    }
    throw new Error(`FakeD1: unsupported statement for .first(): ${sql}`);
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
    const sql = this.sql.trim();
    if (/^SELECT id, tenant_id, name, updated_at FROM saved_workflows/i.test(sql)) {
      const results = [...this.db.workflows]
        .sort((a, b) => b.updated_at.localeCompare(a.updated_at))
        .filter((w) => !sql.includes("tenant_id = ?") || w.tenant_id === this.binds[0])
        .map((w) => ({ id: w.id, tenant_id: w.tenant_id, name: w.name, updated_at: w.updated_at }));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM workflow_runs WHERE workflow_id = \?/i.test(sql)) {
      const results = this.db.runs
        .filter((r) => r.workflow_id === this.binds[0] && (!sql.includes("tenant_id = ?") || r.tenant_id === this.binds[1]))
        .sort((a, b) => b.ts.localeCompare(a.ts));
      return { results: results as unknown as T[] };
    }
    throw new Error(`FakeD1: unsupported statement for .all(): ${sql}`);
  }
}

export class FakeD1 {
  workflows: SavedWorkflowRow[] = [];
  runs: WorkflowRunRow[] = [];

  prepare(sql: string): FakeStatement {
    return new FakeStatement(this, sql);
  }
}
