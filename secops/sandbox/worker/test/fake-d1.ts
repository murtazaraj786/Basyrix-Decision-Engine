/**
 * Minimal in-memory stand-in for the Workers D1 binding -- covers only the statement shapes
 * src/store.ts issues, across its five tables. Not a SQL engine. Same convention as
 * secops/soc-monitor/worker/test/fake-d1.ts: each service owns its own fake.
 */
interface SubmissionRow {
  id: string;
  tenant_id: string;
  status: string;
  selected_engine: string | null;
  parent_id: string | null;
  created_utc: string;
  updated_utc: string;
  record: string;
}
interface BrowserResultRow {
  id: string;
  tenant_id: string;
  submission_id: string | null;
  summary_json: string;
  created_at: string;
}
interface EvidenceRow {
  id: string;
  tenant_id: string;
  engine_job_id: string;
  submission_id: string | null;
  evidence_type: string;
  file_name: string;
  content_type: string;
  body_b64: string;
  created_at: string;
}
interface BudgetRow {
  day: string;
  seconds_used: number;
  captures: number;
  inflight: number;
  updated_at: string;
}
interface JobRow {
  id: string;
  tenant_id: string;
  submission_id: string | null;
  engine: string;
  status: string;
  payload: string;
  result: string | null;
  leased_by: string | null;
  lease_expires_at: string | null;
  attempts: number;
  created_at: string;
  updated_at: string;
}

type RunResult = { success: true; meta: { changes: number } };
const changed = (n: number): RunResult => ({ success: true, meta: { changes: n } });

class FakeStatement {
  constructor(
    private readonly db: FakeD1,
    private readonly sql: string,
    private readonly binds: unknown[] = []
  ) {}

  bind(...values: unknown[]): FakeStatement {
    return new FakeStatement(this.db, this.sql, values);
  }

  async run(): Promise<RunResult> {
    const sql = this.sql.trim().replace(/\s+/g, " ");
    const b = this.binds;
    if (/^(CREATE TABLE|CREATE INDEX)/i.test(sql)) return changed(0);

    if (/^INSERT INTO submissions/i.test(sql)) {
      const [id, tenant_id, status, selected_engine, parent_id, created_utc, updated_utc, record] = b as [string, string, string, string | null, string | null, string, string, string];
      const row: SubmissionRow = { id, tenant_id, status, selected_engine, parent_id, created_utc, updated_utc, record };
      const idx = this.db.submissions.findIndex((r) => r.id === id);
      if (idx >= 0) this.db.submissions[idx] = { ...this.db.submissions[idx], status, selected_engine, parent_id, updated_utc, record };
      else this.db.submissions.push(row);
      return changed(1);
    }
    if (/^DELETE FROM submissions WHERE id = \?/i.test(sql)) {
      const before = this.db.submissions.length;
      this.db.submissions = this.db.submissions.filter((r) => r.id !== b[0]);
      return changed(before - this.db.submissions.length);
    }

    if (/^INSERT INTO browser_budget/i.test(sql)) {
      const [day, updated_at] = b as [string, string];
      if (!this.db.budget.find((r) => r.day === day)) this.db.budget.push({ day, seconds_used: 0, captures: 0, inflight: 0, updated_at });
      return changed(1);
    }
    if (/^UPDATE browser_budget SET inflight = inflight \+ 1/i.test(sql)) {
      const [updated_at, day, expectedInflight] = b as [string, string, number];
      const row = this.db.budget.find((r) => r.day === day && r.inflight === expectedInflight);
      if (!row) return changed(0);
      row.inflight += 1;
      row.updated_at = updated_at;
      return changed(1);
    }
    if (/^UPDATE browser_budget SET inflight = MAX\(inflight - 1, 0\)/i.test(sql)) {
      const [seconds, updated_at, day] = b as [number, string, string];
      const row = this.db.budget.find((r) => r.day === day);
      if (!row) return changed(0);
      row.inflight = Math.max(row.inflight - 1, 0);
      row.seconds_used += seconds;
      row.captures += 1;
      row.updated_at = updated_at;
      return changed(1);
    }
    if (/^UPDATE browser_budget SET inflight = 0/i.test(sql)) {
      const [updated_at, staleBefore] = b as [string, string];
      let n = 0;
      for (const row of this.db.budget) {
        if (row.inflight > 0 && row.updated_at < staleBefore) {
          row.inflight = 0;
          row.updated_at = updated_at;
          n += 1;
        }
      }
      return changed(n);
    }

    if (/^INSERT INTO browser_results/i.test(sql)) {
      const [id, tenant_id, submission_id, summary_json, created_at] = b as [string, string, string | null, string, string];
      const idx = this.db.browserResults.findIndex((r) => r.id === id);
      if (idx >= 0) this.db.browserResults[idx].summary_json = summary_json;
      else this.db.browserResults.push({ id, tenant_id, submission_id, summary_json, created_at });
      return changed(1);
    }
    if (/^DELETE FROM browser_results WHERE id = \?/i.test(sql)) {
      this.db.browserResults = this.db.browserResults.filter((r) => r.id !== b[0]);
      return changed(1);
    }

    if (/^INSERT INTO evidence/i.test(sql)) {
      const [id, tenant_id, engine_job_id, submission_id, evidence_type, file_name, content_type, body_b64, created_at] = b as [string, string, string, string | null, string, string, string, string, string];
      this.db.evidence.push({ id, tenant_id, engine_job_id, submission_id, evidence_type, file_name, content_type, body_b64, created_at });
      return changed(1);
    }
    if (/^DELETE FROM evidence WHERE engine_job_id = \?/i.test(sql)) {
      this.db.evidence = this.db.evidence.filter((r) => r.engine_job_id !== b[0]);
      return changed(1);
    }

    if (/^INSERT INTO sandbox_jobs/i.test(sql)) {
      const [id, tenant_id, submission_id, engine, payload, created_at, updated_at] = b as [string, string, string | null, string, string, string, string];
      this.db.jobs.push({ id, tenant_id, submission_id, engine, status: "pending", payload, result: null, leased_by: null, lease_expires_at: null, attempts: 0, created_at, updated_at });
      return changed(1);
    }
    if (/^UPDATE sandbox_jobs SET status = 'leased'/i.test(sql)) {
      const [leased_by, lease_expires_at, updated_at, id] = b as [string, string, string, string];
      const row = this.db.jobs.find((r) => r.id === id && r.status === "pending");
      if (!row) return changed(0);
      Object.assign(row, { status: "leased", leased_by, lease_expires_at, updated_at, attempts: row.attempts + 1 });
      return changed(1);
    }
    if (/^UPDATE sandbox_jobs SET status = \?, result = \?, updated_at = \? WHERE id = \? AND status = 'leased'/i.test(sql)) {
      const [status, result, updated_at, id] = b as [string, string, string, string];
      const row = this.db.jobs.find((r) => r.id === id && r.status === "leased");
      if (!row) return changed(0);
      Object.assign(row, { status, result, updated_at });
      return changed(1);
    }
    if (/^UPDATE sandbox_jobs SET status = 'cancelled'/i.test(sql)) {
      const [updated_at, id] = b as [string, string];
      const row = this.db.jobs.find((r) => r.id === id && r.status === "pending");
      if (!row) return changed(0);
      Object.assign(row, { status: "cancelled", updated_at });
      return changed(1);
    }
    if (/^DELETE FROM sandbox_jobs WHERE id = \?/i.test(sql)) {
      this.db.jobs = this.db.jobs.filter((r) => r.id !== b[0]);
      return changed(1);
    }
    if (/^UPDATE sandbox_jobs SET status = 'failed'/i.test(sql)) {
      const [result, updated_at, now, maxAttempts] = b as [string, string, string, number];
      let n = 0;
      for (const row of this.db.jobs) {
        if (row.status === "leased" && row.lease_expires_at && row.lease_expires_at < now && row.attempts >= maxAttempts) {
          Object.assign(row, { status: "failed", result, updated_at });
          n += 1;
        }
      }
      return changed(n);
    }
    if (/^UPDATE sandbox_jobs SET status = 'pending'/i.test(sql)) {
      const [updated_at, now] = b as [string, string];
      let n = 0;
      for (const row of this.db.jobs) {
        if (row.status === "leased" && row.lease_expires_at && row.lease_expires_at < now) {
          Object.assign(row, { status: "pending", leased_by: null, lease_expires_at: null, updated_at });
          n += 1;
        }
      }
      return changed(n);
    }
    throw new Error(`FakeD1: unsupported statement for .run(): ${sql}`);
  }

  async first<T = Record<string, unknown>>(): Promise<T | null> {
    const sql = this.sql.trim().replace(/\s+/g, " ");
    const b = this.binds;
    if (/^SELECT id, record FROM submissions WHERE id = \?/i.test(sql)) {
      const row = this.db.submissions.find((r) => r.id === b[0] && (!sql.includes("tenant_id = ?") || r.tenant_id === b[1]));
      return (row ? { id: row.id, record: row.record } : null) as T | null;
    }
    if (/^SELECT day, seconds_used, captures, inflight FROM browser_budget WHERE day = \?/i.test(sql)) {
      const row = this.db.budget.find((r) => r.day === b[0]);
      return (row ? { day: row.day, seconds_used: row.seconds_used, captures: row.captures, inflight: row.inflight } : null) as T | null;
    }
    if (/^SELECT summary_json FROM browser_results WHERE id = \?/i.test(sql)) {
      const row = this.db.browserResults.find((r) => r.id === b[0]);
      return (row ? { summary_json: row.summary_json } : null) as T | null;
    }
    if (/^SELECT \* FROM evidence WHERE id = \?/i.test(sql)) {
      return (this.db.evidence.find((r) => r.id === b[0]) as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM sandbox_jobs WHERE id = \?/i.test(sql)) {
      return (this.db.jobs.find((r) => r.id === b[0]) as unknown as T) ?? null;
    }
    if (/^SELECT \* FROM sandbox_jobs WHERE status = 'pending' ORDER BY created_at LIMIT 1/i.test(sql)) {
      const row = [...this.db.jobs].filter((r) => r.status === "pending").sort((x, y) => x.created_at.localeCompare(y.created_at))[0];
      return (row as unknown as T) ?? null;
    }
    throw new Error(`FakeD1: unsupported statement for .first(): ${sql}`);
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
    const sql = this.sql.trim().replace(/\s+/g, " ");
    const b = this.binds;
    if (/^SELECT id, record FROM submissions WHERE parent_id = \?/i.test(sql)) {
      const results = this.db.submissions.filter((r) => r.parent_id === b[0]).map((r) => ({ id: r.id, record: r.record }));
      return { results: results as unknown as T[] };
    }
    if (/^SELECT id, record FROM submissions/i.test(sql)) {
      const results = [...this.db.submissions]
        .filter((r) => !sql.includes("tenant_id = ?") || r.tenant_id === b[0])
        .sort((x, y) => y.created_utc.localeCompare(x.created_utc))
        .map((r) => ({ id: r.id, record: r.record }));
      return { results: results as unknown as T[] };
    }
    if (/FROM evidence WHERE engine_job_id = \?/i.test(sql)) {
      const results = this.db.evidence.filter((r) => r.engine_job_id === b[0]).map(({ body_b64: _omit, ...meta }) => meta);
      return { results: results as unknown as T[] };
    }
    if (/^SELECT \* FROM sandbox_jobs/i.test(sql)) {
      const results = [...this.db.jobs].filter((r) => !sql.includes("tenant_id = ?") || r.tenant_id === b[0]).sort((x, y) => y.created_at.localeCompare(x.created_at));
      return { results: results as unknown as T[] };
    }
    throw new Error(`FakeD1: unsupported statement for .all(): ${sql}`);
  }
}

export class FakeD1 {
  submissions: SubmissionRow[] = [];
  browserResults: BrowserResultRow[] = [];
  evidence: EvidenceRow[] = [];
  budget: BudgetRow[] = [];
  jobs: JobRow[] = [];

  prepare(sql: string): FakeStatement {
    return new FakeStatement(this, sql);
  }
}
