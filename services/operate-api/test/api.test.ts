import { beforeEach, describe, expect, it } from "vitest";
import app from "../src/index";
import { sqliteD1 } from "./sqlite-d1";
import { createApiKey, hashApiKey, resetAuthSchemaForTests } from "../../shared/auth";
import type { Env } from "../src/env";

const KEYS = {
  maker: { tenant: "acme", roles: ["operate"] },
  colleague: { tenant: "acme", roles: ["operate"] },
  approver: { tenant: "acme", roles: ["operate_approver"] },
  security: { tenant: "acme", roles: ["customer"] },
  other: { tenant: "globex", roles: ["operate"] },
} as const;
type Who = keyof typeof KEYS;

let env: Env;
beforeEach(async () => {
  resetAuthSchemaForTests();
  const auth = sqliteD1();
  for (const [label, k] of Object.entries(KEYS)) {
    await createApiKey(auth, { tenant_id: k.tenant, key_hash: await hashApiKey(`${label}-key`), label, roles: [...k.roles] });
  }
  env = { OPERATE_DB: sqliteD1(), AUTH_DB: auth, JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long" } as Env;
});

async function call(who: Who | null, method: string, path: string, body?: unknown) {
  const headers: Record<string, string> = {};
  if (who) headers["X-Api-Key"] = `${who}-key`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await app.request(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }, env);
  const json = (await res.json()) as any; // eslint-disable-line @typescript-eslint/no-explicit-any
  return { status: res.status, json };
}

const ACTUALS = [
  "Account,Jan-26,Feb-26,Mar-26,Apr-26",
  "4000 Revenue,100000,105000,110000,90000",
  "Cost of sales,30000,31000,33000,30000",
  "Staff salaries,40000,40000,41000,60000",
  "Software subscriptions,5000,5000,5000,5000",
  "Mystery account,1000,1000,1000,1000",
  "Cash at bank,200000,190000,185000,150000",
  "Total,176000,182000,190000,186000",
].join("\n");

const BUDGET = ["Account,Jan-26,Feb-26,Mar-26,Apr-26", "4000 Revenue,100000,100000,110000,110000", "5000 Cost of sales,30000,30000,33000,33000", "6000 Salaries,40000,40000,40000,40000"].join("\n");

describe("access", () => {
  it("needs a sign-in and the operate surface; security customers are kept out", async () => {
    expect((await call(null, "GET", "/operate/overview")).status).toBe(401);
    expect((await call("security", "GET", "/operate/overview")).status).toBe(403);
    const ok = await call("approver", "GET", "/operate/overview");
    expect(ok.status).toBe(200);
    expect(ok.json.can).toEqual({ write: false, approve: true, execute: false });
    expect((await call("approver", "POST", "/operate/cases", { module: "data", title: "x" })).status).toBe(403);
  });
});

describe("FP&A", () => {
  it("previews, loads, maps, and reconciles to the file", async () => {
    const preview = await call("maker", "POST", "/operate/fpa/preview", { csv: ACTUALS });
    expect(preview.status).toBe(200);
    expect(preview.json.periods).toEqual(["2026-01", "2026-02", "2026-03", "2026-04"]);
    expect(preview.json.rejected_count).toBe(1);
    expect(preview.json.unmapped).toBe(1);
    const load = await call("maker", "POST", "/operate/fpa/datasets", { csv: ACTUALS, name: "Management accounts" });
    expect(load.status).toBe(201);
    expect(load.json.dataset.line_count).toBe(24);
    let st = await call("maker", "GET", "/operate/fpa/statement");
    const row = (k: string) => st.json.rows.find((r: { key: string }) => r.key === k);
    expect(row("total_revenue").total).toBe(40_500_000);
    expect(row("unmapped").total).toBe(400_000);
    expect(st.json.reconciliation.ties).toBe(true);
    const queue = await call("maker", "GET", "/operate/fpa/mappings");
    const mystery = queue.json.find((q: { source: string }) => q.source === "Mystery account");
    expect(mystery.code).toBeNull();
    const fixed = await call("maker", "PUT", "/operate/fpa/mappings", { mappings: [{ source_key: mystery.source_key, code: "6900" }] });
    expect(fixed.status).toBe(200);
    st = await call("maker", "GET", "/operate/fpa/statement");
    expect(st.json.rows.find((r: { key: string }) => r.key === "unmapped")).toBeUndefined();
    expect(st.json.rows.find((r: { key: string }) => r.key === "6900").total).toBe(400_000);
    expect((await call("maker", "PUT", "/operate/fpa/mappings", { mappings: [{ source_key: mystery.source_key, code: "9999" }] })).status).toBe(422);
  });

  it("replaces reloaded months, refuses to overwrite locked months, and needs a second person to approve", async () => {
    const first = await call("maker", "POST", "/operate/fpa/datasets", { csv: ACTUALS });
    const again = await call("maker", "POST", "/operate/fpa/datasets", { csv: "Account,Apr-26\n4000 Revenue,95000\n" });
    expect(again.json.replaced).toEqual([{ dataset_id: first.json.dataset.id, entity: "Main", period: "2026-04" }]);
    const st = await call("maker", "GET", "/operate/fpa/statement?from=2026-04&to=2026-04");
    expect(st.json.rows.find((r: { key: string }) => r.key === "total_revenue").total).toBe(9_500_000);
    const id = first.json.dataset.id;
    expect((await call("maker", "POST", `/operate/fpa/datasets/${id}/submit`, {})).status).toBe(200);
    expect((await call("maker", "POST", `/operate/fpa/datasets/${id}/approve`, {})).status).toBe(403);
    expect((await call("approver", "POST", `/operate/fpa/datasets/${id}/approve`, { reason: "Tied to bank" })).status).toBe(200);
    expect((await call("approver", "POST", `/operate/fpa/datasets/${id}/lock`, {})).json.status).toBe("locked");
    const blocked = await call("maker", "POST", "/operate/fpa/datasets", { csv: "Account,Jan-26\n4000 Revenue,1\n" });
    expect(blocked.status).toBe(409);
    expect(blocked.json.detail).toMatch(/locked/);
    expect((await call("maker", "DELETE", `/operate/fpa/datasets/${id}`)).status).toBe(409);
  });

  it("compares to the approved budget, forecasts, and pushes insights", async () => {
    await call("maker", "POST", "/operate/fpa/datasets", { csv: ACTUALS });
    const budget = await call("maker", "POST", "/operate/fpa/datasets", { csv: BUDGET, kind: "budget", name: "Budget 2026" });
    expect((await call("maker", "GET", "/operate/fpa/variance")).status).toBe(404);
    await call("maker", "POST", `/operate/fpa/datasets/${budget.json.dataset.id}/submit`, {});
    await call("colleague", "POST", `/operate/fpa/datasets/${budget.json.dataset.id}/approve`, {});
    const v = await call("maker", "GET", "/operate/fpa/variance");
    expect(v.status).toBe(200);
    const rev = v.json.rows.find((r: { key: string }) => r.key === "total_revenue");
    expect(rev).toMatchObject({ actual: 40_500_000, budget: 42_000_000, favourable: false });
    const fc = await call("maker", "POST", "/operate/fpa/forecast", { months: 3, drivers: { revenue_growth_pct: 2 }, save_as: "Q2 outlook" });
    expect(fc.status).toBe(200);
    expect(fc.json.periods).toEqual(["2026-05", "2026-06", "2026-07"]);
    expect(fc.json.saved.kind).toBe("forecast");
    const ins = await call("maker", "GET", "/operate/fpa/insights");
    const ids = ins.json.map((i: { id: string }) => i.id);
    expect(ids).toEqual(expect.arrayContaining(["stale", "unmapped", "trend-6000"]));
  });
});

describe("cases", () => {
  it("runs an offboarding case from evidence to a prepared, idempotent proposal", async () => {
    const created = await call("maker", "POST", "/operate/cases", {
      module: "ops",
      kind: "leaver-offboarding",
      title: "Leaver EMP-104",
      data: { facts: { employee_ref: "EMP-104", last_day: "2026-10-01", manager_ref: "M-7", privileged_access: "no", accounts_disabled: "no", equipment_returned: "yes", handover_done: "yes", final_pay_confirmed: "yes" } },
    });
    expect(created.status).toBe(201);
    expect(created.json.state).toBe("needs-evidence");
    let k = await call("maker", "POST", `/operate/cases/${created.json.id}/evidence`, { source: "hris", record_id: "EMP-104", note: "Leaver form" });
    expect(k.json.state).toBe("review-required");
    k = await call("maker", "PUT", `/operate/cases/${created.json.id}`, { expected_revision: k.json.revision, data: { facts: { accounts_disabled: "yes" } } });
    expect(k.json.state).toBe("ready-for-approval");
    expect((await call("maker", "PUT", `/operate/cases/${created.json.id}`, { expected_revision: 1, title: "stale" })).status).toBe(409);
    // The maker evaluated it, so the maker cannot approve it even holding approve rights.
    expect((await call("maker", "POST", `/operate/cases/${k.json.id}/action`, { action: "approve", reason: "ok" })).status).toBe(403);
    k = await call("approver", "POST", `/operate/cases/${k.json.id}/action`, { action: "approve", reason: "Checked in IdP" });
    expect(k.json.state).toBe("approved");
    expect((await call("approver", "POST", `/operate/cases/${k.json.id}/action`, { action: "prepare" })).status).toBe(403);
    k = await call("maker", "POST", `/operate/cases/${k.json.id}/action`, { action: "prepare" });
    expect(k.json.state).toBe("prepared");
    expect(k.json.data.task.mode).toBe("proposal-only");
    expect((await call("maker", "POST", `/operate/cases/${k.json.id}/action`, { action: "prepare" })).status).toBe(409);
    const tasks = await call("maker", "GET", "/operate/tasks");
    expect(tasks.json).toHaveLength(1);
    expect((await call("other", "GET", `/operate/cases/${k.json.id}`)).status).toBe(404);
    const history = await call("maker", "GET", `/operate/audit?entity_type=case&entity_id=${k.json.id}`);
    expect(history.json.map((h: { event: string }) => h.event)).toEqual(["prepare", "approve", "edited", "evidence added", "raised"]);
  });

  it("raises joiner, mover and leaver cases from an HR export once, leaving gaps visible", async () => {
    const day = (n: number) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
    const csv = `Employee ID,Event,Effective Date,Manager ID,Job Title\nH-1,Hire,${day(10)},M-1,Analyst\nH-2,Transfer,${day(3)},M-2,Lead\nH-3,Resignation,${day(5)},M-3,\n`;
    const preview = await call("maker", "POST", "/operate/hris/import", { csv });
    expect(preview.json).toMatchObject({ committed: false });
    expect(preview.json.to_create).toHaveLength(3);
    expect((await call("maker", "GET", "/operate/cases?module=ops")).json.filter((k: { title: string }) => /^(Joiner|Mover|Leaver) H-/.test(k.title))).toHaveLength(0);
    const done = await call("maker", "POST", "/operate/hris/import", { csv, commit: true });
    expect(done.status).toBe(201);
    expect(done.json.created).toHaveLength(3);
    const cases = (await call("maker", "GET", "/operate/cases?module=ops")).json.filter((k: { title: string }) => /^(Joiner|Mover|Leaver) H-/.test(k.title));
    expect(cases.map((k: { state: string }) => k.state)).toEqual(["needs-evidence", "needs-evidence", "needs-evidence"]);
    const again = await call("maker", "POST", "/operate/hris/import", { csv, commit: true });
    expect(again.json.created).toHaveLength(0);
    expect(again.json.already_raised).toHaveLength(3);
    expect((await call("other", "GET", "/operate/cases?module=ops")).json.filter((k: { title: string }) => /H-/.test(k.title))).toHaveLength(0);
  });

  it("accepts a Sage HR payload and rejects unknown systems", async () => {
    const day = (n: number) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
    expect((await call("maker", "POST", "/operate/hris/import", { system: "workday", payload: [] })).status).toBe(422);
    const r = await call("maker", "POST", "/operate/hris/import", { system: "sage-hr", payload: { data: [{ id: "SG-1", employment_start_date: day(6), position: "Clerk" }] }, commit: true });
    expect(r.status).toBe(201);
    expect(r.json).toMatchObject({ system: "sage-hr", created: [expect.any(String)] });
  });

  it("enforces change control and freeze windows", async () => {
    await call("maker", "PUT", "/operate/settings", { freezes: [{ name: "Quarter end", start: "2030-03-28T00:00:00Z", end: "2030-04-02T00:00:00Z" }] });
    const ch = await call("maker", "POST", "/operate/cases", {
      module: "change",
      title: "Upgrade payroll connector",
      data: { system: "Payroll", description: "Vendor v5", production: true, has_rollback_plan: true, rollback_plan: "Reinstall v4", tested: true, test_evidence: "UAT", window_start: "2030-03-30T20:00:00Z", window_end: "2030-03-30T21:00:00Z" },
    });
    expect(ch.json.state).toBe("draft");
    const frozen = await call("maker", "POST", `/operate/cases/${ch.json.id}/action`, { action: "submit" });
    expect(frozen.status).toBe(422);
    expect(frozen.json.detail).toMatch(/Quarter end/);
    const moved = await call("maker", "PUT", `/operate/cases/${ch.json.id}`, { data: { window_start: "2030-04-05T20:00:00Z", window_end: "2030-04-05T21:00:00Z" } });
    const sub = await call("maker", "POST", `/operate/cases/${moved.json.id}/action`, { action: "submit" });
    expect(sub.json.state).toBe("awaiting-approval");
    expect((await call("maker", "POST", `/operate/cases/${sub.json.id}/action`, { action: "approve", reason: "mine" })).status).toBe(403);
    const ok = await call("approver", "POST", `/operate/cases/${sub.json.id}/action`, { action: "approve", reason: "CAB 14" });
    expect(ok.json.state).toBe("approved");
    const early = await call("maker", "POST", `/operate/cases/${ok.json.id}/action`, { action: "start" });
    expect(early.status).toBe(422);
    const detail = await call("maker", "GET", `/operate/cases/${ok.json.id}`);
    expect(detail.json.risk).toMatchObject({ level: "low", approvals_required: 1 });
  });

  it("keeps RAID honest: decisions are immutable, red risks escalate", async () => {
    const risk = await call("maker", "POST", "/operate/cases", { module: "raid", kind: "risk", title: "Key supplier insolvency", owner: "api-key:maker", data: { likelihood: 4, impact: 5 } });
    expect(risk.json.state).toBe("open");
    const overview = await call("maker", "GET", "/operate/overview");
    expect(overview.json.raid.red).toBe(1);
    expect(overview.json.raid.escalations[0].escalate).toContain("Red with no mitigation");
    expect((await call("maker", "POST", `/operate/cases/${risk.json.id}/action`, { action: "accept", reason: "fine" })).status).toBe(403);
    const dec = await call("maker", "POST", "/operate/cases", { module: "raid", kind: "decision", title: "Dual-source packaging", data: { decision: "Add a second supplier by Q1", decided_by: "COO" } });
    expect(dec.json.state).toBe("recorded");
    expect((await call("maker", "PUT", `/operate/cases/${dec.json.id}`, { title: "rewrite history" })).status).toBe(409);
  });
});

describe("data quality", () => {
  it("profiles against the last load and opens one issue when a feed breaks", async () => {
    const src = await call("maker", "POST", "/operate/data/sources", { name: "Sales ledger", expectations: { unique_columns: "invoice", required_columns: ["invoice", "amount"] } });
    const good = await call("maker", "POST", `/operate/data/sources/${src.json.id}/profile`, { csv: "invoice,date,amount,region\nA1,2026-10-01,10,UK\nA2,2026-10-02,20,US\nA3,2026-10-03,5,UK\n" });
    expect(good.json.result.status).toBe("pass");
    const bad = await call("maker", "POST", `/operate/data/sources/${src.json.id}/profile`, { csv: "invoice,date\nA1,2026-10-04\nA1,2026-10-05\n" });
    expect(bad.json.result.status).toBe("fail");
    expect(bad.json.opened_case).toBeTruthy();
    const again = await call("maker", "POST", `/operate/data/sources/${src.json.id}/profile`, { csv: "invoice,date\nA1,2026-10-04\n" });
    expect(again.json.opened_case).toBeNull();
    const cases = await call("maker", "GET", "/operate/cases?module=data&open=true");
    expect(cases.json).toHaveLength(1);
  });
});
