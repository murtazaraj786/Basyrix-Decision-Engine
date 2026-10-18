import { describe, expect, it } from "vitest";
import { normalisePeriod, parseCsv, parseMoney } from "../src/csv";
import {
  DEFAULT_ACCOUNTS,
  DEFAULT_DRIVERS,
  aggregate,
  budgetVsActual,
  forecast,
  insights,
  parseLedger,
  profitAndLoss,
  suggestMapping,
  type Line,
} from "../src/fpa";
import { assessChange, collisions, transitionChange, type ChangeData } from "../src/change";
import { assessRaid, transitionRaid, type RaidData } from "../src/raid";
import { assessQuality, profileCsv } from "../src/dataq";
import { PACK_BY_ID, coerceFacts, evaluatePack, prepareCase, reviewCase, type Evidence } from "../src/packs";

describe("csv", () => {
  it("reads BOM, semicolons, quotes and CRLF", () => {
    const t = parseCsv('﻿Account;Amount\r\n"Rent; office";"1.234,56"\r\n\r\nSales;100\r\n');
    expect(t.headers).toEqual(["Account", "Amount"]);
    expect(t.rows).toEqual([["Rent; office", "1.234,56"], ["Sales", "100"]]);
  });
  it("normalises periods and refuses to guess", () => {
    expect(normalisePeriod("2026-03-31")).toBe("2026-03");
    expect(normalisePeriod("Mar-26")).toBe("2026-03");
    expect(normalisePeriod("September 2026")).toBe("2026-09");
    expect(normalisePeriod("31/03/2026")).toBe("2026-03");
    expect(normalisePeriod("2026M04")).toBe("2026-04");
    expect(normalisePeriod("46112")).toBe("2026-03");
    expect(normalisePeriod("Q1")).toBeNull();
    expect(normalisePeriod("2026-13")).toBeNull();
  });
  it("parses money in minor units", () => {
    expect(parseMoney("£1,234.56")).toBe(123456);
    expect(parseMoney("(500)")).toBe(-50000);
    expect(parseMoney("1.234,50")).toBe(123450);
    expect(parseMoney("250 CR")).toBe(-25000);
    expect(parseMoney("100-")).toBe(-10000);
    expect(parseMoney("abc")).toBeNull();
    expect(parseMoney("")).toBeNull();
  });
});

describe("fpa", () => {
  const learned = new Map<string, string>();
  it("suggests mappings with confidence and leaves unknowns unmapped", () => {
    expect(suggestMapping("6300 Office rent", DEFAULT_ACCOUNTS, learned)).toMatchObject({ code: "6300", method: "code" });
    expect(suggestMapping("Staff salaries", DEFAULT_ACCOUNTS, learned).code).toBe("6000");
    expect(suggestMapping("AWS hosting", DEFAULT_ACCOUNTS, learned).code).toBe("5100");
    expect(suggestMapping("Intercompany sales to US", DEFAULT_ACCOUNTS, learned).code).toBe("4900");
    const odd = suggestMapping("Zzyzx", DEFAULT_ACCOUNTS, learned);
    expect(odd.confidence).toBeLessThan(0.75);
    expect(suggestMapping("Zzyzx", DEFAULT_ACCOUNTS, new Map([["zzyzx", "6900"]]))).toMatchObject({ code: "6900", method: "learned", confidence: 1 });
  });

  it("parses long debit/credit exports and wide month-per-column sheets", () => {
    const long = parseLedger("Date,Account,Debit,Credit\n2026-01-31,Sales,,1000.00\n2026-01-31,Rent,250,\nTotal,,250,1000\n2026-01-31,Rent,bad,\n", { entity: "UK", currency: "GBP" });
    expect(long.convention).toBe("debit_positive");
    expect(long.lines).toHaveLength(2);
    expect(long.lines[0]).toMatchObject({ source_account: "Sales", period: "2026-01", amount_minor: -100000 });
    expect(long.rejected.map((r) => r.reason)).toEqual(["no account", "no readable amount"]);
    const wide = parseLedger("Account,Jan-26,Feb-26,Mar-26\nRevenue,1000,1100,\nSalaries,500,500,520\nTotal,1500,1600,520\n", { entity: "UK", currency: "GBP" });
    expect(wide.period_columns).toEqual(["Jan-26", "Feb-26", "Mar-26"]);
    expect(wide.lines).toHaveLength(5);
    expect(wide.rejected[0].reason).toMatch(/subtotal/);
  });

  const line = (code: string | null, period: string, amount: number, extra: Partial<Line> = {}): Line => ({
    dataset_id: "d1",
    entity: "UK",
    source_account: code ?? "mystery",
    account_code: code,
    period,
    amount_minor: amount,
    currency: "GBP",
    convention: "natural",
    ...extra,
  });

  it("builds a P&L that reconciles, eliminates intercompany and flags missing FX", () => {
    const lines = [
      line("4000", "2026-01", 1_000_000),
      line("5000", "2026-01", 300_000),
      line("6000", "2026-01", 400_000),
      line("6400", "2026-01", 50_000),
      line("7000", "2026-01", 20_000),
      line("8000", "2026-01", 40_000),
      line(null, "2026-01", 10_000),
      line("4900", "2026-01", 99_999),
      line("4000", "2026-01", 100_000, { currency: "USD", entity: "US" }),
      line("4000", "2026-01", 1_000, { currency: "EUR", entity: "IE" }),
      line("4000", "2026-01", -500_000, { convention: "debit_positive" }),
    ];
    const { buckets, issues, eliminated_minor } = aggregate(lines, DEFAULT_ACCOUNTS, { groupCurrency: "GBP", fx: [{ currency: "USD", period: "2026-01", rate: 0.8 }], consolidated: true });
    expect(eliminated_minor).toBe(99_999);
    expect(issues).toEqual([{ kind: "missing_fx", currency: "EUR", period: "2026-01", amount_minor: 1_000 }]);
    const pl = profitAndLoss(buckets, ["2026-01"]);
    const v = (k: string) => pl.find((r) => r.key === k)!.total;
    expect(v("total_revenue")).toBe(1_000_000 + 80_000 + 500_000);
    expect(v("gross_profit")).toBe(1_580_000 - 300_000);
    expect(v("ebitda")).toBe(1_280_000 - 450_000);
    expect(v("net_profit")).toBe(830_000 - 20_000 - 40_000);
    expect(v("unmapped")).toBe(10_000);
  });

  it("signs variances the way finance reads them and forecasts from drivers", () => {
    const actual = profitAndLoss(aggregate([line("4000", "2026-01", 900), line("6000", "2026-01", 600)], DEFAULT_ACCOUNTS, { groupCurrency: "GBP", fx: [], consolidated: false }).buckets, ["2026-01"]);
    const budget = profitAndLoss(aggregate([line("4000", "2026-01", 1000), line("6000", "2026-01", 500)], DEFAULT_ACCOUNTS, { groupCurrency: "GBP", fx: [], consolidated: false }).buckets, ["2026-01"]);
    const bva = budgetVsActual(actual, budget, ["2026-01"]);
    expect(bva.find((r) => r.key === "4000")).toMatchObject({ variance: -100, favourable: false, variance_pct: -10 });
    expect(bva.find((r) => r.key === "6000")).toMatchObject({ variance: 100, favourable: false });
    expect(bva.find((r) => r.key === "net_profit")).toMatchObject({ variance: -200, favourable: false });
    const base = aggregate([line("4000", "2026-01", 10_000), line("5000", "2026-01", 4_000), line("6000", "2026-01", 3_000)], DEFAULT_ACCOUNTS, { groupCurrency: "GBP", fx: [], consolidated: false }).buckets;
    const fc = forecast(base, ["2026-01"], "2026-02", 2, { ...DEFAULT_DRIVERS, revenue_growth_pct: 10, hires: [{ from: "2026-03", count: 2, monthly_cost_minor: 500 }] });
    const get = (code: string) => fc.find((b) => b.code === code)!.values;
    expect(get("4000")).toEqual({ "2026-02": 11_000, "2026-03": 12_100 });
    expect(get("5000")["2026-03"]).toBe(4_840);
    expect(get("6000")).toEqual({ "2026-02": 3_000, "2026-03": 4_000 });
  });

  it("pushes insights: staleness, unmapped, FX, variance, runway", () => {
    const periods = ["2026-01", "2026-02", "2026-03", "2026-04"];
    const lines = periods.flatMap((p, i) => [line("4000", p, 100_000), line("6000", p, i === 3 ? 300_000 : 150_000)]);
    const actual = profitAndLoss(aggregate(lines, DEFAULT_ACCOUNTS, { groupCurrency: "GBP", fx: [], consolidated: false }).buckets, periods);
    const budget = profitAndLoss(aggregate(periods.flatMap((p) => [line("4000", p, 100_000), line("6000", p, 150_000)]), DEFAULT_ACCOUNTS, { groupCurrency: "GBP", fx: [], consolidated: false }).buckets, periods);
    const out = insights({
      actual,
      actualPeriods: periods,
      budget: { rows: budget, name: "Budget 2026" },
      cashBalance: 500_000,
      unmapped: { lines: 2, amount_minor: 50_000, total_minor: 1_000_000 },
      fxIssues: [{ kind: "missing_fx", currency: "USD", period: "2026-04", amount_minor: 1 }],
      today: "2026-10-17",
      thresholds: { variance_abs_minor: 10_000, variance_pct: 5 },
      currency: "GBP",
    });
    const ids = out.map((i) => i.id);
    expect(ids).toEqual(expect.arrayContaining(["stale", "unmapped", "fx-USD-2026-04", "var-6000", "trend-6000", "runway"]));
    expect(out[0].severity).toBe("critical");
    expect(out.find((i) => i.id === "runway")!.title).toMatch(/^5\.0 months/);
  });
});

describe("change control", () => {
  const base: ChangeData = {
    title: "Rotate database credentials",
    description: "Quarterly rotation",
    type: "normal",
    system: "Billing DB",
    production: true,
    data_change: false,
    security_impact: true,
    customer_facing: false,
    affected_users: 0,
    has_rollback_plan: true,
    rollback_plan: "Restore previous secret version",
    tested: true,
    test_evidence: "Staging run 14 Oct",
    window_start: "2026-10-20T22:00:00Z",
    window_end: "2026-10-20T23:00:00Z",
    approvals: [],
  };
  const ctx = { now: "2026-10-17T10:00:00Z", freezes: [] };
  const alice = { id: "alice", canApprove: true };
  const bob = { id: "bob", canApprove: true };
  const carol = { id: "carol", canApprove: true };

  it("scores risk and sets approvals", () => {
    expect(assessChange(base)).toMatchObject({ level: "medium", approvals_required: 1 });
    expect(assessChange({ ...base, has_rollback_plan: false, customer_facing: true, affected_users: 5000 })).toMatchObject({ level: "high", approvals_required: 2 });
    expect(assessChange({ ...base, type: "standard", production: false, security_impact: false })).toMatchObject({ level: "low", approvals_required: 0 });
  });

  it("enforces separation of duties, two approvers when high, freezes and windows", () => {
    const high = { ...base, has_rollback_plan: false, rollback_plan: undefined, customer_facing: true, affected_users: 5000 };
    let t = transitionChange({ state: "draft", data: high, owner: "alice" }, "submit", alice, {}, ctx);
    expect(t.state).toBe("awaiting-approval");
    expect(() => transitionChange({ state: t.state, data: t.data, owner: "alice" }, "approve", alice, { reason: "ok" }, ctx)).toThrow(/someone else/);
    t = transitionChange({ state: t.state, data: t.data, owner: "alice" }, "approve", bob, { reason: "Reviewed" }, ctx);
    expect(t.state).toBe("awaiting-approval");
    expect(() => transitionChange({ state: t.state, data: t.data, owner: "alice" }, "approve", bob, { reason: "again" }, ctx)).toThrow(/already/);
    t = transitionChange({ state: t.state, data: t.data, owner: "alice" }, "approve", carol, { reason: "Reviewed" }, ctx);
    expect(t.state).toBe("approved");
    expect(() => transitionChange({ state: "approved", data: t.data, owner: "alice" }, "start", alice, {}, ctx)).toThrow(/window opens/);
    const started = transitionChange({ state: "approved", data: t.data, owner: "alice" }, "start", alice, {}, { ...ctx, now: "2026-10-20T22:05:00Z" });
    const done = transitionChange({ state: started.state, data: started.data, owner: "alice" }, "complete", alice, { notes: "Done" }, ctx);
    expect(() => transitionChange({ state: done.state, data: done.data, owner: "alice" }, "close", alice, {}, ctx)).toThrow(/post-implementation review/);
    const freeze = [{ name: "Year-end", start: "2026-10-20T00:00:00Z", end: "2026-10-21T00:00:00Z" }];
    expect(() => transitionChange({ state: "draft", data: base, owner: "alice" }, "submit", alice, {}, { ...ctx, freezes: freeze })).toThrow(/Year-end/);
    expect(() => transitionChange({ state: "draft", data: { ...base, window_start: undefined }, owner: "alice" }, "submit", alice, {}, ctx)).toThrow(/change window/);
  });

  it("lets emergencies start and demands retrospective approval before close", () => {
    const em = { ...base, type: "emergency" as const, window_start: undefined, window_end: undefined };
    const s = transitionChange({ state: "draft", data: em, owner: "alice" }, "submit", alice, {}, ctx);
    expect(s.state).toBe("in-progress");
    const c = transitionChange({ state: s.state, data: s.data, owner: "alice" }, "complete", alice, {}, ctx);
    const r = transitionChange({ state: c.state, data: c.data, owner: "alice" }, "review", alice, {}, ctx);
    expect(() => transitionChange({ state: r.state, data: r.data, owner: "alice" }, "close", alice, { notes: "fine" }, ctx)).toThrow(/retrospective/);
    const a = transitionChange({ state: r.state, data: r.data, owner: "alice" }, "approve", bob, { reason: "Justified" }, ctx);
    expect(transitionChange({ state: a.state, data: a.data, owner: "alice" }, "close", alice, { notes: "Root cause fixed" }, ctx).state).toBe("closed");
  });

  it("finds collisions on the same system", () => {
    expect(collisions({ id: "a", data: base }, [{ id: "b", state: "approved", data: { ...base, system: "billing db " } }, { id: "c", state: "closed", data: base }])).toEqual(["b"]);
  });
});

describe("raid", () => {
  const risk: RaidData = { title: "Vendor delay", description: "", owner: "alice", likelihood: 4, impact: 4, history: [] };
  it("scores and escalates", () => {
    expect(assessRaid("risk", "open", risk, "2026-10-17")).toMatchObject({ score: 16, rag: "red", escalate: ["Red with no mitigation"] });
    expect(assessRaid("risk", "open", { ...risk, owner: undefined, mitigation: "Second vendor", due: "2026-10-01" }, "2026-10-17").escalate).toEqual(["No owner", "Overdue since 2026-10-01"]);
  });
  it("needs an independent approver to accept a red risk and freezes decisions", () => {
    expect(() => transitionRaid({ kind: "risk", state: "open", data: risk }, "accept", { id: "alice", canApprove: true }, { reason: "fine" }, "2026-10-17")).toThrow(/owner cannot/);
    expect(transitionRaid({ kind: "risk", state: "open", data: risk }, "accept", { id: "bob", canApprove: true }, { reason: "Board accepted" }, "2026-10-17").state).toBe("accepted");
    expect(() => transitionRaid({ kind: "decision", state: "recorded", data: risk }, "close", { id: "bob", canApprove: true }, { reason: "x" }, "2026-10-17")).toThrow(/cannot change/);
  });
});

describe("data quality", () => {
  it("profiles, checks expectations and detects drift", () => {
    const prev = profileCsv("invoice,date,amount,region\nA1,2026-10-01,10,UK\nA2,2026-10-02,20,UK\nA3,2026-10-03,30,US\nA4,2026-10-04,40,US\n");
    const csv = "invoice,date,amount\nA1,2026-08-01,10\nA1,2026-08-02,x\n";
    const p = profileCsv(csv);
    expect(p.columns.map((c) => c.type)).toEqual(["text", "date", "text"]);
    const r = assessQuality(p, parseCsv(csv), { freshness_days: 30, unique_columns: ["invoice"], required_columns: ["amount"] }, prev, "2026-10-17");
    expect(r.status).toBe("fail");
    const checks = r.findings.map((f) => f.check);
    expect(checks).toEqual(expect.arrayContaining(["unique", "freshness", "drift", "volume"]));
    expect(r.findings.find((f) => f.detail.includes("removed"))!.detail).toMatch(/region/);
    expect(r.score).toBeLessThan(50);
    const ok = assessQuality(prev, parseCsv("invoice\n"), {}, null, "2026-10-17");
    expect(ok.status).toBe("pass");
  });
});

describe("ops packs", () => {
  const now = "2026-10-17T09:00:00Z";
  const ev: Evidence[] = [{ id: "e1", source: "hris", record_id: "EMP-1", observed_at: "2026-10-16T09:00:00Z", expires_at: "2026-10-30T00:00:00Z", added_by: "alice" }];
  it("names what is missing, then the reasons, then is ready", () => {
    const pack = PACK_BY_ID.get("leaver-offboarding")!;
    const partial = coerceFacts(pack, { employee_ref: "EMP-1", last_day: "2026-10-10", manager_ref: "M-1", privileged_access: "no" });
    const e1 = evaluatePack(pack, partial, ev, "alice", now);
    expect(e1.state).toBe("needs-evidence");
    expect(e1.missing).toContain("Accounts disabled");
    const facts = coerceFacts(pack, { ...partial, accounts_disabled: "no", equipment_returned: "yes", handover_done: "yes", final_pay_confirmed: "yes" });
    const e2 = evaluatePack(pack, facts, ev, "alice", now);
    expect(e2).toMatchObject({ state: "review-required", reasons: ["Accounts still active after the last day"] });
    const e3 = evaluatePack(pack, { ...facts, accounts_disabled: true }, ev, "alice", now);
    expect(e3.state).toBe("ready-for-approval");
    expect(evaluatePack(pack, { ...facts, accounts_disabled: true }, [{ ...ev[0], expires_at: "2026-10-01T00:00:00Z" }], "alice", now).state).toBe("needs-evidence");
  });
  it("flags access carried over by a mover and bounds access kept for handover", () => {
    const pack = PACK_BY_ID.get("mover-transfer")!;
    const base = { employee_ref: "EMP-2", effective_date: "2026-10-01", old_manager_ref: "M-1", new_manager_ref: "M-2", new_access_profile: "finance-analyst", new_manager_approved: "yes", new_access_granted: "yes", old_access_removed: "no", privileged_access: "no", payroll_updated: "yes" };
    const facts = coerceFacts(pack, base);
    expect(evaluatePack(pack, facts, ev, "alice", now).reasons).toEqual(["Previous role access still in place after the effective date with no end date"]);
    const kept = (end: string) => evaluatePack(pack, { ...facts, retained_access_end: end }, ev, "alice", now);
    expect(kept("2026-10-25").reasons).toEqual([]);
    expect(kept("2026-10-25").state).toBe("ready-for-approval");
    expect(kept("2026-10-10").reasons).toEqual(["Access kept for handover is past its end date"]);
    expect(kept("2026-12-01").reasons).toEqual(["Access kept for handover runs more than 30 days"]);
    const risky = evaluatePack(pack, { ...facts, old_access_removed: true, new_manager_approved: false, privileged_access: true, new_manager_ref: "M-1" }, ev, "alice", now);
    expect(risky.reasons).toHaveLength(3);
  });
  it("needs a separate reviewer, exceptions are explicit, tasks are idempotent proposals", () => {
    const pack = PACK_BY_ID.get("invoice-review")!;
    const facts = coerceFacts(pack, { supplier_id: "S1", invoice_id: "INV-9", purchase_order_id: "PO-2", invoice_minor: "1,200.00", order_minor: "1200", received_minor: "1200", currency: "gbp", duplicate: false, bank_verified: false });
    const evaluation = evaluatePack(pack, facts, ev, "alice", now);
    expect(evaluation.reasons).toEqual(["Supplier bank details not verified"]);
    const data = { pack: pack.id, title: "INV-9", facts, evidence: ev, evaluation };
    expect(() => reviewCase("review-required", data, { id: "alice", canApprove: true }, "approve", "ok", true, now)).toThrow(/someone else/);
    expect(() => reviewCase("review-required", data, { id: "bob", canApprove: true }, "approve", "ok", false, now)).toThrow(/exception/);
    const approved = reviewCase("review-required", data, { id: "bob", canApprove: true }, "approve", "Called supplier on known number", true, now);
    expect(approved.data.review!.exception).toBe(true);
    const p1 = prepareCase("t1", "c1", 4, approved.state, approved.data, "alice", now);
    const p2 = prepareCase("t1", "c1", 4, approved.state, approved.data, "alice", "2026-10-17T10:00:00Z");
    expect(p1.task.dedupe_key).toBe(p2.task.dedupe_key);
    expect(p1.task.mode).toBe("proposal-only");
  });
});
