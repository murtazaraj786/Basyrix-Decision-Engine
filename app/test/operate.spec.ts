import { expect, test, type Page, type Route } from "@playwright/test";

// Business Operations (operate.html) against a stubbed operate-api. The stubs return the shapes
// services/operate-api returns, so these pin the page's behaviour, not the server's rules (those
// are covered by services/operate-api/test).

const NOW = "2026-10-17T09:00:00.000Z";
const statementRows = (periods: string[]) => {
  const v = (n: number) => Object.fromEntries(periods.map((p) => [p, n]));
  const sum = (n: number) => n * periods.length;
  return [
    { key: "4000", label: "Revenue", kind: "line", type: "revenue", values: v(12_000_000), total: sum(12_000_000) },
    { key: "total_revenue", label: "Total revenue", kind: "subtotal", type: "revenue", values: v(12_000_000), total: sum(12_000_000) },
    { key: "5000", label: "Cost of sales", kind: "line", type: "cogs", values: v(3_600_000), total: sum(3_600_000) },
    { key: "total_cogs", label: "Total cost of sales", kind: "subtotal", type: "cogs", values: v(3_600_000), total: sum(3_600_000) },
    { key: "gross_profit", label: "Gross profit", kind: "total", values: v(8_400_000), total: sum(8_400_000) },
    { key: "6000", label: "Salaries and wages", kind: "line", type: "opex", values: v(4_800_000), total: sum(4_800_000) },
    { key: "group_People", label: "People total", kind: "group", type: "opex", values: v(4_800_000), total: sum(4_800_000) },
    { key: "total_opex", label: "Total operating costs", kind: "subtotal", type: "opex", values: v(4_800_000), total: sum(4_800_000) },
    { key: "ebitda", label: "EBITDA", kind: "total", values: v(3_600_000), total: sum(3_600_000) },
    { key: "net_profit", label: "Net profit", kind: "total", values: v(3_600_000), total: sum(3_600_000) },
    { key: "unmapped", label: "Unmapped (not in any line above)", kind: "line", type: "unmapped", values: v(100_000), total: sum(100_000) },
  ];
};

const leaver = {
  id: "OPS-1a2b3c4d",
  module: "ops",
  kind: "leaver-offboarding",
  state: "ready-for-approval",
  title: "Leaver EMP-104",
  owner: null,
  due: null,
  priority: null,
  created_by: "api-key:maker",
  created_at: NOW,
  updated_at: NOW,
  revision: 3,
  data: {
    pack: "leaver-offboarding",
    title: "Leaver EMP-104",
    facts: { employee_ref: "EMP-104", last_day: "2026-10-10", manager_ref: "M-7", privileged_access: false, accounts_disabled: true, equipment_returned: true, handover_done: true, final_pay_confirmed: true },
    evidence: [{ id: "ev-1", source: "hris", record_id: "EMP-104", observed_at: NOW, expires_at: "2026-11-16T09:00:00.000Z", added_by: "api-key:maker" }],
    evaluation: { state: "ready-for-approval", missing: [], reasons: [], stale_evidence: [], evaluated_at: NOW, evaluated_by: "api-key:maker", policy_version: "operate-packs/1.0.0" },
  },
  pack: {
    id: "leaver-offboarding",
    name: "Leaver offboarding",
    domain: "hr",
    action_label: "Prepare access revocation",
    fields: [
      { key: "employee_ref", label: "Employee reference", type: "id" },
      { key: "last_day", label: "Last working day", type: "date" },
      { key: "accounts_disabled", label: "Accounts disabled", type: "bool" },
    ],
  },
  history: [{ at: NOW, actor: "api-key:maker", event: "raised" }],
};

async function stub(page: Page, opts: { write: boolean; approve: boolean; me?: string }) {
  const posted: Array<{ path: string; body: unknown }> = [];
  await page.route("**/auth/**", (r) => r.fulfill({ status: 401, json: { detail: "sign in" } }));
  await page.route("**/operate/**", async (route: Route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    if (req.method() !== "GET") posted.push({ path, body: req.postDataJSON() });
    const json = (body: unknown, status = 200) => route.fulfill({ status, json: body });
    if (path === "/operate/overview")
      return json({
        company: "Northwind Ltd",
        currency: "GBP",
        awaiting_approval: [{ id: leaver.id, module: "ops", kind: leaver.kind, state: leaver.state, title: leaver.title, updated_at: NOW }],
        ops: { "ready-for-approval": 1, "needs-evidence": 2 },
        change: { "awaiting-approval": 1 },
        raid: { open: 3, red: 1, escalations: [{ id: "RAID-9", title: "Key supplier insolvency", kind: "risk", escalate: ["Red with no mitigation"] }] },
        data: { sources: 1, failing: [], open_cases: 0 },
        fpa: { datasets: 1, insights: [{ id: "var-6000", severity: "warn", title: "Salaries and wages behind Budget 2026 year to date", detail: "£192,000 actual against £160,000 budgeted.", view: "variance", amount_minor: -3_200_000 }] },
        upcoming_changes: [{ id: "CHANGE-1", title: "Upgrade payroll connector", state: "approved", window_start: "2026-10-20T20:00:00.000Z", system: "Payroll" }],
        recent_tasks: [],
        can: { write: opts.write, approve: opts.approve, execute: opts.write },
        you: opts.me ?? "api-key:approver",
      });
    if (path === "/operate/fpa/statement") {
      const periods = ["2026-06", "2026-07", "2026-08", "2026-09"];
      return json({ periods, rows: statementRows(periods), datasets: [], issues: [], eliminated_minor: 0, entities: ["Main"], currency: "GBP", reconciliation: { ties: true, eliminated_minor: 0, excluded_fx_minor: 0 } });
    }
    if (path === "/operate/fpa/preview")
      return json({ columns: { account: "Account", period: "one column per month" }, convention: "natural", period_columns: ["Sep-26"], lines: 2, periods: ["2026-09"], entities: ["Main"], currencies: ["GBP"], rejected: [], rejected_count: 0, unmapped: 1, mapping: [{ source_key: "revenue", source: "Revenue", code: "4000", confidence: 0.9, amount_minor: 100, is_new: true }, { source_key: "zzyzx", source: "Zzyzx", code: null, suggested: "6900", confidence: 0.3, amount_minor: 50, is_new: true }], sample: [] });
    if (path === "/operate/cases/" + leaver.id) return json(leaver);
    if (path === `/operate/cases/${leaver.id}/action`) return json({ ...leaver, state: "approved", revision: 4 });
    if (path === "/operate/cases") return json([leaver]);
    if (path === "/operate/packs") return json([{ id: "leaver-offboarding", name: "Leaver offboarding", summary: "Access revoked by the last day.", domain: "hr", fields: leaver.pack.fields, action: "prepare-access-revocation", actionLabel: "Prepare access revocation" }]);
    return json([]);
  });
  return posted;
}

for (const width of [1440, 390]) {
  test(`operate.html at ${width}px: overview, P&L and nothing scrolls sideways`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await stub(page, { write: true, approve: true });
    await page.goto("/operate.html");
    await expect(page).toHaveTitle("Basyrix | Business Operations");
    await expect(page.locator("#st-waiting")).toHaveText("1");
    await expect(page.locator("#st-red")).toHaveText("1");
    await expect(page.locator("#ov-waiting")).toContainText("Leaver EMP-104");
    await expect(page.locator("#ov-insights")).toContainText("Salaries and wages behind Budget 2026");
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    const tab = page.locator('.tab[data-view="finance"]');
    const box = (await tab.boundingBox())!;
    expect(box.height).toBeGreaterThanOrEqual(width < 860 ? 44 : 32);

    await tab.click();
    await expect(page.locator("#pl-table")).toContainText("Gross profit");
    await expect(page.locator("#pl-table tr.unmapped")).toContainText("Unmapped");
    await expect(page.locator("#pl-recon")).toContainText("Ties to the loaded lines");
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    expect(new URL(page.url()).searchParams.get("view")).toBe("finance");
  });
}

test("loading data: Check the file first, then Load is offered", async ({ page }) => {
  await stub(page, { write: true, approve: false });
  await page.goto("/operate.html?view=finance&sub=load");
  await expect(page.locator("#ld-load")).toBeDisabled();
  await page.locator("#ld-csv").fill("Account,Sep-26\nRevenue,1\nZzyzx,0.5\n");
  await page.locator("#ld-preview").click();
  await expect(page.locator("#ld-result")).toContainText("1 need mapping");
  await expect(page.locator("#ld-result tr.unmapped")).toContainText("suggest 6900");
  await expect(page.locator("#ld-load")).toBeEnabled();
});

test("an approver opens a case from the queue and approves it with a reason and the revision", async ({ page }) => {
  const posted = await stub(page, { write: false, approve: true });
  await page.goto("/operate.html");
  await page.locator("#ov-waiting .item").first().click();
  const drawer = page.locator("#drawer");
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("No open points");
  await expect(drawer.locator(".lane .step.now")).toHaveText("Review");
  expect((await drawer.locator(".lane").boundingBox())!.height).toBeGreaterThan(20);
  await expect(drawer.locator("#drawer-body")).not.toContainText("null");
  await drawer.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.locator("#toast")).toContainText("Give a reason");
  await drawer.locator("textarea").first().fill("Checked in the identity provider");
  await drawer.getByRole("button", { name: "Approve", exact: true }).click();
  await expect.poll(() => posted.find((p) => p.path.endsWith("/action"))?.body).toEqual({ expected_revision: 3, action: "approve", reason: "Checked in the identity provider", exception: false });
  // A view-and-approve role cannot raise work.
  await page.keyboard.press("Escape");
  await expect(page.locator("#cs-new")).toBeDisabled();
});

test("the person who evaluated a case is not offered Approve", async ({ page }) => {
  await stub(page, { write: true, approve: true, me: "api-key:maker" });
  await page.goto("/operate.html?case=" + leaver.id);
  const drawer = page.locator("#drawer");
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("link", { name: "Draft an email" })).toHaveAttribute("href", /mail\.basyrix\.com\/\?compose=1/);
});
