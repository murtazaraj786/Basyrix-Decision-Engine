import { expect, test, type Page, type Route } from "@playwright/test";

// Access (access.html) against a stubbed access-api. The stubs return the shapes rust/access-api
// returns, so these pin the page's behaviour, not the server's rules (those are covered by the
// Rust tests in rust/access-api/tests).

const NOW = Date.parse("2026-12-18T09:00:00.000Z");

async function stub(page: Page, opts: { write: boolean; approve: boolean; posture?: boolean; customers?: boolean; gdap?: boolean }) {
  const sent: Array<{ method: string; path: string; body: unknown }> = [];
  await page.route("**/auth/**", (r) => r.fulfill({ status: 401, json: { detail: "sign in" } }));
  await page.route("**/access/v1/**", async (route: Route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname.replace("/access/v1", "");
    if (req.method() !== "GET") sent.push({ method: req.method(), path, body: req.postData() ? req.postDataJSON() : null });
    const json = (body: unknown, status = 200) => route.fulfill({ status, json: body });
    if (path === "/me") return json({ you: "api-key:maker", can: { write: opts.write, approve: opts.approve } });
    if (path === "/posture/latest" && new URL(req.url()).searchParams.get("customer") === "c-contoso")
      return json({ id: "p9", customer_id: "c-contoso", customer: "Contoso Ltd (fictional)", taken_ms: NOW, score: 88, source: "microsoft-graph Contoso", findings: [{ rule: "IAM-014", severity: "medium", title: "Guest with a directory role", detail: "A guest holds User Administrator.", subject: "ext@partner.test", technique: "T1078" }], warnings: [] });
    if (path === "/posture/latest")
      return opts.posture === false
        ? json({ detail: "no posture snapshot yet" }, 404)
        : json({
            id: "p1", taken_ms: NOW, score: 62, source: "microsoft-graph Production",
            findings: [
              { rule: "IAM-003", severity: "high", title: "Privileged account without MFA", detail: "Global Administrator holder has no registered method.", subject: "ada@example.com", technique: "T1078" },
              { rule: "IAM-021", severity: "critical", title: "GDAP relationship grants Global Administrator", detail: "A partner holds Global Administrator.", subject: "Example MSSP", technique: "T1199" },
              { rule: "IAM-030", severity: "low", title: "Unused group", detail: "No persona uses it.", subject: "SG-OLD", technique: "" },
            ],
            warnings: ["Conditional Access: HTTP 403. Grant the read permission listed in the connector setup."],
          });
    if (path === "/keys")
      return json({
        rotate_after_days: 90,
        keys: [
          { name: "ACCESS_TOKEN_KEY", kind: "encryption key", present: true, previous_present: true, sealed_sign_ins: 1, used_by: [], last_rotated_ms: null, state: "unrecorded", managed_here: true },
          { name: "ACCESS_SECRET_GRAPH_PROD", kind: "application secret", present: true, used_by: ["Production"], last_rotated_ms: NOW - 100 * 86_400_000, state: "due", managed_here: true },
          { name: "Basyrix session verification key", kind: "platform key", present: true, profile: "ML-DSA-87", key_id: "k1", overlap_active: true, used_by: [], last_rotated_ms: null, state: "overlap", managed_here: false },
        ],
      });
    if (path === "/keys/reseal") return json({ total: 1, moved: 1, already_current: 0, failed: [], previous_safe_to_remove_for_this_tenant: true });
    if (path === "/keys/rotated") return json({ recorded: true });
    if (path === "/keys/repoint") return json({ connections: ["Production"], nightly_delivery: false, next: "Press Test." });
    if (path === "/connections" && opts.gdap)
      return json({
        connections: [
          { id: "g1", kind: "gdap-partner", name: "Partner sign-in", config: { tenantId: "x" }, secret_present: true, signed_in: false, last_run_ms: null, last_status: null, last_detail: null },
        ],
        token_key_set: true,
        gdap_redirect_uri: "https://access.basyrix.com/access/v1/gdap/callback",
      });
    if (path === "/gdap/g1/authorize") return json({ url: "/access.html?view=connections&gdap=ok", redirect_uri: "x" });
    if (path === "/connections/gdap-customers") return json({ created: [{ id: "n2", customerId: "c-contoso" }], skipped: [] }, 201);
    if (path === "/connections") return json({ connections: [{ id: "c1", kind: "microsoft-graph", name: "Production", config: { tenantId: "x" }, secret_present: false, last_run_ms: null, last_status: null, last_detail: null }] });
    if (path === "/connectors") return json({ connectors: [{ id: "cipp", name: "CIPP", mode: "live read", note: "Tenant list", verification: "Unverified against a live CIPP", steps: ["Create an API client"] }] });
    if (path === "/blueprints") return json({ blueprints: [{ id: "b1", name: "Example MSSP", created_by: "api-key:maker", created_ms: NOW, published_n: 1, latest_status: "approved", latest_n: 1 }] });
    if (path === "/requests") return json({ requests: [{ id: "r1", staff_ref: "alice@example.com", customer_id: "c-a", persona_id: "p-soc", hours: 8, status: "pending", requested_by: "api-key:maker", expires_ms: 0 }] });
    if (path === "/reviews") return json({ reviews: [] });
    if (path === "/audit") return json({ events: [{ seq: 1, at_ms: NOW, actor: "api-key:maker", action: "blueprint.create", target: "b1", detail: "Example MSSP", hash: "h" }] });
    if (path === "/audit/verify") return json({ valid: true, events: 1, head: "h" });
    if (path === "/posture/collect") return json({ results: [{ id: "p2", customer_id: "", score: 70, findings: [], warnings: [], source: "x" }], score: 70, findings: [], warnings: [] });
    if (path === "/posture/customers")
      return json({ customers: opts.customers ? [
        { customer_id: "", customer: "All customers (partner view)", score: 62, taken_ms: NOW, source: "", counts: { critical: 1, high: 1, medium: 0, low: 1 } },
        { customer_id: "c-contoso", customer: "Contoso Ltd (fictional)", score: 88, taken_ms: NOW, source: "", counts: { critical: 0, high: 0, medium: 1, low: 0 } },
        { customer_id: "c-fabrikam", customer: "Fabrikam (fictional)", score: null, taken_ms: null, source: "", counts: { critical: 0, high: 0, medium: 0, low: 0 } },
      ] : [] });
    if (path === "/posture/history")
      return json({ history: [{ id: "h2", taken_ms: NOW, score: 62, counts: { critical: 1, high: 1, medium: 0, low: 1 }, by: "system:schedule" }, { id: "h1", taken_ms: NOW - 86_400_000, score: 75, counts: { critical: 0, high: 1, medium: 0, low: 1 }, by: "system:schedule" }] });
    if (path === "/schedule" && req.method() === "GET") return json({ enabled: true, deliver_secret_ref: "ACCESS_SECRET_SECOPS", deliver_secret_present: true, runs: "nightly at 02:17 UTC", last_run_ms: NOW, last_status: "partial", last_detail: "1 snapshot(s), 2 new finding(s), 0 delivered" });
    if (path === "/schedule") return json({ enabled: false, deliver_secret_ref: "", deliver_secret_present: false });
    if (path === "/schedule/run") return json({ status: "ok", detail: "2 snapshot(s), 0 new finding(s), 0 delivered" });
    if (path === "/connections/customers") return json({ created: [{ id: "n1", customerId: "c-contoso", name: "Contoso" }], skipped: [], secret_present: false }, 201);
    return json({});
  });
  return sent;
}

for (const width of [1440, 390]) {
  test(`access.html at ${width}px: posture, findings and nothing scrolls sideways`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await stub(page, { write: true, approve: true });
    await page.goto("/access.html");
    await expect(page).toHaveTitle("Basyrix | Access");
    await expect(page.locator("#po-body")).toContainText("GDAP relationship grants Global Administrator");
    await expect(page.locator("#po-body")).toContainText("Not collected");
    await expect(page.locator("#count-posture")).toHaveText("2");
    // Critical sorts above high above low.
    const first = page.locator("#po-body tbody tr").first();
    await expect(first).toContainText("IAM-021");
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
    const tab = page.locator('.tab[data-view="connections"]');
    expect((await tab.boundingBox())!.height).toBeGreaterThanOrEqual(width < 860 ? 44 : 32);
    await first.click();
    await expect(page.locator("#drawer")).toContainText("A partner holds Global Administrator");
  });
}

test("a first visit with no snapshot points to connections", async ({ page }) => {
  await stub(page, { write: true, approve: true, posture: false });
  await page.goto("/access.html");
  await expect(page.locator("#po-body")).toContainText("No identity snapshot yet");
  await page.getByRole("button", { name: "Add a connection" }).click();
  await expect(page.locator("#view-connections")).toHaveClass(/on/);
  await expect(page.locator("#cn-body")).toContainText("Missing");
  expect(new URL(page.url()).searchParams.get("view")).toBe("connections");
});

test("collect now calls the API and a read-only role cannot", async ({ page }) => {
  const sent = await stub(page, { write: true, approve: false });
  await page.goto("/access.html");
  await page.locator("#po-collect").click();
  expect(sent.some((s) => s.method === "POST" && s.path === "/posture/collect")).toBe(true);
  await expect(page.locator("#toast")).toContainText("Collected 1 snapshot");

  await page.unroute("**/access/v1/**");
  await stub(page, { write: false, approve: true });
  await page.goto("/access.html");
  await expect(page.locator("#po-collect")).toBeDisabled();
  await page.locator('.tab[data-view="requests"]').click();
  await expect(page.locator("#rq-body")).toContainText("alice@example.com");
  // Approving your own request is refused by the API; the button also stays disabled for the requester.
  await expect(page.getByRole("button", { name: "Approve" })).toBeDisabled();
});

test("audit chain verifies and says so", async ({ page }) => {
  await stub(page, { write: true, approve: true });
  await page.goto("/access.html?view=audit");
  await expect(page.locator("#au-body")).toContainText("blueprint.create");
  await page.locator("#au-verify").click();
  await expect(page.locator("#au-verdict")).toContainText("Chain intact");
});

test("customers are scored separately and one can be opened", async ({ page }) => {
  await stub(page, { write: true, approve: true, customers: true });
  await page.goto("/access.html");
  const customers = page.locator("#po-body .panel", { hasText: "scored separately" });
  await expect(customers).toContainText("Contoso Ltd (fictional)");
  await expect(customers).toContainText("Fabrikam (fictional)");
  await expect(page.locator("#po-body")).toContainText("Recent scores");
  await customers.getByText("Contoso Ltd (fictional)").click();
  await expect(page.locator("#po-body")).toContainText("Guest with a directory role");
  await expect(page.locator("#po-body > h2")).toContainText("Contoso Ltd (fictional)");
});

test("the nightly run panel shows the last run and can run now", async ({ page }) => {
  const sent = await stub(page, { write: true, approve: true });
  await page.goto("/access.html?view=connections");
  const panel = page.locator("#cn-body .panel", { hasText: "Nightly run" });
  await expect(panel).toContainText("nightly at 02:17 UTC");
  await expect(panel).toContainText("Partial");
  await expect(panel.locator("#sc-on")).toBeChecked();
  await page.setViewportSize({ width: 390, height: 900 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.setViewportSize({ width: 1440, height: 900 });
  await panel.getByRole("button", { name: "Run now" }).click();
  await expect(page.locator("#toast")).toContainText("2 snapshot(s)");
  await panel.getByRole("button", { name: "Save" }).click();
  expect(sent.some((s) => s.method === "PUT" && s.path === "/schedule" && JSON.stringify(s.body).includes("ACCESS_SECRET_SECOPS"))).toBe(true);
});

test("the nightly threshold is sent with the schedule", async ({ page }) => {
  const sent = await stub(page, { write: true, approve: true });
  await page.goto("/access.html?view=connections");
  const panel = page.locator("#cn-body .panel", { hasText: "Nightly run" });
  await panel.locator("#sc-min").selectOption("critical");
  await panel.getByRole("button", { name: "Save" }).click();
  await expect.poll(() => sent.some((x) => x.method === "PUT" && x.path === "/schedule" && JSON.stringify(x.body).includes('"minSeverity":"critical"'))).toBe(true);
});

test("a partner sign-in shows its state and starts the Microsoft sign-in", async ({ page }) => {
  const sent = await stub(page, { write: true, approve: true, gdap: true });
  await page.goto("/access.html?view=connections");
  const body = page.locator("#cn-body");
  await expect(body).toContainText("Not signed in");
  await expect(body).toContainText("https://access.basyrix.com/access/v1/gdap/callback");
  await body.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect.poll(() => sent.some((x) => x.method === "POST" && x.path === "/gdap/g1/authorize")).toBe(true);
  await expect(page.locator("#toast")).toContainText("Signed in");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(1440);
});

test("customers can be added through the GDAP sign-in", async ({ page }) => {
  const sent = await stub(page, { write: true, approve: true, gdap: true });
  await page.route("**/access/v1/blueprints/**", (r) => r.fulfill({ json: { version: { doc: { customerProfiles: [{ id: "c-contoso" }] } } } }));
  await page.goto("/access.html?view=connections");
  await page.locator("#cn-customers").click();
  await page.locator("#cc-mode").selectOption("gdap");
  await expect(page.locator("#cc-client")).toBeHidden();
  await page.locator("#cc-list").fill("c-contoso, 33333333-3333-3333-3333-333333333333");
  await page.getByRole("button", { name: "Create connections" }).click();
  await expect.poll(() => sent.some((x) => x.path === "/connections/gdap-customers" && JSON.stringify(x.body).includes('"partnerId":"g1"'))).toBe(true);
});

test("the keys panel lists every key, flags the due one and acts on them", async ({ page }) => {
  const sent = await stub(page, { write: true, approve: true });
  await page.goto("/access.html?view=connections");
  const panel = page.locator("#cn-body .panel", { hasText: "rotate every 90 days" });
  await expect(panel).toContainText("ACCESS_TOKEN_KEY");
  await expect(panel).toContainText("Due");
  await expect(panel).toContainText("Overlap active");
  await expect(panel).toContainText("Previous key kept");
  await panel.getByRole("button", { name: "Re-encrypt sign-ins" }).click();
  await expect(page.locator("#toast")).toContainText("1 moved");
  await panel.getByRole("row", { name: /ACCESS_SECRET_GRAPH_PROD/ }).getByRole("button", { name: "Switch secret" }).click();
  await page.locator("#kr-to").fill("ACCESS_SECRET_GRAPH_PROD_2");
  await page.getByRole("button", { name: "Switch", exact: true }).click();
  await expect.poll(() => sent.some((x) => x.path === "/keys/repoint" && JSON.stringify(x.body).includes("ACCESS_SECRET_GRAPH_PROD_2"))).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(1440);
});
