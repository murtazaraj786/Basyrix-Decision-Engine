import { expect, test, type Page } from "@playwright/test";

// Basyrix Code (code.html) against a stubbed code-api. The server's own rules are covered by
// services/code-api/test; these pin what a person sees and what the page sends.
const SHA = "1".repeat(40);
const finding = (o: object) => ({ id: "x", rule: "unpinned-action", severity: "high", owasp: "CICD-SEC-3 Dependency chain abuse", title: "acme/deploy is not pinned to a commit", detail: "It runs whatever v1 points to today.", remedy: "Pin to a full commit SHA.", path: ".github/workflows/release.yml", line: 14, fix: "pin-action", ...o });
const scan = { id: "scan-1", repo: "northwind/payments", branch: "main", sha: SHA, status: "fail", score: 54, counts: { critical: 1, high: 1, medium: 1, low: 0 }, workflows: 3, notes: [], created_at: "2026-12-25T10:00:00Z",
  findings: [finding({ severity: "critical", rule: "untrusted-checkout", title: "Untrusted code is checked out with access to secrets", fix: undefined, path: ".github/workflows/preview.yml" }), finding({}), finding({ severity: "medium", rule: "missing-permissions", title: "Token permissions are not limited", fix: "add-permissions" })] };
const before = "on: push\njobs:\n  a:\n    steps:\n      - uses: acme/deploy@v1\n";
const base = { repo: "northwind/payments", base_branch: "main", head_sha: SHA, root: null, model: null, branch: null, pr_number: null, pr_url: null, revision: 3, busy: false, updated_at: "2026-12-25T10:00:00Z" };
const fix = { ...base, id: "fix-1", kind: "fix", title: "Harden GitHub Actions workflows", messages: [{ role: "assistant", content: "Pinned 1 action reference.", steps: [], created_at: "" }], files: [{ path: ".github/workflows/release.yml", mode: "100644", original: before, content: before.replace("acme/deploy@v1", "acme/deploy@" + "c".repeat(40) + " # v1") }] };
const appSession = { ...base, id: "app-1", kind: "app", title: "A risk register", root: "apps/risk", messages: [], files: [] as object[] };
const built = [
  { path: "apps/risk/index.html", mode: "100644", original: null, content: '<!doctype html><html><head><title>Risks</title><link rel="stylesheet" href="style.css"></head><body><h1>Risks</h1><p id="o"></p><script src="app.js"></script></body></html>' },
  { path: "apps/risk/style.css", mode: "100644", original: null, content: "h1{color:rgb(1, 2, 3)}" },
  { path: "apps/risk/app.js", mode: "100644", original: null, content: 'let r="no cookie";try{document.cookie;r="cookie"}catch{}fetch("/code/me").then(()=>{document.getElementById("o").textContent="network"},()=>{document.getElementById("o").textContent="blocked, "+r});' },
];

async function stub(page: Page, o: { failed?: boolean; behind?: boolean; builder?: boolean; ci?: object; can?: object; status?: string; mode?: string } = {}) {
  const sent: Array<{ path: string; method: string; body: unknown }> = [];
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.route("**/auth/**", (r) => r.fulfill({ status: 401, json: {} }));
  await page.route("**/code/**", async (r) => {
    const q = r.request(), path = new URL(q.url()).pathname.slice(5);
    if (q.method() !== "GET") sent.push({ path, method: q.method(), body: q.postDataJSON() });
    const json = (v: unknown) => r.fulfill({ json: v });
    if (path === "/me") return json({ builder: !!o.builder, can: o.can ?? { write: true, approve: true }, github: o.status === "none" ? { status: "none" } : { status: "connected", owner: "northwind", mode: o.mode ?? "write", app_url: "https://github.com/x", install_url: "https://github.com/y" } });
    if (path === "/repos") return json([{ full_name: "northwind/website", private: false, default_branch: "main" }, { full_name: "northwind/payments", private: true, default_branch: "main" }]);
    if (path === "/pipelines") return json([scan]);
    if (path === "/pipelines/scan" && q.postDataJSON().branch === "feature/risk") return json({ ...scan, id: "scan-2", branch: "feature/risk", is_default: false, direct_ok: true });
    if (path.endsWith("/upstream")) return json({ branch: "main", behind: !!o.behind });
    if (path.endsWith("/sync")) return json({ updated: true, session: { ...fix, head_sha: "2".repeat(40), revision: 4 } });
    if (path === "/pipelines/scan" || path === "/pipelines/scans/scan-1") return json(scan);
    if (path.endsWith("/fix")) return json({ id: "fix-1" });
    if (path === "/models") return json({ models: [{ id: "workers_ai:glm", label: "GLM 5.3", note: "", yours: true }], default: "workers_ai:glm" });
    if (path === "/sessions") return json(q.method() === "POST" ? appSession : []);
    if (path === "/sessions/fix-1") return json(fix);
    if (path === "/branches") return json({ default: "main", branches: [{ name: "main", protected: true }, { name: "release", protected: true }, { name: "feature/risk", protected: false }] });
    if (path === "/ci") return json({ state: "ready", sha: SHA, checks: [], workflows: [{ path: ".github/workflows/deploy.yml", name: "Deploy preview", inputs: [] }], runs: [{ id: 5, name: "Nightly", title: "t", event: "push", status: o.failed ? "completed" : "in_progress", conclusion: o.failed ? "failure" : null, branch: "b", sha: SHA, url: "https://github.com/r", created_at: "2026-12-26T05:00:00Z" }] });
    if (path.endsWith("/ci")) return json(o.ci ?? { state: "ready", runs: [{ id: 9, name: "CI", title: "t", event: "push", status: "completed", conclusion: "failure", branch: "b", sha: SHA, url: "https://github.com/r", created_at: "2026-12-26T05:00:00Z" }], workflows: [{ path: ".github/workflows/deploy.yml", name: "Deploy preview", inputs: [{ name: "target", description: "Where to deploy", required: true, type: "choice", default: "staging", options: ["staging", "production"] }] }, { path: ".github/workflows/e2e.yml", name: "End to end tests", inputs: [] }] });
    if (path.includes("/ci/")) return json({ started: true });
    if (path.endsWith("/ship")) return json({ session: { ...fix, files: [], branch: "basyrix/harden", pr_number: 41 } });
    if (path.endsWith("/pull")) return json({ pull: { number: 41, url: "https://github.com/z", state: "open", merged: false, draft: true }, checks: [{ name: "Unit tests", status: "completed", conclusion: "success", url: "https://github.com/c" }] });
    if (path.endsWith("/messages")) return r.fulfill({ contentType: "application/x-ndjson", body: [{ type: "step", step: { kind: "write", text: "apps/risk/index.html", ok: true } }, { type: "ping" }, { type: "done", session: { ...appSession, files: built, messages: [{ role: "user", content: "x", steps: [] }, { role: "assistant", content: "Built a <b>register</b>.", steps: [{ kind: "ci", text: "Log of run 5", ok: true, output: "Expected 2, got 1" }, { kind: "run", text: "npm test (exit 1)", ok: false, output: "1 failing <i>test</i>" }] }] } }].map((x) => JSON.stringify(x)).join("\n") + "\n" });
    return json([]);
  });
  return { sent, errors };
}
const fits = (page: Page, width: number) => page.evaluate(() => document.documentElement.scrollWidth).then((w) => expect(w).toBeLessThanOrEqual(width));

for (const width of [1440, 390]) {
  test(`a customer scans, reviews the fix and approves it at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const { sent, errors } = await stub(page);
    await page.goto("/code.html");
    await expect(page.locator("#group-build")).toBeHidden();
    await expect(page.locator("#pipelines-body .item")).toHaveCount(2);
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-pipelines-${width}.png` });
    await page.getByRole("button", { name: "Open results for northwind/payments" }).click();
    await expect(page.locator(".finding")).toHaveCount(3);
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-scan-${width}.png` });
    await page.getByRole("button", { name: "Prepare 2 fixes" }).click();
    await expect(page.locator(".diff tr.add")).toHaveCount(1);
    await expect(page.locator(".diff tr.del")).toHaveCount(1);
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-diff-${width}.png` });
    await page.getByRole("button", { name: "Approve changes" }).click();
    await expect(page.locator("#ship-line")).toContainText("Nothing is merged");
    expect(sent.some((s) => s.path.endsWith("/ship"))).toBe(false);
    await page.getByRole("button", { name: "Commit and open draft pull request" }).click();
    await expect(page.locator("#sub-pull")).toContainText("Unit tests");
    expect(sent.find((s) => s.path.endsWith("/ship"))!.body).toMatchObject({ revision: 3, pull: true, branch: "basyrix/harden-github-actions-workflows-fix-1" });
    page.on("dialog", (d) => d.accept());
    await page.getByText("Options", { exact: true }).click();
    await page.getByLabel("Where to deploy (required)").selectOption("production");
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-ci-${width}.png` });
    await page.locator(".ci-form").getByRole("button", { name: "Run" }).click();
    await expect.poll(() => sent.at(-1)).toMatchObject({ path: "/sessions/fix-1/ci/run", body: { workflow: ".github/workflows/deploy.yml", inputs: { target: "production" } } });
    await page.getByRole("button", { name: "Run failed jobs again" }).click();
    await expect.poll(() => sent.at(-1)!.path).toBe("/sessions/fix-1/ci/runs/9/rerun-failed");
    expect(errors).toEqual([]);
  });

  test(`the builder drafts an app and previews it without network or cookies at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const { sent, errors } = await stub(page, { builder: true });
    await page.goto("/code.html?view=builder");
    await page.getByLabel("Your request").fill("A risk register");
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-builder-${width}.png` });
    await page.getByRole("button", { name: "Start building" }).click();
    await expect(page.locator("#log")).toContainText("Built a <b>register</b>.");
    expect(sent.find((s) => s.path === "/sessions")!.body).toMatchObject({ kind: "app", root: "apps/a-risk-register", repo: "northwind/website" });
    await page.locator("#log summary", { hasText: "npm test (exit 1)" }).click();
    await expect(page.locator(".run-out").last()).toHaveText("1 failing <i>test</i>");
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-session-${width}.png` });
    await page.getByRole("tab", { name: "Preview" }).click();
    const frame = page.frameLocator("#preview-frame");
    await expect(frame.locator("#o")).toHaveText("blocked, no cookie");
    await expect(frame.locator("h1")).toHaveCSS("color", "rgb(1, 2, 3)");
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-preview-${width}.png` });
    expect(errors).toEqual([]);
  });
}

for (const width of [1440, 390]) {
  test(`the model can ask a question and one click answers it at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const { errors } = await stub(page, { builder: true });
    const said: string[] = [];
    const question = { role: "assistant", content: "Which database should the register use?", steps: [{ kind: "ask", text: "Which database should the register use?", ok: true, choices: ["SQLite", "Postgres"] }] };
    // Registered after the shared stub, so it answers first: the first message gets a question, the second its answer.
    await page.route("**/code/sessions/*/messages", (r) => {
      said.push(r.request().postDataJSON().message);
      const messages = said.length === 1 ? [{ role: "user", content: said[0], steps: [] }, question] : [{ role: "user", content: said[0], steps: [] }, question, { role: "user", content: said[1], steps: [] }, { role: "assistant", content: "Using Postgres.", steps: [] }];
      return r.fulfill({ contentType: "application/x-ndjson", body: [{ type: "step", step: { kind: "ask", text: "Which database should the register use?", ok: true } }, { type: "done", session: { ...appSession, messages } }].map((x) => JSON.stringify(x)).join("\n") + "\n" });
    });
    await page.goto("/code.html?view=builder");
    await page.getByLabel("Your request").fill("A risk register");
    await page.getByRole("button", { name: "Start building" }).click();
    await expect(page.locator("#log")).toContainText("Which database should the register use?");
    await expect(page.locator("#log .steps")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "SQLite" })).toBeVisible();
    await expect(page.locator("#log")).toContainText("Waiting for your answer");
    await expect(page.locator("#say")).toHaveAttribute("placeholder", /Answer the question/);
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-ask-${width}.png` });
    await page.getByRole("button", { name: "Postgres" }).click();
    await expect(page.locator("#log")).toContainText("Using Postgres.");
    expect(said).toEqual(["A risk register", "Postgres"]);
    await expect(page.getByRole("button", { name: "SQLite" })).toHaveCount(0);
    await expect(page.locator("#say")).toHaveAttribute("placeholder", "Ask for a change");
    expect(errors).toEqual([]);
  });
}

test("an approver can sign off but is not offered scans or fixes", async ({ page }) => {
  await stub(page, { can: { write: false, approve: true } });
  await page.goto("/code.html");
  await page.getByRole("button", { name: "Open results for northwind/payments" }).click();
  await expect(page.locator("#scan-fix")).toBeHidden();
  await expect(page.locator("#scan-again")).toBeHidden();
  await expect(page.locator("#scan-council")).toHaveAttribute("href", /^https:\/\/council\.basyrix\.com\/\?q=Pipeline/);
});

test("a branch can be chosen, committed to directly, and committed without a pull request", async ({ page }) => {
  const { sent, errors } = await stub(page, { builder: true });
  await page.goto("/code.html?view=builder");
  await expect(page.locator("#new-branch option")).toHaveCount(3);
  await expect(page.locator("#new-direct-wrap")).toBeHidden();
  await page.locator("#new-branch").selectOption("release");
  await expect(page.locator("#new-direct-wrap")).toBeHidden();
  await page.locator("#new-branch").selectOption("feature/risk");
  await page.getByLabel("Commit to feature/risk instead of making a new branch").check();
  await page.getByLabel("Your request").fill("A risk register");
  await page.screenshot({ path: "test-results/code-branch.png" });
  await page.getByRole("button", { name: "Start building" }).click();
  await expect.poll(() => sent.find((s) => s.path === "/sessions")?.body).toMatchObject({ branch: "feature/risk", direct: true });
  await page.getByRole("button", { name: "Approve changes" }).click();
  await page.getByRole("textbox", { name: "New branch" }).fill("feature/register");
  await page.getByLabel("Open a draft pull request").uncheck();
  await expect(page.locator("#ship-title")).toBeHidden();
  await page.getByLabel("Commit message").fill("Add register");
  await page.screenshot({ path: "test-results/code-commit.png" });
  await page.getByRole("button", { name: "Commit", exact: true }).click();
  await expect.poll(() => sent.at(-1)!.body).toMatchObject({ branch: "feature/register", message: "Add register", pull: false });
  expect(errors).toEqual([]);
});

for (const width of [1440, 390]) {
  test(`any branch can be scanned, fixed in place and run at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const { sent, errors } = await stub(page, { behind: true });
    page.on("dialog", (d) => d.accept());
    await page.goto("/code.html");
    await expect(page.locator("#scan-branch option")).toHaveCount(3);
    await page.locator("#scan-repo").selectOption("northwind/payments");
    await expect(page.locator("#scan-branch")).toBeEnabled();
    await page.locator("#scan-branch").selectOption("feature/risk");
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-any-pipelines-${width}.png` });
    await page.getByRole("button", { name: "Scan branch" }).click();
    await expect(page.locator("#scan-line")).toContainText("on feature/risk");
    expect(sent.at(-1)).toMatchObject({ path: "/pipelines/scan", body: { repo: "northwind/payments", branch: "feature/risk" } });
    await page.getByLabel("Commit fixes to feature/risk instead of making a new branch").check();
    await page.screenshot({ path: `test-results/code-any-scan-${width}.png` });
    await page.getByRole("button", { name: "Prepare 2 fixes" }).click();
    await expect.poll(() => sent.at(-1)).toMatchObject({ path: "/pipelines/scans/scan-2/fix", body: { direct: true } });
    await expect(page.locator("#behind-text")).toHaveText("main has newer commits than this session.");
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-any-behind-${width}.png` });
    await page.getByRole("button", { name: "Update session" }).click();
    await expect(page.locator("#behind")).toBeHidden();
    expect(sent.at(-1)!.path).toBe("/sessions/fix-1/sync");
    await page.getByRole("button", { name: "Approve changes" }).click();
    await page.getByRole("button", { name: "Commit and open draft pull request" }).click();
    await expect.poll(() => sent.at(-1)!.body).toMatchObject({ revision: 4 });
    await page.locator('.tab[data-view="ci"]').click();
    await page.locator("#ci-branch").selectOption("release");
    await expect(page.locator("#ci-body")).toContainText("Nightly");
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-any-ci-${width}.png` });
    await page.locator("#ci-body").getByRole("button", { name: "Run", exact: true }).click();
    await expect.poll(() => sent.at(-1)).toMatchObject({ path: "/ci/run", body: { repo: "northwind/website", branch: "release", workflow: ".github/workflows/deploy.yml" } });
    await page.locator("#ci-body").getByRole("button", { name: "Cancel" }).click();
    await expect.poll(() => sent.at(-1)).toMatchObject({ path: "/ci/runs/5/cancel", body: { branch: "release" } });
    await page.locator('.tab[data-view="pipelines"]').click();
    await expect(page.locator("#pipelines-body .item")).toHaveCount(2);
    expect(errors).toEqual([]);
  });
}

for (const width of [1440, 390]) {
  test(`a failed run can be handed to the model at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const { sent, errors } = await stub(page, { builder: true, failed: true });
    await page.goto("/code.html?view=ci");
    await expect(page.locator("#ci-branch option")).toHaveCount(3);
    await page.locator("#ci-branch").selectOption("feature/risk");
    await expect(page.locator("#ci-body")).toContainText("Nightly");
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-repair-ci-${width}.png` });
    await page.getByRole("button", { name: "Repair" }).click();
    await expect.poll(() => sent.find((s) => s.path === "/sessions")?.body).toMatchObject({ title: "Repair Nightly", branch: "feature/risk", direct: true });
    await expect.poll(() => sent.find((s) => s.path.endsWith("/messages"))?.body).toMatchObject({ message: expect.stringContaining("Run 5 (Nightly) failed") });
    await expect(page.locator("#log")).toContainText("Log of run 5");
    await fits(page, width);
    await page.screenshot({ path: `test-results/code-repair-chat-${width}.png` });
    expect(errors).toEqual([]);
  });
}

test("an older connection is told how to allow CI", async ({ page }) => {
  await stub(page, { ci: { state: "not-allowed", reason: "permission", settings_url: "https://github.com/settings/apps/x/permissions", runs: [], workflows: [] } });
  await page.goto("/code.html");
  await page.getByRole("button", { name: "Open results for northwind/payments" }).click();
  await page.getByRole("button", { name: "Prepare 2 fixes" }).click();
  await page.getByRole("button", { name: "Approve changes" }).click();
  await page.getByRole("button", { name: "Commit and open draft pull request" }).click();
  await expect(page.getByRole("link", { name: "Change permissions on GitHub" })).toHaveAttribute("href", "https://github.com/settings/apps/x/permissions");
});

test("read-only is the default when connecting GitHub", async ({ page }) => {
  await stub(page, { status: "none" });
  await page.goto("/code.html");
  await expect(page.getByRole("radio", { name: /Scan only/ })).toBeChecked();
  await page.screenshot({ path: "test-results/code-connect.png" });
});

test("Connections offers GitHub and starts the same flow", async ({ page }) => {
  const { errors } = await stub(page, { status: "none" });
  await page.route("**/hub/v1/**", (r) => r.fulfill({ json: r.request().url().endsWith("/me") ? { enterprise: true } : { connections: [] } }));
  await page.goto("/connectors.html");
  await page.getByRole("button", { name: "Connect GitHub" }).click();
  await expect(page.locator("#detail")).toContainText("private app that belongs to you");
  await expect(page.locator("#detail select")).toHaveValue("read");
  await page.locator("#detail").getByRole("button", { name: "Close details" }).click();
  await page.screenshot({ path: "test-results/code-connections.png" });
  expect(errors).toEqual([]);
});
