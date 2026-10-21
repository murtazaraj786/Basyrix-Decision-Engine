import { expect, test, type Page } from "@playwright/test";

// A stored deliberation as council-api returns it: one member answered, one failed, so the page has
// to show the error rows as well as the good ones, and the gate withheld authorisation.
const SESSION_ID = "11111111-aaaa-4bbb-8ccc-222222222222";
const RECORD = {
  session_id: SESSION_ID,
  query: "Should we isolate host-42?",
  members: [
    { id: "alpha", provider: "workers_ai", model: "@cf/test/alpha" },
    { id: "beta", provider: "workers_ai", model: "@cf/test/beta" },
  ],
  chairman_id: "chair",
  responses: [
    { member_id: "alpha", label: "Response B", answer: "Isolate it now.", rationale: "It is beaconing to a known C2." },
    { member_id: "beta", label: "Response A", answer: "", rationale: "", error: "provider call failed: timed out" },
  ],
  rankings: [
    { ranker_id: "alpha", ranked_labels: ["Response B"], rationale: "Only one valid answer." },
    { ranker_id: "beta", ranked_labels: [], rationale: "", error: "ranking did not parse" },
  ],
  synthesis: { chairman_id: "chair", final_answer: "Isolate host-42 and open an incident.", rationale: "Weighed alpha's evidence." },
  consensus_score: 1,
  verification_score: 0.5,
  verifications: [
    { member_id: "alpha", verified: true, issues: "", rationale: "Claims are supported." },
    { member_id: "beta", verified: false, issues: "", rationale: "", error: "verification did not parse" },
  ],
  gate_decision: { result: "deny", reason: "verification_score 0.5 is below 0.7", fail_closed: false },
  halted: true,
  created_at: new Date(Date.now() - 5 * 60_000).toISOString(),
};
const SUMMARY = {
  session_id: SESSION_ID,
  created_at: RECORD.created_at,
  query: RECORD.query,
  answer: RECORD.synthesis.final_answer,
  consensus_score: 1,
  verification_score: 0.5,
  gate_result: "deny",
  halted: true,
  member_count: 2,
};

async function stubCouncil(page: Page, opts: { sessions?: unknown[]; context?: unknown[] } = {}) {
  const t = "2026-01-01T00:00:00Z";
  await page.route(/\/council\/sessions\?limit=8$/, (route) => route.fulfill({ json: opts.sessions ?? [SUMMARY] }));
  await page.route(/\/council\/sessions\/[^/?]+$/, (route) => route.fulfill({ json: RECORD }));
  await page.route("**/workspaces/main", (route) =>
    route.fulfill({ json: { workspace_id: "main:t1", name: "Shared workspace", participants: [], created_at: t, updated_at: t, tasks: [], context: opts.context ?? [] } })
  );
  await page.route("**/council/chat", (route) => route.fulfill({ json: { thread_id: "m", created_at: t, updated_at: t, messages: [] } }));
}

async function expectFullTrace(page: Page) {
  const result = page.locator("#result-area");
  // The question this answers, and when.
  await expect(result.locator(".result-q")).toContainText("Should we isolate host-42?");
  await expect(result.locator(".result-q")).toContainText("5 min ago");
  // Every stage, including the members that failed.
  await expect(result).toContainText("Independent responses");
  await expect(result).toContainText("Isolate it now.");
  await expect(result).toContainText("provider call failed: timed out");
  await expect(result).toContainText("Peer ranking");
  await expect(result).toContainText("ranking did not parse");
  await expect(result).toContainText("Chairman synthesis");
  await expect(result).toContainText("Isolate host-42 and open an incident.");
  await expect(result).toContainText("Independent verification");
  await expect(result).toContainText("1/2 verified");
  await expect(result).toContainText("Not authorized, human review required");
}

test.describe("council.html: past deliberations", () => {
  test("lists recent deliberations and reopens one with its whole trace", async ({ page }) => {
    await stubCouncil(page);
    await page.goto("/council.html");

    const item = page.locator("#session-list .session-item");
    await expect(item).toHaveCount(1);
    await expect(item).toContainText("Should we isolate host-42?");
    await expect(item).toContainText("consensus 100%");
    await expect(item).toContainText("verified 50%");
    await expect(page.locator("#result-area")).toBeEmpty();

    await item.click();
    await expectFullTrace(page);
    await expect(item).toHaveAttribute("aria-current", "true");
  });

  test("a logged session in Context has an Open button that shows the deliberation", async ({ page }) => {
    await stubCouncil(page, {
      sessions: [],
      context: [
        { id: "c1", type: "note", content: "just a note", added_by: "me", created_at: "2026-01-01T00:00:00Z" },
        { id: "c2", type: "council_session", content: SESSION_ID, added_by: "me", created_at: "2026-01-01T00:00:00Z" },
      ],
    });
    await page.goto("/council.html");
    await expect(page.locator("#session-list")).toContainText("No deliberations yet");

    await page.locator("#mode-context-btn").click();
    // Only the session entry gets a way back; a plain note does not.
    await expect(page.locator("#ctx-list [data-open-session]")).toHaveCount(1);
    await page.getByRole("button", { name: "Open deliberation" }).click();

    await expect(page.locator("#pane-deliberate")).toBeVisible();
    await expectFullTrace(page);
  });

  test("?session= opens a stored deliberation for reading and asks nothing", async ({ page }) => {
    await stubCouncil(page);
    const asked: string[] = [];
    page.on("request", (r) => {
      if (r.method() === "POST") asked.push(r.url());
    });

    await page.goto(`/council.html?session=${SESSION_ID}`);
    await expectFullTrace(page);
    expect(asked, "opening a session must not run a deliberation or write anything").toEqual([]);
  });

  test("ignores a malformed ?session= value", async ({ page }) => {
    await stubCouncil(page);
    const detail: string[] = [];
    page.on("request", (r) => {
      if (/\/council\/sessions\/[^/?]+$/.test(r.url())) detail.push(r.url());
    });
    await page.goto("/council.html?session=%3Cscript%3E");
    await expect(page.locator("#session-list .session-item")).toHaveCount(1);
    expect(detail).toEqual([]);
  });

  test("says so in the panel when the list can't load, without touching the page banner", async ({ page }) => {
    await stubCouncil(page);
    await page.route(/\/council\/sessions\?limit=8$/, (route) => route.fulfill({ status: 500, json: { detail: "d1 unavailable" } }));
    await page.goto("/council.html");
    await expect(page.locator("#session-list")).toContainText("Couldn’t load past deliberations (d1 unavailable)");
    await expect(page.locator("#banner")).not.toHaveClass(/error/);
  });

  test("reports a session that can't be opened", async ({ page }) => {
    await stubCouncil(page);
    await page.route(/\/council\/sessions\/[^/?]+$/, (route) => route.fulfill({ status: 404, json: { detail: "no session 'gone'" } }));
    await page.goto("/council.html");
    await page.locator("#session-list .session-item").click();
    await expect(page.locator("#banner")).toContainText("Couldn’t open that deliberation (no session 'gone')");
  });

  test("on a phone nothing scrolls sideways and the list items are touch sized", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await stubCouncil(page);
    await page.goto("/council.html");
    const box = await page.locator("#session-list .session-item").boundingBox();
    expect(box!.height).toBeGreaterThanOrEqual(44);
    await page.locator("#session-list .session-item").click();
    await expectFullTrace(page);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  });
});
