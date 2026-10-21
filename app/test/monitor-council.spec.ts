import { expect, test, type Page } from "@playwright/test";

// SecOps stores the whole Council deliberation in review.raw. These tests pin that it is drawn
// everywhere a review appears, not just the synthesis and two scores.
const SESSION = "33333333-aaaa-4bbb-8ccc-444444444444";
const MINUTES_AGO = (n: number) => new Date(Date.now() - n * 60_000).toISOString();

const RAW = {
  session_id: SESSION,
  members: [
    { id: "council-member-1", provider: "workers_ai", model: "@cf/deepseek-ai/deepseek-v4-flash-0731" },
    { id: "council-member-2", provider: "workers_ai", model: "@cf/openai/gpt-oss-120b" },
  ],
  chairman_id: "chairman",
  responses: [
    { member_id: "council-member-1", label: "Response B", answer: "Contain the host now.", rationale: "It beacons to a known C2." },
    { member_id: "council-member-2", label: "Response A", answer: "", rationale: "", error: "provider call failed: timed out" },
  ],
  rankings: [
    { ranker_id: "council-member-1", ranked_labels: ["Response B"], rationale: "Only one valid answer." },
    { ranker_id: "council-member-2", ranked_labels: [], rationale: "", error: "ranking did not parse" },
  ],
  synthesis: { chairman_id: "chairman", final_answer: "Contain host-42 and open an incident.", rationale: "Weighed member 1's evidence." },
  verifications: [
    { member_id: "council-member-1", verified: true, issues: "", rationale: "Claims are supported." },
    { member_id: "council-member-2", verified: false, issues: "", rationale: "", error: "verification did not parse" },
  ],
  gate_decision: { result: "deny", reason: "verification_score 0.5 is below 0.7", fail_closed: false },
  halted: true,
};

const review = (over: Record<string, unknown> = {}) => ({
  id: "rev-1",
  tenant_id: "tenant-a",
  indicator_id: "i-1",
  subject_kind: "indicator",
  query: "Triage this threat indicator for a SecOps analyst.",
  synthesis: "Contain host-42 and open an incident.",
  verdict: null,
  consensus_score: 1,
  verification_score: 0.5,
  session_id: SESSION,
  created_at: MINUTES_AGO(5),
  raw: RAW,
  ...over,
});

async function expectTrace(scope: ReturnType<Page["locator"]>) {
  await expect(scope).toContainText("Member answers");
  await expect(scope).toContainText("1/2 answered");
  await expect(scope).toContainText("Contain the host now.");
  await expect(scope).toContainText("deepseek-v4-flash-0731"); // which model said it, not just the seat id
  await expect(scope).toContainText("provider call failed: timed out");
  await expect(scope).toContainText("Peer ranking, anonymised");
  await expect(scope).toContainText("ranking did not parse");
  await expect(scope).toContainText("Chairman synthesis");
  await expect(scope).toContainText("Contain host-42 and open an incident.");
  await expect(scope).toContainText("1/2 verified");
  await expect(scope).toContainText("Not authorized, human review required");
  const link = new URL((await scope.getByRole("link", { name: "Open in Council" }).first().getAttribute("href")) as string);
  expect(link.host).toBe("council.basyrix.com");
  expect(link.searchParams.get("session")).toBe(SESSION);
}

test.describe("monitor.html: Council deliberation is visible", () => {
  test("the Council reviews tab opens the newest deliberation and toggles each row's", async ({ page }) => {
    const older = review({ id: "rev-0", indicator_id: "sit-1", subject_kind: "situation", synthesis: "Older situation review.", created_at: MINUTES_AGO(90), raw: { ...RAW, synthesis: { chairman_id: "chairman", final_answer: "Older final answer.", rationale: "r" } } });
    await page.route(/\/council-reviews$/, (route) => route.fulfill({ json: [review(), older] }));
    await page.goto("/monitor.html");
    await page.locator('.mode-tab[data-tab="reviews"]').click();

    const rows = page.locator("#tbl-reviews tbody tr[data-review]");
    await expect(rows).toHaveCount(2);
    await expect(rows.nth(1)).toContainText("situation"); // a situation review is labelled as one
    await expect(page.locator("#tbl-reviews thead")).toContainText("Deliberation");

    // The newest is already open: the tab shows a deliberation, not a table of verdicts.
    await expectTrace(page.locator("#tbl-reviews tr.delib-row").first());
    await expect(rows.first().locator(".delib-btn")).toHaveAttribute("aria-expanded", "true");

    // The older one opens on request and closes again.
    await rows.nth(1).locator(".delib-btn").click();
    await expect(page.locator("#tbl-reviews tr.delib-row")).toHaveCount(2);
    await expect(page.locator("#tbl-reviews")).toContainText("Older final answer.");
    await rows.first().locator(".delib-btn").click();
    await expect(page.locator("#tbl-reviews tr.delib-row")).toHaveCount(1);
    await expect(rows.first().locator(".delib-btn")).toHaveAttribute("aria-expanded", "false");
  });

  test("says so when a review has no stored deliberation instead of drawing an empty box", async ({ page }) => {
    await page.route(/\/council-reviews$/, (route) => route.fulfill({ json: [review({ raw: {} })] }));
    await page.goto("/monitor.html");
    await page.locator('.mode-tab[data-tab="reviews"]').click();
    await expect(page.locator("#tbl-reviews tr.delib-row")).toContainText("No deliberation was stored for this review.");
  });

  test("an indicator's Ask Council becomes View deliberation and never asks twice", async ({ page }) => {
    let asked = 0;
    await page.route(/\/indicators(\?.*)?$/, (route) => route.fulfill({ json: [
      { id: "i-1", value: "alpha.example", indicator_type: "domain", threat_level: "critical", confidence: 0.9, source: "urlhaus", feed_source: "URLhaus", region: null, last_seen: null },
    ] }));
    await page.route(/\/indicators\/[^/]+\/council-review$/, (route) => { asked += 1; return route.fulfill({ json: { ...review(), cached: false } }); });
    await page.route(/\/council-reviews$/, (route) => route.fulfill({ json: [review()] }));

    await page.goto("/monitor.html");
    await page.locator('.mode-tab[data-tab="indicators"]').click();
    const button = page.locator("#tbl-indicators .review-btn").first();
    await button.click();
    await expect(button).toHaveText("View deliberation");
    expect(asked).toBe(1);

    await button.click(); // opens the review it already has; a second deliberation would spend real model calls
    await expect(page.locator("#pane-reviews")).toHaveClass(/on/);
    await expectTrace(page.locator("#tbl-reviews tr.delib-row").first());
    expect(asked, "the second press must open the review, not request another").toBe(1);
  });

  test.describe("threat map", () => {
    const INDICATORS = [
      { id: "i-1", value: "alpha.example", indicator_type: "domain", threat_level: "critical", confidence: 0.9, source: "urlhaus", feed_source: "URLhaus", region: null, first_seen: null, last_seen: null, ingested_at: null },
      { id: "i-2", value: "beta.example", indicator_type: "domain", threat_level: "low", confidence: 0.4, source: "threatfox", feed_source: "ThreatFox", region: null, first_seen: null, last_seen: null, ingested_at: null },
    ];

    async function stubMap(page: Page) {
      await page.route(/\/indicators(\?.*)?$/, (route) => route.fulfill({ json: INDICATORS }));
      await page.route(/\/indicators\/geo\?/, (route) => {
        const ids = new URL(route.request().url()).searchParams.get("ids")!.split(",").filter(Boolean);
        return route.fulfill({ json: { requested: ids.length, results: ids.map((id, n) => ({ located: true, indicator_id: id, value: id, severity: "high", ip: "1.2.3.4", lat: 51 + n, lng: -0.1 - n, country: "United Kingdom", city: "London", provider: "freeipapi.com", cached: false })) } });
      });
      await page.route(/\/indicators\/enrichment\?/, (route) => route.fulfill({ json: { requested: 1, reviews: { "i-1": review() } } }));
    }

    async function selectFirst(page: Page) {
      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="map"]');
      await page.click('#map-mode [data-mode="indicators"]');
      await expect(page.locator("#map-stats")).toContainText("2");
      await page.fill("#map-search", "alpha.example");
      await page.locator('#map-results .geo-result[data-id="i-1"]').click();
      await page.click("#map-enrich"); // paints the cached review; everything is already enriched so nothing is spent
    }

    test("the selection card has the full deliberation behind its verdict, and keeps it open", async ({ page }) => {
      await stubMap(page);
      await selectFirst(page);

      const card = page.locator("#map-detail");
      await expect(card).toContainText("Contain host-42");
      await card.locator("details.delib-d > summary").click();
      await expectTrace(card);

      // Selecting something else redraws every card. The analyst's open disclosure must survive that.
      await page.fill("#map-search", "beta.example");
      await page.locator('#map-results .geo-result[data-id="i-2"]').click();
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(2);
      await expect(card.locator("details.delib-d[open]")).toHaveCount(1);
      await expect(card).toContainText("Member answers");
    });

    test("states the real number of model calls: 16 for the default five-member panel, not 10", async ({ page }) => {
      await page.route(/\/indicators\/enrichment\?/, (route) => route.fulfill({ json: { requested: 1, reviews: {} } }));
      await page.route(/\/indicators(\?.*)?$/, (route) => route.fulfill({ json: INDICATORS }));
      await page.route(/\/indicators\/geo\?/, (route) => route.fulfill({ json: { requested: 1, results: [] } }));
      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="map"]');
      await page.click('#map-mode [data-mode="indicators"]');
      await expect(page.locator("#map-stats")).toContainText("2");
      await page.fill("#map-search", "alpha.example");
      await page.locator('#map-results .geo-result[data-id="i-1"]').click();
      await expect(page.locator("#map-enrich-bar")).toContainText("~16 model calls");
    });
  });

  test.describe("situations", () => {
    const SITUATION = {
      id: "sit-1", tenant_id: "tenant-a", correlation_id: "sit-1", customer_id: "customer-a", title: "Impossible travel for user", category: "threat", severity: "critical", confidence: 0.9, status: "open",
      entities: [], source_systems: ["sentinel"], alert_ids: ["evt-1"], duplicate_alert_ids: [], indicator_ids: [], workflow_result_ids: [], council_review_ids: [], decision_audit_ids: [], case_id: null,
      grouping_reasons: [], first_seen: "2026-09-15T10:00:00.000Z", last_seen: "2026-09-15T10:20:00.000Z", created_at: "2026-09-15T10:00:00.000Z", updated_at: "2026-09-15T10:20:00.000Z",
    };
    const RELIEF = { raw_alerts: 1, situations: 1, situations_open: 1, situations_acknowledged: 0, situations_closed: 0, alerts_grouped: 0, duplicates_suppressed: 0, queue_reduction: 0, situations_with_council_review: 0, situations_with_policy_decision: 0, situations_with_workflow_run: 0 };
    const BASHIR = { situation_id: "sit-1", precedents: [], memory: [], intel: [], outlook: { labelled: 0, verdicts: { true_positive: 0, false_positive: 0, benign: 0 }, lean: null, confidence: 0, summary: "No labelled precedents yet." }, guardrail: "Bashir suggests, it never acts.", verdict: null };

    async function stubSituations(page: Page, reviews: () => unknown[]) {
      await page.route(/\/metrics\/relief$/, (route) => route.fulfill({ json: RELIEF }));
      await page.route(/\/situations(\?.*)?$/, (route) => route.fulfill({ json: [SITUATION] }));
      await page.route(/\/situations\/sit-1$/, (route) => route.fulfill({ json: { ...SITUATION, evidence: { alerts: [], indicators: [], workflow_results: [], council_reviews: reviews() } } }));
      await page.route(/\/situations\/sit-1\/bashir$/, (route) => route.fulfill({ json: BASHIR }));
    }

    test("a situation with reviews shows the newest in full and keeps older ones in the timeline", async ({ page }) => {
      const newest = review({ id: "rev-new", indicator_id: "sit-1", subject_kind: "situation" });
      const older = review({ id: "rev-old", indicator_id: "sit-1", subject_kind: "situation", synthesis: "An older assessment.", created_at: MINUTES_AGO(600), raw: { ...RAW, synthesis: { chairman_id: "chairman", final_answer: "An older assessment.", rationale: "r" } } });
      await stubSituations(page, () => [newest, older]);
      await page.goto("/monitor.html#situation=sit-1");

      const council = page.locator("#sp-council");
      await expect(council).toContainText("Council deliberation");
      await expect(council).toContainText("Contain host-42 and open an incident.");
      await expect(council).toContainText("1 earlier review in the evidence timeline.");
      await council.locator("summary").click();
      await expectTrace(council);

      // The earlier review keeps its own deliberation inside the timeline.
      const timeline = page.locator('[id^="sit-evidence-"]');
      await expect(timeline).toContainText("An older assessment.");
      await timeline.locator("details.delib-d > summary").click();
      await expect(timeline).toContainText("Member answers");
    });

    test("a situation with no review has no Council section", async ({ page }) => {
      await stubSituations(page, () => []);
      await page.goto("/monitor.html#situation=sit-1");
      await expect(page.locator('.sit-detail[data-for="sit-1"]')).toBeVisible();
      await expect(page.locator('[id^="sit-evidence-"]')).toContainText("No evidence visible to this account.");
      await expect(page.locator("#sp-council")).toBeEmpty();
    });

    test("Ask Bashir draws the deliberation behind its answer, already open", async ({ page }) => {
      let reviews: unknown[] = [];
      await stubSituations(page, () => reviews);
      await page.route(/\/situations\/sit-1\/ask$/, (route) => {
        const asked = review({ id: "rev-ask", indicator_id: "sit-1", subject_kind: "situation", raw: { ...RAW, question: "Is this a real incident?" } });
        reviews = [asked];
        return route.fulfill({ json: { question: "Is this a real incident?", answer: asked.synthesis, rationale: "r", consensus_score: 1, verification_score: 0.5, review_id: "rev-ask", used: { precedents: [] }, proposal: null, guardrail: "Bashir suggests, it never acts." } });
      });

      await page.goto("/monitor.html#situation=sit-1");
      await expect(page.locator("#sp-council")).toBeEmpty();
      await page.locator("#bx-q").fill("Is this a real incident?");
      await page.locator(".bx-ask button[type=submit]").click();

      const council = page.locator("#sp-council");
      await expect(council.locator("details.delib-d[open]")).toHaveCount(1);
      await expect(council).toContainText("Analyst question");
      await expect(council).toContainText("Is this a real incident?");
      await expectTrace(council);
    });
  });

  test("on a phone the opened deliberation stays inside the screen", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.route(/\/council-reviews$/, (route) => route.fulfill({ json: [review()] }));
    await page.goto("/monitor.html");
    await page.locator('.mode-tab[data-tab="reviews"]').click();
    const trace = page.locator("#tbl-reviews tr.delib-row .delib").first();
    await expect(trace).toContainText("Member answers");
    const box = (await trace.boundingBox())!;
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(390);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  });
});
