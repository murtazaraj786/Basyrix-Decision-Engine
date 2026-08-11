import { expect, test } from "@playwright/test";

test.describe("monitor.html — SecOps Monitor dashboard", () => {
  test("loads with no console/page exceptions", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().startsWith("Failed to load resource")) errors.push(msg.text());
    });

    await page.goto("/monitor.html");
    await expect(page).toHaveTitle(/Basyrix SecOps Monitor/);
    await page.waitForLoadState("networkidle");

    expect(errors, `console/page errors: ${errors.join("; ")}`).toHaveLength(0);
  });

  // This static-file test server has no soc-monitor backend behind it (that only exists via
  // functions/[[path]].ts -> SOC_MONITOR_API in a real Pages deploy), so the initial
  // GET /dashboard/summary and GET /integrations/misp/status calls both 404 -- this asserts the
  // page surfaces that failure instead of silently showing empty state as if it were real.
  test("surfaces a banner when the backend can't be reached", async ({ page }) => {
    await page.goto("/monitor.html");
    const banner = page.locator("#banner");
    await expect(banner).toHaveClass(/error/, { timeout: 5000 });
    await expect(banner).toContainText(/SecOps Monitor API/i);
  });

  // The map plotted at most one indicator before this: geoPoints() returned an array of length 0
  // or 1. These stub the two endpoints the selection uses so the multi-select behaviour can be
  // exercised without a backend.
  test.describe("map multi-select", () => {
    const INDICATORS = [
      { id: "i-1", value: "alpha.example", indicator_type: "domain", threat_level: "critical", confidence: 0.9, source: "urlhaus", feed_source: "URLhaus", region: null, first_seen: null, last_seen: null, ingested_at: null },
      { id: "i-2", value: "alpha-two.example", indicator_type: "domain", threat_level: "high", confidence: 0.8, source: "urlhaus", feed_source: "URLhaus", region: null, first_seen: null, last_seen: null, ingested_at: null },
      { id: "i-3", value: "beta.example", indicator_type: "domain", threat_level: "low", confidence: 0.4, source: "threatfox", feed_source: "ThreatFox", region: null, first_seen: null, last_seen: null, ingested_at: null },
    ];

    // Routes are matched most-recently-registered first, so the batch-geo route is added last to
    // take precedence over the broader /indicators one.
    async function stubBackend(page: import("@playwright/test").Page) {
      await page.route(/\/indicators(\?.*)?$/, async (route) => {
        await route.fulfill({ json: INDICATORS });
      });
      await page.route(/\/indicators\/geo\?/, async (route) => {
        const ids = new URL(route.request().url()).searchParams.get("ids")!.split(",").filter(Boolean);
        await route.fulfill({
          json: {
            requested: ids.length,
            results: ids.map((id, n) => ({ located: true, indicator_id: id, value: id, severity: "high", ip: "1.2.3.4", lat: 51 + n, lng: -0.1 - n, country: "United Kingdom", city: "London", provider: "freeipapi.com", cached: false })),
          },
        });
      });
    }

    test("selects several indicators, shows a chip each, and clears them together", async ({ page }) => {
      await stubBackend(page);
      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="map"]');
      // loadMapTab fetches /indicators asynchronously and the search only re-renders on input, so
      // filling before the cache lands would search an empty list and never retry.
      await expect(page.locator("#map-stats")).toContainText("3");

      await page.fill("#map-search", "alpha");
      await expect(page.locator("#map-results .geo-result")).toHaveCount(2);

      await page.locator('#map-results .geo-result[data-id="i-1"]').click();
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(1);
      await page.locator('#map-results .geo-result[data-id="i-2"]').click();
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(2);

      // Selected results are marked, so it's visible which of the matches are already plotted.
      await expect(page.locator('#map-results .geo-result[data-id="i-1"]')).toHaveAttribute("aria-pressed", "true");

      // Clicking a selected result again deselects it rather than re-selecting.
      await page.locator('#map-results .geo-result[data-id="i-1"]').click();
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(1);

      await page.click("#map-clear");
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(0);
      await expect(page.locator("#map-search")).toHaveValue("");
    });

    test("Select all matches adds every match at once", async ({ page }) => {
      await stubBackend(page);
      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="map"]');
      // loadMapTab fetches /indicators asynchronously and the search only re-renders on input, so
      // filling before the cache lands would search an empty list and never retry.
      await expect(page.locator("#map-stats")).toContainText("3");
      await page.fill("#map-search", "example");
      await page.click("#map-select-all");
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(3);
    });

    test("enriches a selection via Council and shows the verdict", async ({ page }) => {
      await stubBackend(page);
      const dispatched: string[] = [];
      await page.route(/\/indicators\/enrichment\?/, async (route) => {
        await route.fulfill({ json: { requested: 1, reviews: {} } });
      });
      await page.route(/\/indicators\/[^/]+\/council-review$/, async (route) => {
        dispatched.push(route.request().url());
        await route.fulfill({
          json: { id: "rev-1", indicator_id: "i-1", verdict: "escalate", synthesis: "VERDICT: escalate\n\nActive C2 infrastructure.", consensus_score: 0.9, verification_score: 0.85, session_id: "s-1", created_at: new Date().toISOString(), cached: false },
        });
      });

      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="map"]');
      await expect(page.locator("#map-stats")).toContainText("3");
      await page.fill("#map-search", "alpha.example");
      await page.locator('#map-results .geo-result[data-id="i-1"]').click();
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(1);

      // The cost must be stated before anything is spent, and confirmed explicitly.
      await expect(page.locator("#map-enrich-bar")).toContainText("model calls");
      let prompt = "";
      page.on("dialog", (dialog) => { prompt = dialog.message(); dialog.accept(); });
      await page.click("#map-enrich");

      await expect(page.locator("#map-detail")).toContainText("escalate");
      await expect(page.locator("#map-detail")).toContainText("Active C2");
      expect(prompt).toMatch(/live model calls/i);
      expect(dispatched).toHaveLength(1);
    });

    test("declining the cost prompt dispatches nothing", async ({ page }) => {
      await stubBackend(page);
      const dispatched: string[] = [];
      await page.route(/\/indicators\/enrichment\?/, async (route) => route.fulfill({ json: { requested: 1, reviews: {} } }));
      await page.route(/\/indicators\/[^/]+\/council-review$/, async (route) => {
        dispatched.push(route.request().url());
        await route.fulfill({ json: {} });
      });

      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="map"]');
      await expect(page.locator("#map-stats")).toContainText("3");
      await page.fill("#map-search", "alpha.example");
      await page.locator('#map-results .geo-result[data-id="i-1"]').click();

      page.on("dialog", (dialog) => dialog.dismiss());
      await page.click("#map-enrich");
      await expect(page.locator("#map-detail")).toContainText("Not enriched");
      expect(dispatched, "cancelling the prompt must not spend a deliberation").toHaveLength(0);
    });

    // The link the Indicators table never had -- previously you had to retype a value into the
    // map's search box to plot something you were already looking at.
    test("Plot on an indicator row hands off to the map tab", async ({ page }) => {
      await stubBackend(page);
      await page.goto("/monitor.html");
      await page.click('.mode-tab[data-tab="indicators"]');
      await page.locator("#tbl-indicators tbody tr").first().locator(".plot-btn").click();

      await expect(page.locator("#pane-map")).toHaveClass(/on/);
      await expect(page.locator("#map-chips .geo-chip")).toHaveCount(1);
    });
  });

  test("defaults to the Overview tab and switches tabs on click", async ({ page }) => {
    await page.goto("/monitor.html");
    await expect(page.locator("#pane-overview")).toHaveClass(/on/);
    await expect(page.locator("#pane-threats")).not.toHaveClass(/on/);

    await page.locator('.mode-tab[data-tab="threats"]').click();
    await expect(page.locator("#pane-threats")).toHaveClass(/on/);
    await expect(page.locator("#pane-overview")).not.toHaveClass(/on/);

    // Switching to a data tab without a backend also surfaces a failure banner, not a silent empty table.
    const banner = page.locator("#banner");
    await expect(banner).toContainText(/couldn't load threats/i, { timeout: 5000 });
  });

  test("adding an indicator without a backend surfaces a failure, not a silent no-op", async ({ page }) => {
    await page.goto("/monitor.html");
    await page.locator('.mode-tab[data-tab="indicators"]').click();
    await page.locator("#ind-value").fill("185.220.101.4");
    await page.locator("#ind-add-btn").click();
    const banner = page.locator("#banner");
    await expect(banner).toContainText(/couldn't add indicator/i, { timeout: 5000 });
  });

  test("header links to the other Basyrix surfaces", async ({ page }) => {
    await page.goto("/monitor.html");
    await expect(page.locator('a.nav-link[href="https://auto.basyrix.com/"]')).toBeVisible();
    await expect(page.locator('a.nav-link[href="https://council.basyrix.com/"]')).toBeVisible();
    await expect(page.locator('a.nav-link[href="https://deceng.basyrix.com/"]')).toBeVisible();
  });
});
