import { expect, test } from "@playwright/test";

// fabric.html (formerly index.html) is the parked Decision Engine Canvas --
// disconnected from the app's front door but kept in git for later. It is
// self-contained: inline Basyrix icons (design/icons) and system fonts.
test.describe("fabric.html — parked Decision Engine canvas", () => {
  test("renders the inline Basyrix icon set and requests nothing third-party", async ({ page }) => {
    const external: string[] = [];
    page.on("request", (req) => {
      const url = new URL(req.url());
      if (url.protocol.startsWith("http") && url.hostname !== "localhost" && url.hostname !== "127.0.0.1") external.push(req.url());
    });
    await page.goto("/fabric.html");
    await expect(page.locator(".lane-head svg.bx-icon")).toHaveCount(5);
    await expect(page.locator("svg.bx-icon path").first()).toBeAttached();
    expect(await page.locator("[data-lucide]").count()).toBe(0);
    expect(external).toEqual([]);
  });

  test("loads with no console errors or failed requests", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("console", (msg) => {
      // Failed network requests are asserted precisely (with URL) via the
      // 'response' listener below; Chromium's own duplicate console log of
      // the same failure carries no URL, so skip it here to avoid double
      // counting and an unfilterable favicon.ico false positive.
      if (msg.type() === "error" && !msg.text().startsWith("Failed to load resource")) errors.push(msg.text());
    });
    page.on("response", (res) => {
      // The browser's automatic /favicon.ico probe 404ing is not an app bug.
      if (!res.ok() && !res.url().endsWith("/favicon.ico")) {
        errors.push(`${res.status()} ${res.url()}`);
      }
    });

    await page.goto("/fabric.html");
    await expect(page).toHaveTitle(/Basyrix/);
    await page.waitForLoadState("networkidle");

    expect(errors, `console/page/network errors: ${errors.join("; ")}`).toHaveLength(0);
  });

  test("renders the app shell with content", async ({ page }) => {
    await page.goto("/fabric.html");
    const app = page.locator("#app");
    await expect(app).toBeVisible();
    await expect(app).not.toBeEmpty();
  });

  test("links to the Hyper-Automation designer from the app menu", async ({ page }) => {
    await page.goto("/fabric.html");
    await page.locator("[data-appmenu-open]").click();
    const link = page.locator('#appmenu a[href="https://auto.basyrix.com/"]');
    await expect(link).toBeVisible();
    await expect(page.locator('#appmenu [aria-current="page"]')).toContainText("Decision Engine");
  });

  // The Baselines tab is the one view on this otherwise in-memory canvas that calls a real
  // service (secops-api, via this Worker's /baselines route), so both paths are worth pinning:
  // rendered data when the engine answers, and a stated failure when it doesn't.
  test.describe("baselines tab", () => {
    const SUMMARY = {
      source: { repo: "murtazaraj786/SecurityBaselines", commit: "550dc4646f05d8a483dde225a3a5de9e1cb59822", item_count: 183 },
      total: 183, mapped: 106, unmapped: 77, policies: 24,
      by_product: [{ product: "purview", label: "Microsoft Purview", items: 10, mapped: 10, policies: 4, platforms: [] }],
      frameworks: [{ framework: "ISO_27001_2022", controls: 13, policies: 22 }],
    };
    const POSTURE = {
      tenant_id: "tenant-a", source: SUMMARY.source,
      summary: { compliant: 0, violation: 0, drift: 0, unproven: 1, total: 1 },
      by_product: [{ product: "purview", label: "Microsoft Purview", compliant: 0, violation: 0, drift: 0, unproven: 1 }],
      policies: [{
        policy_ref: "governance.data.purview.dlp_v1", product: "purview", severity: "critical",
        requirement: "O365 and endpoint DLP baseline policies active and enforcing.", description: "DLP baseline",
        status: "unproven", last_evaluated_at: null, last_result: null, evaluation_window_hours: 24,
        evidence_fields: [], compliance_controls: [{ framework: "DORA", control: "Art. 9" }],
        remediation: { workflow_ref: null, description: "re-run the DLP scripts" }, backed_by_count: 4,
      }],
    };

    test("renders the catalog summary and posture from the engine", async ({ page }) => {
      await page.route(/\/baselines\/posture$/, (route) => route.fulfill({ json: POSTURE }));
      await page.route(/\/baselines\/summary$/, (route) => route.fulfill({ json: SUMMARY }));

      await page.goto("/fabric.html");
      await page.locator('button.tab', { hasText: "Baselines" }).click();

      const main = page.locator("#main");
      await expect(main).toContainText("183 Microsoft baseline files");
      await expect(main).toContainText("Microsoft Purview");
      await expect(main).toContainText("governance.data.purview.dlp_v1");
      // An unevaluated baseline must read unproven, not compliant.
      await expect(main).toContainText("unproven");
      await expect(main).toContainText("77 catalog item(s) have no posture policy yet");
    });

    test("says so when the engine is unreachable instead of showing an empty view", async ({ page }) => {
      await page.goto("/fabric.html");
      await page.locator('button.tab', { hasText: "Baselines" }).click();
      await expect(page.locator("#main")).toContainText(/couldn't reach the baselines engine/i, { timeout: 5000 });
    });
  });
});
