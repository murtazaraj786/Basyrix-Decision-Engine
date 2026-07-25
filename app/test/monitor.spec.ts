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
