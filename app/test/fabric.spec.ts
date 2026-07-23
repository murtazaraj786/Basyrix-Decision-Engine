import { expect, test } from "@playwright/test";

// fabric.html (formerly index.html) is the parked Decision Engine Canvas --
// disconnected from the app's front door but kept in git for later. Loads
// Google Fonts + a CDN icon script (lucide); both stubbed locally so smoke
// tests don't depend on live third-party reachability.
test.beforeEach(async ({ page }) => {
  await page.route("https://fonts.googleapis.com/**", (route) =>
    route.fulfill({ status: 200, contentType: "text/css", body: "" })
  );
  await page.route("https://unpkg.com/lucide*/**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/javascript",
      body: "window.lucide = { createIcons: () => {} };",
    })
  );
});

test.describe("fabric.html — parked Decision Engine canvas", () => {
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

  test("links to the Hyper-Automation designer", async ({ page }) => {
    await page.goto("/fabric.html");
    const link = page.locator('a.nav-link[href="automation.html"]');
    await expect(link).toBeVisible();
    await link.click();
    await expect(page).toHaveURL(/automation\.html$/);
    await expect(page).toHaveTitle(/Hyper-Automation/);
  });
});
