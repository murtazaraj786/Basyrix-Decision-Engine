import { expect, test } from "@playwright/test";

test.describe("automation.html — Hyper-Automation designer", () => {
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

    await page.goto("/automation.html");
    await expect(page).toHaveTitle(/Hyper-Automation/);
    await page.waitForLoadState("networkidle");

    expect(errors, `console/page/network errors: ${errors.join("; ")}`).toHaveLength(0);
  });

  test("pre-loads the SOC Alert Triage example onto the canvas", async ({ page }) => {
    await page.goto("/automation.html");
    const canvas = page.locator("#canvas");
    await expect(canvas).toBeVisible();
    await expect(canvas).not.toBeEmpty();

    const dslOut = page.locator("#dsl-out");
    await expect(dslOut).not.toHaveText("Add a trigger to begin.");
  });

  test("switching tabs shows the corresponding pane", async ({ page }) => {
    await page.goto("/automation.html");

    await expect(page.locator("#pane-dsl")).toBeVisible();
    await expect(page.locator("#pane-log")).toBeHidden();

    await page.locator("#tab-log-btn").click();
    await expect(page.locator("#pane-log")).toBeVisible();
    await expect(page.locator("#pane-dsl")).toBeHidden();

    await page.locator("#tab-eng-btn").click();
    await expect(page.locator("#pane-eng")).toBeVisible();
    await expect(page.locator("#pane-log")).toBeHidden();
  });

  test("Simulate switches to the run log and compiles against the engine", async ({ page }) => {
    await page.goto("/automation.html");

    await page.locator("#sim-btn").click();
    await expect(page.locator("#pane-log")).toBeVisible();

    // Simulate now compiles to real Fabric DSL and calls the live Decision Engine
    // (via functions/[[path]].ts -> secops-api); this static-file test server has
    // no such backend, so this only asserts the compile call is actually attempted.
    const runLog = page.locator("#run-log");
    await expect(runLog).toContainText("Compiling against the live Decision Engine", { timeout: 5000 });
  });
});
