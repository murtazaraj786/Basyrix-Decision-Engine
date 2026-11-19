import { expect, test } from "@playwright/test";

// The globe needs WebGL + the MapLibre CDN; these tests cover what must work regardless: access
// gating, demo mode, and the HUD panels driven by /spyshield/godseye.
test.describe("Shield fleet detections", () => {
  test.beforeEach(async ({ page }) => {
    await page.route("https://unpkg.com/maplibre-gl@*/**", (route) => route.abort());
  });

  test("gates non-business accounts and offers the demo", async ({ page }) => {
    await page.route("**/spyshield/godseye**", (r) => r.fulfill({ status: 403, json: { detail: "business only" } }));
    await page.goto("/spyshield-godseye.html");
    await expect(page.locator("#gate")).toHaveClass(/on/);
    await expect(page.locator("#gateTitle")).toHaveText("BUSINESS ONLY");
    await page.click("#gate [data-demo]");
    await expect(page.locator("#demoTag")).toBeVisible();
    await expect(page.locator("#feed .ev").first()).toBeVisible();
  });

  test("renders live aggregates from the API", async ({ page }) => {
    await page.route("**/spyshield/godseye**", (r) =>
      r.fulfill({
        json: {
          scope: "global",
          totals: { scans: 12, compromised: 2, suspicious: 1, at_risk: 3, ios: 7, android: 5 },
          countries: [{ country: "GB", scans: 12, compromised: 2, suspicious: 1 }],
          timeline: [{ day: "2026-10-01", scans: 12, compromised: 2, suspicious: 1 }],
          families: [{ family: "Pegasus", hits: 2 }],
          recent: [{ ts: "2026-10-01T10:00:00Z", country: "GB", platform: "ios", verdict: "compromised", families: ["Pegasus"] }],
          intel: { indicators: 11480, feeds: [{ name: "Pegasus", indicators: 1549, category: "mercenary" }] },
        },
      })
    );
    await page.goto("/spyshield-godseye.html");
    await expect(page.locator("#scope")).toHaveText("GLOBAL");
    await expect(page.locator("#kpis")).toContainText("12");
    await expect(page.locator("#families")).toContainText("Pegasus");
    await expect(page.locator("#feed")).toContainText("United Kingdom");
    await expect(page.locator("#iocCount")).toHaveText("11,480 IOCs");
    await expect(page.locator("#demoTag")).toBeHidden();
  });

  test("switches vision modes", async ({ page }) => {
    await page.goto("/spyshield-godseye.html?demo");
    await page.click('#modes button[data-m="nvg"]');
    await expect(page.locator("body")).toHaveClass(/m-nvg/);
    await page.click('#modes button[data-m="std"]');
    await expect(page.locator("body")).not.toHaveClass(/m-nvg/);
  });
});
