import { expect, test } from "@playwright/test";

// index.html is a thin redirect to automation.html now that the Decision
// Engine Canvas (fabric.html) is parked -- Hyper-Automation is the real
// front door. See app/fabric.html for the parked canvas.
test.describe("index.html — redirect", () => {
  test("redirects to automation.html", async ({ page }) => {
    await page.goto("/index.html");
    await page.waitForLoadState("networkidle");
    await expect(page).toHaveURL(/automation\.html$/);
    await expect(page).toHaveTitle(/Hyper-Automation/);
  });
});
