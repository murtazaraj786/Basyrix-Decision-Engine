import { expect, test } from "@playwright/test";

test.describe("atlas.html — Basyrix Atlas shell", () => {
  test("loads in the shared Basyrix app-shell format with no page errors", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("console", (msg) => {
      if (msg.type() === "error" && !msg.text().startsWith("Failed to load resource")) errors.push(msg.text());
    });

    await page.goto("/atlas.html");
    await expect(page).toHaveTitle(/Basyrix Atlas/);
    await expect(page.locator(".logo")).toContainText("BASYRIX");
    await expect(page.locator(".hdr-title")).toContainText("Atlas");
    await expect(page.locator("a.nav-link", { hasText: "Profile" })).toHaveAttribute("href", "/settings");
    await page.waitForLoadState("networkidle");

    expect(errors, `console/page errors: ${errors.join("; ")}`).toHaveLength(0);
  });

  test("filters playbooks and updates the selected response", async ({ page }) => {
    await page.goto("/atlas.html");
    await expect(page.locator("#metric-playbooks")).toHaveText("9");

    await page.locator("#search").fill("mfa");
    await expect(page.locator("#metric-playbooks")).toHaveText("1");
    await expect(page.locator(".playbook")).toContainText("MFA push bombing");

    await page.locator(".playbook").click();
    await expect(page.locator("#detail")).toContainText("MFA push bombing");
  });

  test("switches between playbooks, evidence, and controls panes", async ({ page }) => {
    await page.goto("/atlas.html");
    await expect(page.locator("#list")).toContainText("Suspicious OIDC token reuse");

    await page.locator("[data-tab='evidence']").click();
    await expect(page.locator("#list")).toContainText("Evidence model");

    await page.locator("[data-tab='controls']").click();
    await expect(page.locator("#list")).toContainText("Control mapping");
  });
});
