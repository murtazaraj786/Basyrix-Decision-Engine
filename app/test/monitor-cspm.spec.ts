import { expect, test } from "@playwright/test";

for (const width of [1440, 390]) {
  test(`cloud posture onboarding and scan at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    let connected = false, scanned = false;
    await page.route(/\/cspm\//, async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/cspm/connections" && route.request().method() === "POST") {
        const body = route.request().postDataJSON();
        expect(body).toMatchObject({ provider: "aws", name: "Production", regions: ["us-east-1"] });
        connected = true;
        return route.fulfill({ json: { id: "c1", name: "Production", provider: "aws", account_id: "123456789012", regions: ["us-east-1"] }, status: 201 });
      }
      if (path === "/cspm/connections") return route.fulfill({ json: connected ? [{ id: "c1", name: "Production", provider: "aws", account_id: "123456789012", regions: ["us-east-1"] }] : [] });
      if (path.endsWith("/scan")) { scanned = true; return route.fulfill({ json: { evaluated: 2, errors: 0, new_situations: 1 } }); }
      if (path === "/cspm/results") return route.fulfill({ json: scanned ? [{ connection_id: "c1", check_id: "aws-s3-public-policy", resource: "public-bucket", title: "Public bucket policy", severity: "critical", service: "S3", cis: "2.1.5", remediation: "Remove public access.", status: "fail", detail: "Unconditioned public Allow", resolved: false, situation_id: "sit-1" }] : [] });
      if (path === "/cspm/summary") return route.fulfill({ json: scanned ? { passed: 1, failed: 1, errors: 0, evaluated: 2, score: 50 } : { passed: 0, failed: 0, errors: 0, evaluated: 0, score: null } });
      return route.fulfill({ status: 404 });
    });
    await page.goto("/monitor.html");
    await page.locator('.mode-tab[data-tab="cspm"]').click();
    await expect(page.locator("#cspm-connections")).toContainText("No cloud connections");
    await page.locator('#cspm-form [name="name"]').fill("Production");
    await page.locator('#cspm-form [name="access_key_id"]').fill("AKIATEST");
    await page.locator('#cspm-form [name="secret_access_key"]').fill("secret");
    await page.locator('#cspm-form button[type="submit"]').click();
    await expect(page.locator("#cspm-connections")).toContainText("123456789012");
    await page.locator("[data-cspm-scan]").click();
    await expect(page.locator("#cspm-progress")).toContainText("Scan complete");
    await expect(page.locator("#cspm-score")).toContainText("50%");
    await expect(page.locator("#cspm-findings")).toContainText("public-bucket");
    await expect(page.locator("[data-cspm-situation]")).toHaveText("Open situation");
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });
}
