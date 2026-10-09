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

test("onboards Google Cloud, Azure and Oracle Cloud with provider-specific fields", async ({ page }) => {
  const bodies: any[] = [];
  await page.route(/\/cspm\//, async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/cspm/connections" && route.request().method() === "POST") {
      bodies.push(route.request().postDataJSON());
      return route.fulfill({ json: { id: `c${bodies.length}`, name: bodies.at(-1).name, provider: bodies.at(-1).provider, account_id: "test", regions: bodies.at(-1).regions }, status: 201 });
    }
    if (path === "/cspm/connections") return route.fulfill({ json: bodies.map((b, i) => ({ id: `c${i + 1}`, name: b.name, provider: b.provider, account_id: "test", regions: b.regions })) });
    if (path === "/cspm/results") return route.fulfill({ json: [] });
    return route.fulfill({ json: { passed: 0, failed: 0, errors: 0, evaluated: 0, score: null } });
  });
  await page.goto("/monitor.html");
  await page.locator('.mode-tab[data-tab="cspm"]').click();

  await page.locator("#cspm-provider").selectOption("gcp");
  await expect(page.locator("#cspm-help")).toContainText("Security Reviewer");
  await expect(page.locator('#cspm-form [name="regions"]')).toHaveValue("us-central1");
  await page.locator('#cspm-form [name="name"]').fill("GCP lab");
  await page.locator('#cspm-form [name="service_account_json"]').fill('{"project_id":"lab"}');
  await page.locator('#cspm-form button[type="submit"]').click();
  await expect(page.locator("#cspm-connections")).toContainText("GCP lab");
  expect(bodies[0]).toMatchObject({ provider: "gcp", service_account_json: '{"project_id":"lab"}' });

  await page.locator("#cspm-provider").selectOption("azure");
  await expect(page.locator("#cspm-help")).toContainText("Reader");
  await page.locator('#cspm-form [name="name"]').fill("Azure lab");
  for (const field of ["tenant_id", "client_id", "client_secret", "subscription_id"]) await page.locator(`#cspm-form [name="${field}"]`).fill(field);
  await page.locator('#cspm-form button[type="submit"]').click();
  await expect(page.locator("#cspm-connections")).toContainText("Azure lab");
  expect(bodies[1]).toMatchObject({ provider: "azure", regions: ["eastus"] });

  await page.locator("#cspm-provider").selectOption("oci");
  await expect(page.locator("#cspm-help")).toContainText("inspect/read");
  await page.locator('#cspm-form [name="name"]').fill("OCI lab");
  for (const field of ["tenancy_ocid", "user_ocid", "fingerprint", "private_key"]) await page.locator(`#cspm-form [name="${field}"]`).fill(field);
  await page.locator('#cspm-form button[type="submit"]').click();
  await expect(page.locator("#cspm-connections")).toContainText("OCI lab");
  expect(bodies[2]).toMatchObject({ provider: "oci", regions: ["us-ashburn-1"] });
});
