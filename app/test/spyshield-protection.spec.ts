import { expect, test, type Page } from "@playwright/test";

const RELEASE = {
  version: "0.1.0",
  signed: false,
  preview: true,
  windows: { file: "basyrix-shield-windows-x64.exe", size: 4_718_592, sha256: "a".repeat(64) },
  browser: { file: "basyrix-shield-browser.zip", size: 25_592, sha256: "b".repeat(64) },
};

async function mock(page: Page, opts: { roles?: string[]; plan?: string; release?: object | null } = {}) {
  const roles = opts.roles ?? ["spyshield"];
  const created: any[] = [];
  await page.route("**/downloads/agents/shield-agents-release.json", (r) =>
    opts.release === null ? r.fulfill({ status: 404, json: { detail: "no Shield agent release has been published yet" } }) : r.fulfill({ json: opts.release ?? RELEASE })
  );
  await page.route("**/spyshield/me", (r) => r.fulfill({ json: { roles, plan: opts.plan ?? "free" } }));
  await page.route("**/spyshield/devices", (r) => {
    if (r.request().method() === "POST") {
      created.push(r.request().postDataJSON());
      return r.fulfill({ status: 201, json: { id: "device-1", device_token: "c".repeat(64) } });
    }
    return r.fulfill({ json: { devices: [] } });
  });
  await page.route("**/spyshield/security/overview", (r) => r.fulfill({ json: { devices: { enrolled: 0, connected: 0 }, last_24_hours: [] } }));
  await page.route("**/spyshield/security/policy**", (r) => r.fulfill({ json: { version: 0, policy: { mode: "monitor", classifiers: [], keywords: [], blocked_apps: [], allowed_apps: [], block_uninspectable_files: false } } }));
  return { created };
}

test.describe("spyshield-protection.html: agent downloads and install steps", () => {
  test("shows both preview agents with version, size, SHA-256 and download links", async ({ page }) => {
    await mock(page);
    await page.goto("/spyshield-protection.html");
    const agents = page.locator("#agentList");
    await expect(agents.locator(".agent")).toHaveCount(2);
    await expect(agents).toContainText("Windows agent");
    await expect(agents).toContainText("Chrome and Edge extension");
    await expect(agents).toContainText("Preview 0.1.0");
    await expect(agents).toContainText("SHA-256 " + "a".repeat(64));
    await expect(agents.locator("a.download").first()).toHaveAttribute("href", "/downloads/agents/basyrix-shield-windows-x64.exe");
    await expect(agents.locator("a.download").first()).toHaveText("Download (4.5 MB)");
    await expect(agents.locator("a.download").nth(1)).toHaveAttribute("href", "/downloads/agents/basyrix-shield-browser.zip");
  });

  test("creating a Windows credential shows the download, hash check, enroll and run steps", async ({ page }) => {
    const { created } = await mock(page);
    await page.goto("/spyshield-protection.html");
    await page.fill("#label", "Work laptop");
    await page.check("#consent");
    await page.click("text=Create device credential");
    await expect(page.locator("#tokenPanel")).toBeVisible();
    expect(created[0]).toMatchObject({ platform: "windows", consent: true });
    const steps = page.locator("#installSteps");
    await expect(steps.locator("li")).toHaveCount(4);
    await expect(steps.locator("a.download")).toHaveAttribute("href", "/downloads/agents/basyrix-shield-windows-x64.exe");
    await expect(steps).toContainText("Get-FileHash .\\basyrix-shield-windows-x64.exe -Algorithm SHA256");
    await expect(steps).toContainText(".\\basyrix-shield-windows-x64.exe enroll");
    await expect(steps).toContainText(".\\basyrix-shield-windows-x64.exe run");
  });

  test("creating a browser credential shows the unpacked-extension steps", async ({ page }) => {
    await mock(page);
    await page.goto("/spyshield-protection.html");
    await page.fill("#label", "Chrome at home");
    await page.selectOption("#platform", "browser");
    await page.check("#consent");
    await page.click("text=Create device credential");
    const steps = page.locator("#installSteps");
    await expect(steps.locator("a.download")).toHaveAttribute("href", "/downloads/agents/basyrix-shield-browser.zip");
    await expect(steps).toContainText("Load unpacked");
    await expect(steps).toContainText("Connect Shield");
  });

  test("an account awaiting approval sees why, and cannot enroll or download", async ({ page }) => {
    await mock(page, { roles: ["pending"] });
    await page.goto("/spyshield-protection.html");
    await expect(page.locator("#notice")).toContainText("waiting for admin approval");
    await expect(page.locator("#agentList a.download")).toHaveCount(0);
    await expect(page.locator("#agentList")).toContainText("available once an admin approves your account");
    await expect(page.locator("#enrollment button[type=submit]")).toBeDisabled();
  });

  test("before any release is published it says so instead of offering broken links", async ({ page }) => {
    await mock(page, { release: null });
    await page.goto("/spyshield-protection.html");
    await expect(page.locator("#agentList")).toContainText("No agent release has been published yet");
  });

  test("fits a phone screen", async ({ page }) => {
    await mock(page);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/spyshield-protection.html");
    await expect(page.locator("#agentList .agent")).toHaveCount(2);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });
});

test.describe("managed equipment location readiness", () => {
  test("enterprise fleet admin sees actual inventory but no tracking controls or points", async ({ page }) => {
    await mock(page, { roles: ["tenant_admin"], plan: "enterprise" });
    let requests = 0;
    await page.route("**/spyshield/security/location-readiness", (r) => {
      requests++;
      expect(r.request().method()).toBe("GET");
      return r.fulfill({ json: { location_collection_enabled: false, limit: 500, devices: [
        { id: "asset-1", label: "Test corporate asset", platform: "windows", location_enrollment: "not_available" }
      ] } });
    });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/spyshield-protection.html");
    const panel = page.locator("#managedLocation");
    await expect(panel).toBeVisible();
    await expect(panel).toContainText("Location collection is off.");
    await expect(panel).toContainText("Ownership and device identity have not been independently verified.");
    await expect(panel).toContainText("Ownership unverified");
    await expect(panel).toContainText("Test corporate asset");
    await expect(panel).toContainText("Separate location enrollment unavailable");
    await expect(panel.locator("button,input,canvas,iframe")).toHaveCount(0);
    expect(requests).toBe(1);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await page.route("**/spyshield/security/location-readiness", (r) => r.fulfill({ status: 403, json: { detail: "Unavailable" } }));
    await page.click("#refresh");
    await expect(panel).toContainText("Location readiness unavailable");
    await expect(panel).not.toContainText("Test corporate asset");
  });

  test("rejects unexpected inventory fields instead of displaying partially trusted data", async ({ page }) => {
    await mock(page, { roles: ["tenant_admin"], plan: "enterprise" });
    const good = { id: "asset-1", label: "Synthetic asset", platform: "windows", location_enrollment: "not_available" };
    let response: object = { location_collection_enabled: false, limit: 500, devices: [good] };
    await page.route("**/spyshield/security/location-readiness", (r) => r.fulfill({ json: response }));
    await page.goto("/spyshield-protection.html");
    const panel = page.locator("#managedLocation");
    await expect(panel).toContainText("Synthetic asset");
    response = { location_collection_enabled: false, limit: 500, devices: [{ ...good, extra: "unrecognized" }] };
    await page.click("#refresh");
    await expect(panel).toContainText("Location readiness unavailable");
    await expect(panel).not.toContainText("Synthetic asset");
    response = { location_collection_enabled: false, limit: 500, devices: [good], unexpected: "unrecognized" };
    await page.click("#refresh");
    await expect(panel).toContainText("Location readiness unavailable");
    await expect(panel).not.toContainText("Synthetic asset");
  });

  test("non-admin enterprise accounts do not load location readiness", async ({ page }) => {
    await mock(page, { roles: ["enterprise_customer"], plan: "enterprise" });
    let requests = 0;
    await page.route("**/spyshield/security/location-readiness", (r) => {
      requests++;
      return r.fulfill({ status: 404 });
    });
    await page.goto("/spyshield-protection.html");
    await expect(page.locator("#notice")).toHaveText("Protection status loaded.");
    await expect(page.locator("#managedLocation")).toBeHidden();
    expect(requests).toBe(0);
  });
});
