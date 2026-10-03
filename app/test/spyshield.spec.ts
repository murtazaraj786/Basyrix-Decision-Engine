import { gzipSync } from "node:zlib";
import { expect, test, type Page } from "@playwright/test";

/** Minimal ustar archive, same layout as a real sysdiagnose. */
function tar(files: Record<string, string>): Buffer {
  const out: Buffer[] = [];
  for (const [name, content] of Object.entries(files)) {
    const body = Buffer.from(content);
    const h = Buffer.alloc(512);
    // Paths over 100 bytes go in the ustar prefix field, as real archivers do.
    let short = name;
    if (name.length > 100) {
      const cut = name.indexOf("/", name.length - 101);
      h.write(name.slice(0, cut), 345);
      short = name.slice(cut + 1);
    }
    h.write(short, 0, 100);
    h.write("0000644\0", 100);
    h.write(body.length.toString(8).padStart(11, "0") + "\0", 124);
    h.write("0", 156);
    h.write("ustar\0", 257);
    h.write("        ", 148);
    h.write(h.reduce((s, x) => s + x, 0).toString(8).padStart(6, "0") + "\0 ", 148);
    out.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  out.push(Buffer.alloc(1024));
  return Buffer.concat(out);
}

const ROOT = "sysdiagnose_2024.05.01_10-00-00+0100_iPhone-OS_iPhone_21E236";

async function mockApi(page: Page, opts: { signedIn?: boolean } = {}) {
  let signedIn = Boolean(opts.signedIn);
  const submitted: any[] = [];
  await page.route("**/spyshield/public/status", (r) => r.fulfill({ json: { indicators: 11480, feeds: new Array(19).fill({}) } }));
  await page.route("**/spyshield/me", (r) => (signedIn ? r.fulfill({ json: { plan: "free", roles: ["spyshield"] } }) : r.fulfill({ status: 401, json: { detail: "sign in" } })));
  await page.route("**/auth/signup/spyshield", (r) => {
    signedIn = true;
    return r.fulfill({ json: { user: { roles: ["spyshield"] } } });
  });
  await page.route("**/spyshield/public/check-link", (r) =>
    r.fulfill({
      json: {
        urls: ["https://weather4free.com/x"],
        verdict: "compromised",
        summary: "This link belongs to known spyware infrastructure. Do not open it.",
        indicators_checked: 11480,
        locked_count: 0,
        findings: [{ id: "ioc.pegasus.pegasus", kind: "ioc", severity: "critical", confidence: "high", title: "Pegasus mercenary spyware indicators found", detail: "match", operator: "NSO Group", evidence: [{ type: "domain", value: "weather4free.com" }], remediation: ["Do not factory-reset the phone yet"] }],
      },
    })
  );
  await page.route("**/spyshield/scans", async (r) => {
    if (r.request().method() !== "POST") return r.fulfill({ json: [] });
    const body = r.request().postDataJSON();
    submitted.push(body);
    return r.fulfill({
      json: {
        id: "scan_test",
        created_at: new Date().toISOString(),
        platform: body.platform,
        device: body.device,
        verdict: "suspicious",
        summary: "Basyrix Shield found signs that need a closer look.",
        indicators_checked: 11480,
        locked_count: 1,
        findings: [
          { id: "ios.persistence.shutdown", kind: "heuristic", severity: "high", confidence: "medium", title: "Hidden process stalled your last restart", detail: "d", evidence: [], remediation: [] },
          { id: "ios.mimicry", kind: "heuristic", severity: "high", confidence: "medium", locked: true, title: "Suspicious activity found", detail: "Pro", evidence: [], remediation: [] },
        ],
      },
    });
  });
  return { submitted };
}

test.describe("spyshield.html — consumer scanner", () => {
  test("loads with no console/page exceptions and shows live intel counts", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    page.on("console", (m) => {
      if (m.type() === "error" && !m.text().startsWith("Failed to load resource")) errors.push(m.text());
    });
    await mockApi(page);
    await page.goto("/spyshield.html");
    await expect(page).toHaveTitle(/Basyrix Shield/);
    await expect(page.locator("#tIoc")).toHaveText("11,480");
    await page.waitForLoadState("networkidle");
    expect(errors, errors.join("; ")).toHaveLength(0);
  });

  test("checks a pasted message without an account", async ({ page }) => {
    await mockApi(page);
    await page.goto("/spyshield.html#link");
    await page.fill("#linkText", "Your parcel: https://weather4free.com/x");
    await page.click("#linkBtn");
    await expect(page.locator("#linkResult .verdict h2")).toHaveText("Spyware link. Do not open it");
    await expect(page.locator("#linkResult")).toContainText("NSO Group");
  });

  test("parses a sysdiagnose in the browser, asks for a free account, then shows the verdict", async ({ page }) => {
    const { submitted } = await mockApi(page);
    await page.goto("/spyshield.html#scan-ios");
    const archive = gzipSync(
      tar({
        [`${ROOT}/system_logs.logarchive/Extra/shutdown.log`]: "remaining client pid: 412 (/private/var/db/com.apple.xpc.roleaccountd.staging/rolexd)\n",
        [`${ROOT}/ps.txt`]: "USER UID PID COMMAND\nmobile 501 777 /private/var/tmp/bh\n",
        [`${ROOT}/logs/SystemVersion/SystemVersion.plist`]: "<key>ProductVersion</key><string>17.4.1</string>",
      })
    );
    await page.setInputFiles("#iosFile", { name: `${ROOT}.tar.gz`, mimeType: "application/gzip", buffer: archive });

    await expect(page.locator("#authModal")).toHaveClass(/on/);
    await page.fill("#aEmail", "worried@example.com");
    await page.fill("#aPass", "correct horse battery");
    await page.click("#authGo");

    await expect(page.locator("#resultBody .verdict h2")).toHaveText("Something needs a closer look");
    await expect(page.locator("#resultBody .upsell")).toContainText("1 finding needs Pro");
    expect(submitted).toHaveLength(1);
    expect(submitted[0].platform).toBe("ios");
    expect(submitted[0].device.os_version).toBe("17.4.1");
    expect(submitted[0].artifacts.shutdown_delays[0].path).toContain("roleaccountd");
    // Privacy: only extracted fields are sent, never file contents.
    expect(JSON.stringify(submitted[0])).not.toContain("remaining client pid");
  });

  test("generates a signup password in the browser, offers it only for signup, and keeps it out of storage", async ({ page }) => {
    await mockApi(page);
    await page.goto("/spyshield.html");
    await page.click("#navAuth");
    // Sign-in is for a password you already have, so no generator there.
    await expect(page.locator("#aPassGen")).toBeHidden();

    await page.click('[data-atab="signup"]');
    await page.click("#aPassGen");
    const generated = await page.inputValue("#aPass");
    expect(generated).toHaveLength(20);
    await expect(page.locator("#aPass")).toHaveAttribute("type", "text");
    await expect(page.locator("#aPassCopy")).toBeVisible();
    await page.click("#aPassGen");
    expect(await page.inputValue("#aPass")).not.toBe(generated);
    expect(await page.evaluate(() => localStorage.length + sessionStorage.length)).toBe(0);

    // Switching away drops it rather than carrying it into the sign-in field.
    await page.click('[data-atab="login"]');
    expect(await page.inputValue("#aPass")).toBe("");
    await expect(page.locator("#aPass")).toHaveAttribute("type", "password");
  });

  test("shows the published Android release with its checksums", async ({ page }) => {
    await mockApi(page);
    await page.route("**/downloads/spyshield-release.json", (r) =>
      r.fulfill({ json: { version_name: "1.0.7", version_code: 107, sha256: "ab".repeat(32), cert_sha256: "1d06a935", size: 57344 } })
    );
    await page.goto("/spyshield.html#scan-android");
    await expect(page.locator("#apkLink")).toHaveText("Download Basyrix Shield 1.0.7 (56 KB)");
    await expect(page.locator("#apkSha")).toHaveText("ab".repeat(32));
    await expect(page.locator("#apkVerify")).toBeVisible();
  });

  test("says the Android app is coming soon before the first release", async ({ page }) => {
    await mockApi(page);
    await page.route("**/downloads/spyshield-release.json", (r) => r.fulfill({ status: 404, json: { detail: "no release published yet" } }));
    await page.goto("/spyshield.html#scan-android");
    await expect(page.locator("#apkLink")).toHaveText("Android app coming soon");
    await expect(page.locator("#apkLink")).not.toHaveAttribute("href");
  });
});
