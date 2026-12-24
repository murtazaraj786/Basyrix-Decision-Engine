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
  let latestResult: any = null;
  await page.route("**/spyshield/scans/scan_test", r => latestResult ? r.fulfill({json:latestResult}) : r.fulfill({status:404,json:{detail:"scan not found"}}));
  await page.route("**/spyshield/public/status", (r) => r.fulfill({ json: { indicators: 11480, feeds: new Array(19).fill({}) } }));
  await page.route("**/spyshield/me", (r) => (signedIn ? r.fulfill({ json: { plan: "free", roles: ["spyshield"] } }) : r.fulfill({ status: 401, json: { detail: "sign in" } })));
  const signups: any[] = [];
  // Cloudflare Turnstile: the site key from auth-api, and a stand-in widget that solves at once.
  await page.route("**/auth/signup-config", (r) => r.fulfill({ json: { turnstile_site_key: "test-site-key" } }));
  await page.route("https://challenges.cloudflare.com/turnstile/v0/api.js*", (r) =>
    r.fulfill({
      contentType: "application/javascript",
      body: "window.turnstile={render:function(el,o){setTimeout(function(){o.callback('test-turnstile-token')},0);return 'w1'},reset:function(){}};",
    })
  );
  // Signup creates a pending account and emails a link; no session until the email is confirmed.
  await page.route("**/auth/signup/spyshield", (r) => {
    signups.push(r.request().postDataJSON());
    return r.fulfill({ status: 202, json: { user: { roles: ["pending"] }, approval_required: true, email_verification_required: true } });
  });
  await page.route("**/auth/login", (r) => {
    signedIn = true;
    return r.fulfill({ json: { user: { roles: ["pending"] } } });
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
    latestResult = {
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
      };
    return r.fulfill({json:latestResult});
  });
  return { submitted, signups };
}

test.describe("spyshield.html — consumer scanner", () => {
  test("computer agents: release hashes for everyone, setup for approved accounts, a reason for pending ones", async ({ page }) => {
    const release = { version: "0.1.0", windows: { file: "basyrix-shield-windows-x64.exe", size: 4718592, sha256: "a".repeat(64) }, browser: { file: "basyrix-shield-browser.zip", size: 25592, sha256: "b".repeat(64) } };
    let me: any = null;
    await mockApi(page);
    await page.route("**/downloads/agents/shield-agents-release.json", (r) => r.fulfill({ json: release }));
    await page.route("**/spyshield/me", (r) => (me ? r.fulfill({ json: me }) : r.fulfill({ status: 401, json: { detail: "sign in" } })));
    await page.goto("/spyshield.html#scan");
    await page.click("text=Your computer and browser");
    await expect(page.locator("#v-computer")).toHaveClass(/on/);
    await expect(page.locator('[data-agent="windows"]')).toContainText("Preview 0.1.0");
    await expect(page.locator('[data-agent="windows"]')).toContainText("a".repeat(64));
    await expect(page.locator("#agentCta")).toContainText("Create free account");
    await expect(page.locator("#agentCta a")).toHaveCount(0);

    me = { roles: ["spyshield"], plan: "free" };
    await page.goto("/spyshield.html?signed-in#computer");
    await expect(page.locator("#agentCta a")).toHaveAttribute("href", "/protection#agents");

    me = { roles: ["pending"], plan: "free" };
    await page.goto("/spyshield.html?pending#computer");
    await expect(page.locator("#agentHelp")).toContainText("once an admin approves your account");
    await expect(page.locator("#agentCta a")).toHaveCount(0);
  });

  test("opens signup straight away from spyshield.basyrix.com/#signup (the Android app's link)", async ({ page }) => {
    await mockApi(page);
    await page.goto("/spyshield.html#signup");
    await expect(page.locator("#authModal")).toHaveClass(/on/);
    await expect(page.locator("#authGo")).toHaveText("Create account");
    await expect(page.locator("#aCaptcha")).toBeVisible();
  });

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

  test("parses a sysdiagnose in the browser, asks for a free account, confirms the email, then shows the verdict", async ({ page }) => {
    const { submitted, signups } = await mockApi(page);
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
    await expect(page.locator("#aCaptcha")).toBeVisible();
    await page.click("#authGo");

    // Signup sends the CAPTCHA token, then asks the person to confirm their email and sign in.
    await expect(page.locator("#authMsg")).toContainText("Check your inbox");
    expect(signups[0].turnstile_token).toBe("test-turnstile-token");
    expect(submitted).toHaveLength(0);
    await expect(page.locator("#aEmail")).toHaveValue("worried@example.com");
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

  test("keeps the Android download and full checksums within a phone viewport", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await mockApi(page);
    await page.route("**/downloads/spyshield-release.json", (r) =>
      r.fulfill({ json: { version_name: "1.0.7", version_code: 107, sha256: "ab".repeat(32), cert_sha256: "cd".repeat(32), size: 57344 } })
    );
    await page.goto("/spyshield.html#scan-android");
    await page.locator("#apkVerify summary").click();
    await expect(page.locator("#apkCert")).toHaveText("cd".repeat(32));
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  });

  test("says the Android app is coming soon before the first release", async ({ page }) => {
    await mockApi(page);
    await page.route("**/downloads/spyshield-release.json", (r) => r.fulfill({ status: 404, json: { detail: "no release published yet" } }));
    await page.goto("/spyshield.html#scan-android");
    await expect(page.locator("#apkLink")).toHaveText("Android app coming soon");
    await expect(page.locator("#apkLink")).not.toHaveAttribute("href");
  });
});

test.describe("Shield for Business delivery health", () => {
  const HOUR = 3600_000;
  const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();
  async function mockBusiness(page: Page) {
    let tested = false;
    await page.route("**/spyshield/me", (r) => r.fulfill({ json: { plan: "enterprise", roles: ["customer"] } }));
    await page.route("**/spyshield/public/status", (r) => r.fulfill({ json: { indicators: 11480, feeds: [] } }));
    await page.route("**/spyshield/godseye**", (r) => r.fulfill({ json: { totals: { scans: 12, compromised: 1, suspicious: 2 }, intel: { indicators: 11480 }, recent: [] } }));
    await page.route("**/spyshield/scans", (r) => r.fulfill({ json: [] }));
    await page.route("**/spyshield/enrollments/enr_a/test", (r) => {
      tested = true;
      return r.fulfill({ json: { secops: { ok: true, status: 200, detail: "SecOps accepted the link" }, webhook: { ok: false, status: 503, detail: "siem.example.com answered HTTP 503" } } });
    });
    await page.route("**/spyshield/enrollments", (r) =>
      r.fulfill({
        json: [
          {
            id: "enr_a", tenant_id: "t", label: "CFO iPhone", webhook_url: "https://siem.example.com/hook", forward_secops: true, created_by: "u", created_at: iso(48 * HOUR), revoked_at: null,
            delivery: {
              secops: { ok: !tested ? false : true, status: !tested ? 401 : 200, detail: !tested ? "SecOps rejected the ingest key" : "SecOps accepted the link", kind: !tested ? "scan" : "test", at: iso(tested ? 0 : 2 * HOUR), last_ok_at: tested ? iso(0) : null, fail_streak: tested ? 0 : 3 },
              webhook: { ok: true, status: 200, detail: "Delivered to siem.example.com", kind: "scan", at: iso(5 * HOUR), last_ok_at: iso(5 * HOUR), fail_streak: 0 },
            },
          },
          { id: "enr_b", tenant_id: "t", label: "Board iPad", webhook_url: null, forward_secops: true, created_by: "u", created_at: iso(HOUR), revoked_at: null, delivery: {} },
          { id: "enr_c", tenant_id: "t", label: "Kiosk", webhook_url: null, forward_secops: false, created_by: "u", created_at: iso(HOUR), revoked_at: null, delivery: {} },
        ],
      })
    );
  }

  test("shows each destination's health and runs a test with feedback", async ({ page }) => {
    await mockBusiness(page);
    await page.goto("/spyshield.html#business");
    await page.locator('[data-btab="enroll"]').click();
    const cfo = page.locator(".enr-row", { hasText: "CFO iPhone" });
    await expect(cfo.locator(".pill.bad")).toContainText("SecOps: key rejected, never delivered");
    await expect(cfo.locator(".pill.ok")).toContainText("Webhook siem.example.com: delivered 5 h ago");
    await expect(page.locator(".enr-row", { hasText: "Board iPad" }).locator(".pill")).toContainText("SecOps: no deliveries yet");
    const kiosk = page.locator(".enr-row", { hasText: "Kiosk" });
    await expect(kiosk).toContainText("sends detections nowhere");
    await expect(kiosk.locator("[data-test]")).toHaveCount(0);

    await cfo.locator('[data-test="enr_a"]').click();
    await expect(page.locator("#enrTestMsg")).toContainText("SecOps accepted the link. siem.example.com answered HTTP 503.");
    await expect(page.locator("#enrTestMsg")).toHaveClass(/err/);
    await expect(page.locator(".enr-row", { hasText: "CFO iPhone" }).locator(".pill.ok").first()).toContainText("SecOps: delivered test just now");
  });

  test("fits a phone screen", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await mockBusiness(page);
    await page.goto("/spyshield.html#business");
    await page.locator('[data-btab="enroll"]').click();
    await expect(page.locator(".enr-row").first()).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });
});

test("owned scan selection confirms and refreshes only after server success", async ({ page }) => {
  await mockApi(page,{signedIn:true});
  let scans = [
    {id:"scan_1",created_at:"2026-01-01T00:00:00Z",platform:"android",device:{model:"Phone one"},verdict:"clean",families:[],deletable:true},
    {id:"scan_2",created_at:"2026-01-02T00:00:00Z",platform:"android",device:{model:"Phone two"},verdict:"clean",families:[],deletable:true},
    {id:"scan_other",created_at:"2026-01-03T00:00:00Z",platform:"android",device:{model:"Fleet"},verdict:"clean",families:[],deletable:false},
  ];
  const requests:any[]=[];
  let fail=true;
  await page.route("**/spyshield/scans",r=>r.fulfill({json:scans}));
  await page.route("**/spyshield/alerts",r=>r.fulfill({json:[]}));
  await page.route("**/spyshield/scans/delete",r=>{
    const body=r.request().postDataJSON();requests.push(body);
    if(fail)return r.fulfill({status:404,json:{detail:"selection unavailable; refresh history"}});
    const before=scans.length;
    scans=scans.filter(s=>!s.deletable || !(body.all || body.ids.includes(s.id)));
    return r.fulfill({json:{deleted:before-scans.length}});
  });
  await page.goto("/spyshield.html#history");
  await expect(page.locator("[data-scan-select]")).toHaveCount(2);
  await page.locator("[data-scan-select]").first().check();
  page.once("dialog",d=>d.dismiss());
  await page.getByRole("button",{name:"Delete selected (1)"}).click();
  expect(requests).toHaveLength(0);
  page.once("dialog",d=>d.accept());
  await page.getByRole("button",{name:"Delete selected (1)"}).click();
  await expect(page.locator("#historyMsg")).toContainText("selection unavailable");
  await expect(page.locator("[data-row],[data-id=scan_1]")).toHaveCount(1);
  fail=false;
  await page.locator("#scanSelectAll").check();
  page.once("dialog",d=>d.accept());
  await page.getByRole("button",{name:"Delete selected (2)"}).click();
  await expect(page.locator("#historyMsg")).toContainText("Deleted 2 scan(s)");
  expect(requests.at(-1)).toEqual({confirm:true,ids:["scan_1","scan_2"]});
  await expect(page.locator("#historyList")).toContainText("Fleet");
  page.once("dialog",d=>d.accept());
  await page.getByRole("button",{name:"Delete all my scan history"}).click();
  await expect(page.locator("#historyMsg")).toContainText("Deleted 0 scan(s)");
  expect(requests.at(-1)).toEqual({confirm:true,all:true});
});
