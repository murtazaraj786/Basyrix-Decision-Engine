// Browser check for /detections. Needs Playwright and a Chromium; run by hand (see DETECTION-ENGINE.md).
// Serve the site first: npm run build && npm run preview (port 4321), and set BASE if different.
const { chromium } = require("playwright");
const fs = require("fs");
const base = process.env.BASE ?? "http://127.0.0.1:4321", out = process.argv[2];
let failures = 0;
const ok = (c, m) => { console.log((c ? "PASS " : "FAIL ") + m); if (!c) failures++; };
(async () => {
  const b = await chromium.launch({ executablePath: process.env.CHROME_BIN, args: ["--no-sandbox"] });
  const ctx = await b.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
  const p = await ctx.newPage(); const errs = []; let dialog = false;
  p.on("pageerror", (e) => errs.push("pageerror: " + e)); p.on("console", (m) => m.type() === "error" && errs.push("console: " + m.text()));
  p.on("dialog", async (d) => { if (d.type() === "confirm") await d.accept(); else { dialog = true; await d.dismiss(); } });
  const reqs = []; p.on("request", (r) => { if (!r.url().startsWith(base) && !r.url().startsWith("blob:") && !r.url().startsWith("data:")) reqs.push(r.url()); });
  await p.goto(base + "/detections", { waitUntil: "networkidle" });

  await p.click("#btn-sample");
  await p.waitForFunction(() => /rules? generated/.test(document.getElementById("gen-status").textContent), null, { timeout: 8000 });
  const titles = await p.$$eval("#rules article h3", (n) => n.map((x) => x.textContent));
  ok(titles.length === 3, "sample generates 3 rules: " + JSON.stringify(titles));
  const pills = await p.$$eval("#rules article .pill", (n) => n.map((x) => x.textContent));
  ok(pills.filter((t) => /3\/3 tests pass|2\/2 tests pass/.test(t)).length === 3, "all 3 rules pass their tests: " + pills.filter((t) => /tests/.test(t)).join(", "));
  const rows = await p.$$eval("#ioc-body tr", (n) => n.length);
  ok(rows === 5, "private IP 10.1.2.3 and benign domain filtered; 5 indicators extracted (got " + rows + ")");
  // KQL tab of the domain rule
  const domainCard = p.locator("#rules article", { hasText: "(domain)" });
  await domainCard.getByRole("tab", { name: "KQL" }).click();
  const kql = await domainCard.locator("pre").textContent();
  ok(/DeviceNetworkEvents/.test(kql) && /endswith "\.cdn-sync\.sample-actor\.test"/.test(kql) && /HostCustomEntity/.test(kql), "domain rule KQL has table, subdomain match and entity columns");
  await domainCard.getByRole("tab", { name: "ARM template" }).click();
  const arm = JSON.parse(await domainCard.locator("pre").textContent());
  ok(arm.resources[0].properties.enabled === false && /^[0-9a-f-]{36}$/.test(arm.resources[0].name.match(/[0-9a-f-]{36}/)[0]), "ARM template is valid JSON and ships disabled");
  const cov = await p.textContent("#coverage");
  ok(/T1059/.test(cov) && /Covered by ATL-001/.test(cov) && /Gap/.test(cov), "coverage shows T1059 covered by ATL-001 and gaps for the rest");
  await p.screenshot({ path: out + "/det-output-d.png", fullPage: true });

  // toggling an indicator regenerates
  await p.locator("#ioc-body tr").first().locator("input[type=checkbox]").uncheck();
  await p.waitForTimeout(500);
  ok((await p.textContent("#ioc-summary")).startsWith("4 of 5"), "unchecking an indicator updates the summary");

  // manual add validation
  await p.selectOption("#ioc-type", "ip"); await p.fill("#ioc-value", "192.168.1.1"); await p.click("#btn-add-ioc");
  ok(/not a public IPv4/.test(await p.textContent("#ioc-status")), "private IP rejected on manual add");

  // save, reload, persistence, open
  await p.click("#btn-save");
  await p.waitForFunction(() => /Saved "/.test(document.getElementById("saved-status").textContent));
  await p.reload({ waitUntil: "networkidle" });
  ok((await p.textContent("#saved-list")).includes("Sample campaign"), "saved report persists across reload (IndexedDB)");
  await p.getByRole("button", { name: "Open" }).first().click();
  await p.waitForFunction(() => /rules? generated/.test(document.getElementById("gen-status").textContent));
  ok((await p.inputValue("#r-title")).startsWith("Sample campaign") && (await p.$$eval("#rules article", (n) => n.length)) >= 1, "opening a saved report restores fields and regenerates rules");

  // export
  const [dl] = await Promise.all([p.waitForEvent("download"), p.click("#btn-export")]);
  const file = out + "/export.json"; await dl.saveAs(file);
  const bundle = JSON.parse(fs.readFileSync(file, "utf8"));
  ok(bundle.schema === 1 && bundle.reports.length === 1, "export produces a schema-1 bundle with 1 report");

  // import into a fresh browser context (empty storage), plus a hostile file
  const ctx2 = await b.newContext({ viewport: { width: 390, height: 844 } });
  const p2 = await ctx2.newPage(); const errs2 = [];
  p2.on("dialog", async (d) => { dialog = true; await d.dismiss(); }); p2.on("pageerror", (e) => errs2.push(String(e)));
  await p2.goto(base + "/detections", { waitUntil: "networkidle" });
  await p2.setInputFiles("#file-import", file);
  await p2.waitForFunction(() => /Imported 1 report/.test(document.getElementById("saved-status").textContent));
  ok((await p2.textContent("#saved-list")).includes("Sample campaign"), "import into a fresh browser restores the report");
  const evil = { schema: 1, exportedAt: "x", reports: [{ id: "EVIL-1", savedAt: "2026-01-01T00:00:00Z", report: { id: "EVIL-1", title: "<img src=x onerror=alert(1)>", published: "2026-01-01", url: "javascript:alert(2)", tlp: "CLEAR", iocs: [{ type: "ip", value: "<script>alert(3)</script>" }, { type: "bogus", value: "x" }], ttps: [], extra: "dropped" } }, { id: "bad lowercase", report: {} }] };
  fs.writeFileSync(out + "/evil.json", JSON.stringify(evil));
  await p2.setInputFiles("#file-import", out + "/evil.json");
  await p2.waitForFunction(() => /Imported 1 report/.test(document.getElementById("saved-status").textContent) && /skipped 1/.test(document.getElementById("saved-status").textContent));
  const injected = await p2.$$eval("#saved-list img, #saved-list script", (n) => n.length);
  ok(injected === 0 && !dialog, "hostile import renders as inert text (no injected elements, no dialogs)");
  await p2.getByRole("button", { name: "Open" }).first().click();
  ok(!(await p2.inputValue("#r-url")).startsWith("javascript:"), "javascript: URL dropped on import");
  await p2.screenshot({ path: out + "/det-saved-m.png", fullPage: false });
  const hs = await p2.evaluate(() => document.documentElement.scrollWidth > innerWidth);
  ok(!hs, "no horizontal scroll at 390px with output visible");

  ok(reqs.length === 0, "no third-party network requests (" + reqs.join(",") + ")");
  ok(errs.length === 0 && errs2.length === 0, "no console/page/CSP errors " + JSON.stringify(errs.concat(errs2)));
  await b.close();
  console.log(failures ? failures + " FAILED" : "ALL PASSED"); process.exit(failures ? 1 : 0);
})();
