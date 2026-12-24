import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { Miniflare } from "miniflare";
import { loadWorkerArtifact } from "../scripts/worker-artifact.mjs";

function screenshotIn(html, src, label) {
  const images = [...html.matchAll(/<img\b[^>]*>/gi)].map(([tag]) => tag);
  const image = images.find(tag => tag.includes(' src="' + src + '"'));
  assert.ok(image, label + ' renders an image from ' + src);
  assert.ok(image.match(/\balt="([^"]*)"/)?.[1].trim(), label + ' screenshot has alternative text');
}

function linkIn(html, href, label) {
  const links = [...html.matchAll(/<a\b[^>]*>/gi)].map(([tag]) => tag);
  assert.ok(links.some(tag => tag.includes(' href="' + href + '"')), label + ' links to ' + href);
}

function sectionBody(html, id) {
  const open = [...html.matchAll(/<(section|article)\b[^>]*>/gi)]
    .find(([tag]) => tag.includes(' id="' + id + '"'));
  assert.ok(open, 'dedicated section #' + id + ' is server-rendered');
  const tag = open[1];
  const start = open.index + open[0].length;
  const tags = new RegExp('</?' + tag + '\\b[^>]*>', 'gi');
  tags.lastIndex = start;
  let depth = 1;
  let match;
  while ((match = tags.exec(html))) {
    depth += match[0].startsWith('</') ? -1 : 1;
    if (depth === 0) return html.slice(start, match.index);
  }
  assert.fail('section #' + id + ' is not closed');
}

test("the production Worker serves the Shield, platform, product and builder pages", async () => {
  const worker = await loadWorkerArtifact();
  const pages = [
    ["/", "Check your phone", "#link-check", "Start a free check", "https://spyshield.basyrix.com/protection#agents", "href=\"/enterprise#build-checks\""],
    ["/enterprise", "Follow the evidence.", "secops-monitor.jpg", "id=\"mobile-security\"", "https://spyshield.basyrix.com/protection#agents", "id=\"build-checks\"", "check them for known vulnerabilities", "UTC timestamp adapter"],
    ["/workspace", "Open a workspace.", "Cloud Labs", "private Android checks", "adult Family circles"],
    ["/shield", "See the device.", "registry_run_key_set", "https://spyshield.basyrix.com/protection#agents", "unsigned previews", 'href="/shield/wearables"', "Mauritius street detail", "delete all personal scan history"],
    ["/shield/wearables", "Planned plans and prices", "£38", "£340", "Bangle.js 2", "Bluetooth Low Energy", "Not available to order", "Signed Android v1.0.7 available", "No live location sharing between people yet", "not full street maps", "no preorders"],
    ["/secops", "Search across logs.", "Workers AI"],
    ["/atlas", "Read the report.", "T1547"],
    ["/marketplace", "Your security stack.", "Open workspace"],
    ["/community", "Build something useful.", "Open workspace"],
    ["/marketplace/okta", "Okta", "Open workspace"],
  ];
  try {
    for (const [path, ...expected] of pages) {
      const response = await worker.dispatchFetch(`http://localhost${path}`, { headers: { accept: "text/html" } });
      assert.equal(response.status, 200, path);
      assert.match(response.headers.get("content-type") ?? "", /^text\/html\b/i);
      const html = await response.text();
      for (const phrase of expected) assert.ok(html.includes(phrase), `${path} renders ${phrase}`);
      if (path === "/") {
        const scanner = sectionBody(html, "scanner-preview");
        assert.ok(scanner.includes("See how a check starts."));
        screenshotIn(scanner, "/product/shield-iphone.webp", "Shield scanner preview");
        const platform = sectionBody(html, "platform-preview");
        linkIn(platform, "/enterprise", "Basyrix platform gateway");
        linkIn(platform, "/enterprise#cloud-labs", "Basyrix platform gateway");
        const products = sectionBody(html, "coming-soon");
        assert.ok(products.includes("Location-free check-ins and SOS"));
        assert.ok(products.includes("Physical watch pairing is not available"));
        assert.doesNotMatch(html, /Shield Tag|fleet detections map|detection and response on every family device/i);
      }
      if (path === "/enterprise") {
        linkIn(html, "/workspace", "Enterprise navigation");
        assert.ok(sectionBody(html, "mobile-security").includes("fictional data"));
        assert.ok(sectionBody(html, "enterprise-edr").includes("not enabled in production"));
        const sections = [
          ["cloud-labs", "/product/labs-assessment.webp"],
          ["secops-bashir", "/product/secops-monitor.jpg"],
          ["mobile-security", "/product/shield-android.webp"],
          ["response-atlas", "/product/atlas-catalog.webp"],
          ["hyper-automation", "/product/hyper-automation.jpg"],
        ];
        for (const [id, src] of sections) screenshotIn(sectionBody(html, id), src, id);
        for (const id of ["cloud-labs", "hyper-automation"]) {
          const section = sectionBody(html, id);
          assert.match(section, /\brole="tablist"/, id + " has a labelled tab group");
          assert.match(section, /\brole="tabpanel"/, id + " has an initial panel");
          assert.match(section, /\baria-selected="true"/, id + " selects an initial tab");
        }
        const labs = sectionBody(html, "cloud-labs");
        for (const label of ["Guided labs", "Playgrounds", "Cost estimator"]) {
          assert.ok(labs.includes(label), "Cloud Labs exposes " + label);
        }
        linkIn(labs, "https://labs.basyrix.com/", "Cloud Labs");
        sectionBody(html, "ecosystem");
      }
      if (path === "/shield/wearables") {
        for (const id of ["today", "maps", "hardware", "plans"]) sectionBody(html, id);
        for (const href of ["https://spyshield.basyrix.com/downloads/spyshield.apk", "https://spyshield.basyrix.com/downloads/spyshield.apk.sha256", "https://spyshield.basyrix.com/my-location", "https://spyshield.basyrix.com/spyshield-privacy", "https://www.espruino.com/Bangle.js2", "/location-demo/"]) linkIn(html, href, "Shield wearables");
        assert.match(html, /Concept illustration[^<]*Not a product screenshot/);
        assert.doesNotMatch(html, /<button[^>]*>\s*(?:Buy|Preorder|Order now)/i);
      }
      if (path === "/workspace") {
        for (const href of ["https://labs.basyrix.com/", "https://secops.basyrix.com", "https://auto.basyrix.com", "https://atlas.basyrix.com", "https://deceng.basyrix.com", "https://council.basyrix.com", "/shield", "/enterprise#build-checks"]) linkIn(html, href, "Workspace directory");
        sectionBody(html, "workspace-directory");
      }
      assert.doesNotMatch(html, /(?:godseye\.basyrix\.com|\/product\/godseye\.|\/fleet-map\?demo)/i);
      assert.doesNotMatch(html, /<meta[^>]+name=["']codex-preview["']/i);
    }
  } finally {
    await worker.dispose();
  }
});

test("the production static asset directory serves the synthetic map and its modules", async () => {
  const dist = resolve(import.meta.dirname, "../dist");
  const config = JSON.parse(await readFile(resolve(dist, "server/wrangler.json"), "utf8"));
  assert.equal(resolve(dist, "server", config.assets.directory), resolve(dist, "client"));
  const worker = new Miniflare({
    modules: true,
    script: 'export default { fetch() { return new Response("unexpected dynamic fallback", { status: 404 }); } }',
    compatibilityDate: "2026-07-30",
    assets: { directory: resolve(dist, "client"), binding: "ASSETS", assetConfig: { html_handling: "auto-trailing-slash" } },
  });
  try {
    const page = await worker.dispatchFetch("http://localhost/location-demo/");
    assert.equal(page.status, 200);
    assert.match(page.headers.get("content-type"), /^text\/html/);
    const html = await page.text();
    for (const phrase of ["Demo data only", "Sample points, not live positions", "OpenStreetMap contributors", "connect-src https://tiles.openfreemap.org"]) {
      assert.ok(html.includes(phrase), phrase);
    }
    for (const file of ["workspace.mjs", "workspace-model.mjs", "workspace.css"]) {
      const asset = await worker.dispatchFetch("http://localhost/location-demo/" + file);
      assert.equal(asset.status, 200, file);
      const body = await asset.text();
      assert.doesNotMatch(body, /navigator\.geolocation|\bfetch\s*\(|XMLHttpRequest|\/spyshield\/family/);
    }
    assert.match(await readFile(resolve(dist, "client/_headers"), "utf8"), /Permissions-Policy: geolocation=\(\)/);
  } finally {
    await worker.dispose();
  }
});
