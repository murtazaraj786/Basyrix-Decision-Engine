import assert from "node:assert/strict";
import test from "node:test";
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
    ["/shield", "See the device.", "registry_run_key_set", "https://spyshield.basyrix.com/protection#agents", "unsigned previews"],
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
      }
      if (path === "/enterprise") {
        const sections = [
          ["cloud-labs", "/product/labs-assessment.webp"],
          ["secops-bashir", "/product/secops-monitor.jpg"],
          ["mobile-security", "/product/godseye.jpg"],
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
        assert.ok(html.includes("https://spyshield.basyrix.com/fleet-map?demo"));
        assert.ok(!html.includes("https://godseye.basyrix.com"));
      }
      assert.doesNotMatch(html, /<meta[^>]+name=["']codex-preview["']/i);
    }
  } finally {
    await worker.dispose();
  }
});
