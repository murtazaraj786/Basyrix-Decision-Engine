import assert from "node:assert/strict";
import test from "node:test";
import { loadWorkerArtifact } from "../scripts/worker-artifact.mjs";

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
      if (path === "/enterprise") {
        assert.ok(html.includes("https://spyshield.basyrix.com/fleet-map?demo"));
        assert.ok(!html.includes("https://godseye.basyrix.com"));
      }
      assert.doesNotMatch(html, /<meta[^>]+name=["']codex-preview["']/i);
    }
  } finally {
    await worker.dispose();
  }
});
