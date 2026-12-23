import assert from "node:assert/strict";
import test from "node:test";
import { loadWorkerArtifact } from "../scripts/worker-artifact.mjs";

test("Shield surfaces distinguish AV and EDR previews from shipping protection", async () => {
  const worker = await loadWorkerArtifact();
  try {
    for (const path of ["/", "/shield"]) {
      const response = await worker.dispatchFetch(`http://localhost${path}`, { headers: { accept: "text/html" } });
      assert.equal(response.status, 200, path);
      const html = await response.text();
      const section = html.match(/<section\b[^>]*\bid="shield-av-preview"[\s\S]*?<\/section>/)?.[0] ?? "";
      for (const phrase of ["In development", "separately installed ClamAV", "does not require Microsoft Defender",
        "does not watch files in real time or quarantine them", "files you select", "signed Android scanner includes a preview",
        "unsigned previews", "not generally available", 'href="/enterprise#enterprise-edr"']) {
        assert.ok(section.includes(phrase), `${path}: missing ${phrase}`);
      }
      assert.doesNotMatch(section, /godseye|buy now|protected in real time/i, path);
    }
  } finally {
    await worker.dispose();
  }
});
