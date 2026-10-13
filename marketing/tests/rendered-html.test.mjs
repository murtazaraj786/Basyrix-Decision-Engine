import assert from "node:assert/strict";
import test from "node:test";
import { loadWorkerArtifact } from "../scripts/worker-artifact.mjs";

const developmentPreviewMeta =
  /<meta(?=[^>]*\bname=["']codex-preview["'])(?=[^>]*\bcontent=["']development["'])[^>]*>/i;

test("renders development preview metadata", async () => {
  const worker = await loadWorkerArtifact();
  try {
  const response = await worker.dispatchFetch("http://localhost/", {
    headers: { accept: "text/html" },
  });
  assert.equal(response.status, 200);
  assert.match(
    response.headers.get("content-type") ?? "",
    /^text\/html\b/i,
  );
  assert.match(await response.text(), developmentPreviewMeta);
  } finally { await worker.dispose(); }
});
