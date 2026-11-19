import assert from "node:assert/strict";
import { test } from "node:test";
import worker from "./index.js";

test("legacy toy hostname has no connection to Basyrix applications", async () => {
  const url = "https://godseye.basyrix.com/old-view?demo";
  for (const method of ["GET", "HEAD"]) {
    const result = await worker.fetch(new Request(url, { method }));
    assert.equal(result.status, 410);
    assert.equal(result.headers.get("location"), null);
  }
  assert.equal((await worker.fetch(new Request(url, { method: "POST" }))).status, 405);
});
