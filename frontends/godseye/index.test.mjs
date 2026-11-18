import assert from "node:assert/strict";
import { test } from "node:test";
import worker from "./index.js";

test("legacy map URLs redirect to the SecOps attack map without forwarding query data", async () => {
  const url = "https://godseye.basyrix.com/old-view?demo";
  for (const method of ["GET", "HEAD"]) {
    const result = await worker.fetch(new Request(url, { method }));
    assert.equal(result.status, 302);
    assert.equal(result.headers.get("location"), "https://secops.basyrix.com/#attack-map");
  }
  assert.equal((await worker.fetch(new Request(url, { method: "POST" }))).status, 405);
});
