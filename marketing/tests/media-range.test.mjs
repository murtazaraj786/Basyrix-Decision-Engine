import { test } from "node:test";
import assert from "node:assert/strict";
import { parseRange, serveMedia } from "../worker/media.ts";

const BYTES = new Uint8Array(1000).map((_, i) => i % 256);
const assets = {
  async fetch(request) {
    if (new URL(request.url).pathname !== "/product/clip.mp4") return new Response("nope", { status: 404 });
    assert.equal(request.headers.get("Range"), null, "the asset layer is asked for the whole file");
    return new Response(BYTES, { headers: { "Content-Type": "video/mp4", ETag: '"abc"' } });
  },
};
const req = (range, method = "GET") =>
  new Request("https://basyrix.com/product/clip.mp4", { method, headers: range ? { Range: range } : {} });

test("parseRange handles open, closed, suffix, clamped and bad ranges", () => {
  assert.deepEqual(parseRange("bytes=0-99", 1000), { start: 0, end: 99 });
  assert.deepEqual(parseRange("bytes=900-", 1000), { start: 900, end: 999 });
  assert.deepEqual(parseRange("bytes=-100", 1000), { start: 900, end: 999 });
  assert.deepEqual(parseRange("bytes=-5000", 1000), { start: 0, end: 999 });
  assert.deepEqual(parseRange("bytes=990-5000", 1000), { start: 990, end: 999 });
  assert.equal(parseRange("bytes=1000-", 1000), "unsatisfiable");
  assert.equal(parseRange("bytes=50-10", 1000), "unsatisfiable");
  assert.equal(parseRange("bytes=-0", 1000), "unsatisfiable");
  assert.equal(parseRange(null, 1000), null);
  assert.equal(parseRange("bytes=0-1,5-9", 1000), null);
  assert.equal(parseRange("items=0-1", 1000), null);
});

test("no Range: 200 with the whole file and Accept-Ranges", async () => {
  const res = await serveMedia(req(null), assets);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Accept-Ranges"), "bytes");
  assert.equal(res.headers.get("Content-Type"), "video/mp4");
  assert.equal(res.headers.get("Content-Length"), "1000");
  assert.equal((await res.arrayBuffer()).byteLength, 1000);
});

test("Range: 206 with exactly the requested bytes", async () => {
  const res = await serveMedia(req("bytes=0-1"), assets);
  assert.equal(res.status, 206);
  assert.equal(res.headers.get("Content-Range"), "bytes 0-1/1000");
  assert.equal(res.headers.get("Content-Length"), "2");
  assert.deepEqual([...new Uint8Array(await res.arrayBuffer())], [0, 1]);

  const tail = await serveMedia(req("bytes=998-"), assets);
  assert.equal(tail.status, 206);
  assert.equal(tail.headers.get("Content-Range"), "bytes 998-999/1000");
  assert.deepEqual([...new Uint8Array(await tail.arrayBuffer())], [998 % 256, 999 % 256]);
});

test("unsatisfiable Range: 416 with the size", async () => {
  const res = await serveMedia(req("bytes=5000-"), assets);
  assert.equal(res.status, 416);
  assert.equal(res.headers.get("Content-Range"), "bytes */1000");
});

test("HEAD keeps the headers and drops the body", async () => {
  const res = await serveMedia(req("bytes=0-9", "HEAD"), assets);
  assert.equal(res.status, 206);
  assert.equal(res.headers.get("Content-Length"), "10");
  assert.equal(res.body, null);
});

test("missing asset passes through and other methods are refused", async () => {
  const missing = await serveMedia(new Request("https://basyrix.com/product/none.mp4"), assets);
  assert.equal(missing.status, 404);
  const post = await serveMedia(req(null, "POST"), assets);
  assert.equal(post.status, 405);
});
