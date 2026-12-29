import assert from "node:assert/strict";
import test from "node:test";
import { cachedPage, isPageView } from "../worker/page-cache.ts";

function setup(version = "v1") {
  const kept = new Map(), waits = [];
  const cache = { match: async (k) => kept.get(k.url)?.clone(), put: async (k, r) => { kept.set(k.url, new Response(await r.text(), r)); } };
  let renders = 0;
  const visit = (path, { headers = {}, v = version, method = "GET", reply } = {}) =>
    cachedPage(new Request(`https://basyrix.com${path}`, { method, headers: { accept: "text/html", ...headers } }), v, cache, { waitUntil: (p) => waits.push(p) },
      async () => { renders++; return reply?.() ?? new Response(`page ${path} ${v}`, { headers: { "content-type": "text/html", "cache-control": "no-store" } }); });
  return { visit, settle: () => Promise.all(waits), renders: () => renders };
}

test("a page is rendered once, then served from the cache with browser revalidation", async () => {
  const s = setup();
  const first = await s.visit("/enterprise");
  assert.equal(await first.text(), "page /enterprise v1");
  await s.settle();
  const second = await s.visit("/enterprise");
  assert.equal(await second.text(), "page /enterprise v1");
  assert.equal(second.headers.get("x-page-cache"), "HIT");
  assert.equal(second.headers.get("cache-control"), "public, max-age=0, must-revalidate");
  assert.equal(s.renders(), 1);
});

test("a new release never serves a page from the old one", async () => {
  const s = setup();
  await (await s.visit("/")).text(); await s.settle();
  assert.equal(await (await s.visit("/", { v: "v2" })).text(), "page / v2");
});

test("navigation data, queries, other methods, errors and cookies are not cached", async () => {
  const s = setup();
  for (const [path, options] of [["/", { headers: { rsc: "1" } }], ["/?a=1", {}], ["/", { method: "POST" }], ["/", { headers: { accept: "text/x-component" } }],
    ["/x", { reply: () => new Response("no", { status: 404, headers: { "content-type": "text/html" } }) }],
    ["/y", { reply: () => new Response("c", { headers: { "content-type": "text/html", "set-cookie": "a=1" } }) }]]) {
    for (let i = 0; i < 2; i++) { const r = await s.visit(path, options); assert.equal(r.headers.get("x-page-cache"), null); await r.text(); await s.settle(); }
  }
  assert.equal(s.renders(), 12);
  assert.equal(isPageView(new Request("https://basyrix.com/file.js", { headers: { accept: "text/html" } })), false);
});
