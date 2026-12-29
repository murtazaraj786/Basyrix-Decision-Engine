// The Atlas Worker: browsing is public, the detection generator needs an account.
// Runs the real Worker (frontends/atlas/src/index.js) against fake AUTH_API and ASSETS bindings.
import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../../frontends/atlas/src/index.js";

const IDENTITIES = {
  guest: { kind: "guest", subject: "guest", tenant_id: "guest", roles: ["guest"] },
  demo: { kind: "session", subject: "u-demo", tenant_id: "t", roles: ["demo"] },
  soc: { kind: "session", subject: "u-soc", tenant_id: "t", roles: ["soc"] },
  atlas: { kind: "session", subject: "u-atlas", tenant_id: "t", roles: ["atlas"] },
  customer: { kind: "session", subject: "u-cust", tenant_id: "t", roles: ["customer"] },
  tenant_admin: { kind: "session", subject: "u-ta", tenant_id: "t", roles: ["tenant_admin"] },
  admin: { kind: "session", subject: "u-admin", tenant_id: "t", roles: ["admin"] },
};

function setup(who) {
  const assetCalls = [];
  const env = {
    ASSETS: { fetch: async (req) => { assetCalls.push(new URL(req.url).pathname); return new Response("asset", { status: 200 }); } },
    AUTH_API: { fetch: async () => (who === "stale" ? new Response("{}", { status: 401 }) : Response.json(IDENTITIES[who])) },
  };
  return { env, assetCalls };
}
// Browsers send the session cookie; what it is worth is up to AUTH_API in setup().
const get = (path, headers = {}, method = "GET") => new Request(`https://atlas.basyrix.com${path}`, { method, headers: { cookie: "session=test", ...headers } });
const HTML = { accept: "text/html" };

const PUBLIC = ["/", "/attack", "/attack/T1078", "/attack/T1078/", "/docs", "/api/index.json", "/api/recommendations/T1078.json", "/api/matrix-enterprise.json", "/assets/atlas.css", "/assets/matrix.js", "/assets/technique.js", "/assets/appmenu.js"];
const GATED_PAGES = ["/detections", "/detections/", "/detections/index.html"];
const GATED_RESOURCES = ["/assets/detections.js", "/api/detections/index.json", "/api/detections/sentinel/ATL-001.kql", "/api/detections/intel/SAMPLE-001.json"];

test("browsing Atlas is public: a guest gets the pages, the API and the shared assets", async () => {
  for (const path of PUBLIC) {
    const { env } = setup("guest");
    const res = await worker.fetch(get(path, HTML), env);
    assert.equal(res.status, 200, path);
  }
});

test("a guest cannot reach the detection generator: pages redirect to sign-in, resources get 401, and no asset is fetched", async () => {
  for (const path of GATED_PAGES) {
    const { env, assetCalls } = setup("guest");
    const res = await worker.fetch(get(path, HTML), env);
    assert.equal(res.status, 302, path);
    const to = new URL(res.headers.get("location"));
    assert.equal(to.pathname, "/access-denied.html");
    assert.equal(to.searchParams.get("code"), "401");
    assert.equal(to.searchParams.get("surface"), "Detection generator");
    assert.equal(assetCalls.length, 0, `${path} must not touch the asset store`);
  }
  for (const path of GATED_RESOURCES) {
    const { env, assetCalls } = setup("guest");
    const res = await worker.fetch(get(path, { accept: "*/*" }), env);
    assert.equal(res.status, 401, path);
    assert.equal((await res.json()).required, "write");
    assert.equal(assetCalls.length, 0, `${path} must not touch the asset store`);
  }
});

test("HEAD requests are gated the same way", async () => {
  for (const path of [...GATED_PAGES, ...GATED_RESOURCES]) {
    const { env, assetCalls } = setup("guest");
    const res = await worker.fetch(get(path, HTML, "HEAD"), env);
    assert.ok(res.status === 302 || res.status === 401, path);
    assert.equal(assetCalls.length, 0, path);
  }
});

test("path tricks do not walk around the gate", async () => {
  const tricks = ["//detections", "/./detections", "/%64etections", "/Detections", "/DETECTIONS/index.html", "/detections//index.html", "/assets//detections.js", "/assets/%64etections.js", "/assets/Detections.js", "/api//detections/index.json", "/api/%64etections/index.json", "/API/detections/index.json"];
  for (const path of tricks) {
    const { env, assetCalls } = setup("guest");
    const res = await worker.fetch(get(path, { accept: "*/*" }), env);
    assert.ok(res.status === 302 || res.status === 401, `${path} answered ${res.status}`);
    assert.equal(assetCalls.length, 0, `${path} reached the asset store`);
  }
});

test("a signed-in account with atlas write gets the generator: soc, atlas, customer, tenant_admin and admin", async () => {
  for (const who of ["soc", "atlas", "customer", "tenant_admin", "admin"]) {
    for (const path of [...GATED_PAGES, ...GATED_RESOURCES]) {
      const { env } = setup(who);
      const res = await worker.fetch(get(path, HTML), env);
      assert.equal(res.status, 200, `${who} ${path}`);
    }
  }
});

test("the read-only demo role browses Atlas but is refused the generator with 403", async () => {
  for (const path of PUBLIC) assert.equal((await worker.fetch(get(path, HTML), setup("demo").env)).status, 200, path);
  for (const path of GATED_PAGES) {
    const res = await worker.fetch(get(path, HTML), setup("demo").env);
    assert.equal(res.status, 302);
    assert.equal(new URL(res.headers.get("location")).searchParams.get("code"), "403");
  }
  for (const path of GATED_RESOURCES) assert.equal((await worker.fetch(get(path), setup("demo").env)).status, 403, path);
});

test("without a credential the answer is guest, decided at the edge; any credential is checked by auth-api", async () => {
  const ask = async (headers) => {
    const { env, assetCalls } = setup("admin"); // auth-api would say admin: being asked is what grants access
    let asked = 0;
    const real = env.AUTH_API.fetch;
    env.AUTH_API.fetch = (req) => { asked++; return real(req); };
    const res = await worker.fetch(new Request("https://atlas.basyrix.com/api/detections/index.json", { headers }), env);
    return [res.status, asked, assetCalls.length];
  };
  assert.deepEqual(await ask({}), [401, 0, 0]);
  assert.deepEqual(await ask({ cookie: "theme=dark" }), [401, 0, 0]);
  for (const headers of [{ cookie: "a=b; session=x" }, { cookie: "session=" }, { cookie: "SESSION" }, { authorization: "Bearer x" }, { "x-api-key": "" }]) {
    assert.deepEqual(await ask(headers), [200, 1, 1], JSON.stringify(headers));
  }
});

test("a dead session is treated as signed out and its cookie is cleared", async () => {
  const res = await worker.fetch(get("/detections", HTML), setup("stale").env);
  assert.equal(res.status, 302);
  assert.equal(new URL(res.headers.get("location")).searchParams.get("code"), "401");
  assert.match(res.headers.get("set-cookie") ?? "", /Max-Age=0/);
});

test("a broken identity service fails closed rather than serving the generator", async () => {
  const assetCalls = [];
  const env = {
    ASSETS: { fetch: async (req) => { assetCalls.push(req.url); return new Response("asset"); } },
    AUTH_API: { fetch: async () => new Response("boom", { status: 500 }) },
  };
  const res = await worker.fetch(get("/api/detections/index.json"), env);
  assert.equal(res.status, 500);
  assert.equal(assetCalls.length, 0);
});

test("Atlas forwards its entitlement and deployment requests only to the data service", async () => {
  const { env } = setup("atlas");
  const calls = [];
  env.SECOPS_DATA = { fetch: async req => { calls.push(new URL(req.url).pathname); return Response.json({}); } };
  env.ASSETS = { fetch: async () => new Response(null, { status: 404 }) };
  for (const path of ["/hub/v1/me", "/hub/v1/atlas/deployments"]) {
    assert.equal((await worker.fetch(get(path), env)).status, 200);
  }
  for (const path of ["/hub/v1/connections", "/hub/v1/query/azure", "/hub/v1/audit", "/hub/v1/atlas-other"]) {
    assert.equal((await worker.fetch(get(path, {accept:"application/json"}), env)).status, 404);
  }
  assert.deepEqual(calls, ["/hub/v1/me", "/hub/v1/atlas/deployments"]);
});
