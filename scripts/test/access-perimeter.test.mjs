// The Zero Trust perimeter in front of the internal apps (frontends/shared/access-perimeter.js).
// Signs real RS256 tokens with a throwaway key and serves its JWKS from a stubbed fetch.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, createSign } from "node:crypto";
import { withAccessPerimeter, verifyAccessToken, resetAccessKeyCache } from "../../frontends/shared/access-perimeter.js";
import mailWorker from "../../frontends/mail/src/index.js";
import secopsWorker from "../../frontends/secops/src/index.js";

const TEAM = "basyrix.cloudflareaccess.com";
const AUD = "aud-internal-apps";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "RS256" };
const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");

function sign(claims = {}, { kid = "k1", key = privateKey } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const head = b64({ alg: "RS256", kid, typ: "JWT" });
  const body = b64({ aud: [AUD], iss: `https://${TEAM}`, email: "owner@basyrix.com", sub: "s1", iat: now, nbf: now, exp: now + 600, ...claims });
  const signature = createSign("RSA-SHA256").update(`${head}.${body}`).sign(key).toString("base64url");
  return `${head}.${body}.${signature}`;
}

const realFetch = globalThis.fetch;
let certFetches = 0;
beforeEach(() => {
  resetAccessKeyCache();
  certFetches = 0;
  globalThis.fetch = async (url) => {
    if (String(url) === `https://${TEAM}/cdn-cgi/access/certs`) {
      certFetches++;
      return Response.json({ keys: [jwk] });
    }
    return realFetch(url);
  };
});

const inner = { fetch: async () => new Response("app") };
const env = { ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: `other-aud, ${AUD}` };
const req = (headers = {}, path = "/") => new Request(`https://secops.basyrix.com${path}`, { headers });

test("lets a request with a valid Access token through, from the header or the CF_Authorization cookie", async () => {
  const app = withAccessPerimeter(inner);
  assert.equal((await app.fetch(req({ "cf-access-jwt-assertion": sign() }), env)).status, 200);
  assert.equal((await app.fetch(req({ cookie: `session=x; CF_Authorization=${sign()}` }), env)).status, 200);
  assert.equal(certFetches, 1, "signing keys are cached");
});

test("refuses missing, forged, expired, wrong-audience and wrong-issuer tokens", async () => {
  const app = withAccessPerimeter(inner);
  const { privateKey: attacker } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const bad = {
    missing: undefined,
    garbage: "not.a.jwt",
    forged: sign({}, { key: attacker }),
    expired: sign({ exp: Math.floor(Date.now() / 1000) - 3600 }),
    notYet: sign({ nbf: Math.floor(Date.now() / 1000) + 3600 }),
    wrongAud: sign({ aud: ["someone-elses-app"] }),
    wrongIss: sign({ iss: "https://evil.cloudflareaccess.com" }),
    unknownKid: sign({}, { kid: "k9" }),
  };
  for (const [name, token] of Object.entries(bad)) {
    const res = await app.fetch(req(token ? { "cf-access-jwt-assertion": token } : {}), env);
    assert.equal(res.status, 403, name);
    assert.equal((await res.json()).code, "access_required", name);
  }
  // An HTML visitor gets a page, not JSON.
  const page = await app.fetch(req({ accept: "text/html" }), env);
  assert.match(await page.text(), /Basyrix \| Access required/);
});

test("a token signed with alg none or HS256 is refused", async () => {
  const head = b64({ alg: "none", kid: "k1" });
  const body = b64({ aud: [AUD], iss: `https://${TEAM}`, exp: Math.floor(Date.now() / 1000) + 600 });
  assert.equal(await verifyAccessToken(`${head}.${body}.`, { teamDomain: TEAM, audiences: [AUD] }), null);
  const hs = b64({ alg: "HS256", kid: "k1" });
  assert.equal(await verifyAccessToken(`${hs}.${body}.abc`, { teamDomain: TEAM, audiences: [AUD] }), null);
});

test("fails closed when the Access signing keys cannot be fetched", async () => {
  globalThis.fetch = async () => new Response("down", { status: 500 });
  assert.equal((await withAccessPerimeter(inner).fetch(req({ "cf-access-jwt-assertion": sign() }), env)).status, 403);
});

test("passes through while unconfigured, unless ACCESS_REQUIRED is true", async () => {
  const app = withAccessPerimeter(inner);
  assert.equal((await app.fetch(req(), {})).status, 200);
  assert.equal((await app.fetch(req(), { ACCESS_REQUIRED: "true" })).status, 503);
});

test("Mail keeps secure-message links reachable for outside recipients, and nothing else", async () => {
  const mailEnv = { ...env, ASSETS: { fetch: async () => new Response("asset") }, MAIL_API: { fetch: async () => Response.json({ sealed: true }) } };
  const at = (path) => new Request(`https://mail.basyrix.com${path}`);
  assert.equal((await mailWorker.fetch(at("/secure.html"), mailEnv)).status, 200);
  assert.equal((await mailWorker.fetch(at("/mail/secure/abc123"), mailEnv)).status, 200);
  for (const path of ["/", "/mail.html", "/mail/folders", "/auth/me", "/securex", "/mail/securex"]) {
    assert.equal((await mailWorker.fetch(at(path), mailEnv)).status, 403, path);
  }
});

test("SecOps lets only the key-gated machine ingest routes skip Access", async () => {
  const seen = [];
  const secopsEnv = { ...env, ASSETS: { fetch: async () => new Response("asset") }, SECOPS_PORTAL: { fetch: async (r) => (seen.push(new URL(r.url).pathname), Response.json({ ok: true })) } };
  const post = (path) => new Request(`https://secops.basyrix.com${path}`, { method: "POST" });
  assert.equal((await secopsWorker.fetch(post("/ingest/torq/dashboard-event"), secopsEnv)).status, 200);
  assert.equal((await secopsWorker.fetch(post("/ingest/misp/indicator"), secopsEnv)).status, 200);
  for (const path of ["/ingest/simulate", "/ingest/cloudtrail", "/ingest/feeds/sync", "/ingest/misp/simulate", "/", "/auth/login"]) {
    assert.equal((await secopsWorker.fetch(post(path), secopsEnv)).status, 403, path);
  }
  assert.deepEqual(seen, ["/ingest/torq/dashboard-event", "/ingest/misp/indicator"]);
});
