// The automations-api HTTP contract. Every expectation below was taken from what the TypeScript
// Worker (Hono 4 on workerd) actually returns, and the Rust Worker must return the same bytes.
// Scenarios are grouped by the auth profile the server is started with (see PROFILES in run.mjs).
import assert from "node:assert/strict";
import { expectResponse, matchShape, JSON_TYPE, TEXT_TYPE } from "../lib/http.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const detail = (text) => JSON.stringify({ detail: text });
const denied = (text, required) => JSON.stringify({ detail: text, surface: "automation", required });
const signIn = (required) => denied("sign in to access this", required);
const noRole = (required) => denied("your account does not have access to this", required);
const noScope = (required) => denied("this API key's scope does not cover this", required);
const INVALID = detail("session expired or invalid");
const UNAUTHORIZED = detail("unauthorized");
const NOT_CONFIGURED = detail("server is not configured for auth (missing JWT_SIGNING_SECRET or ML-DSA keys)");
const NOT_FOUND = "404 Not Found";
const SERVER_ERROR = "Internal Server Error";
const HEALTH = '{"service":"automations-api","status":"ok"}';
const missing = (id) => detail(`no saved workflow '${id}'`);

const key = (k) => ({ headers: { "x-api-key": k.key } });
const cookie = (s) => ({ headers: { cookie: s.header } });
const withBody = (cred, body) => ({ ...cred, headers: { ...cred.headers, "content-type": "application/json" }, body: typeof body === "string" ? body : JSON.stringify(body) });

async function create(t, cred, body, label = "create") {
  const res = await t.call(label, "POST", "/automations", withBody(cred, body));
  assert.equal(res.status, 200, res.text);
  return JSON.parse(res.text);
}

/** Empties a tenant through the API so list assertions see only what the scenario made. */
async function purge(t, cred) {
  const res = await t.quiet("GET", "/automations", cred);
  for (const row of JSON.parse(res.text)) await t.quiet("DELETE", `/automations/${row.id}`, cred);
}

export const scenarios = [
  // ---------------------------------------------------------------- health and routing defaults
  {
    profile: "mldsa", name: "health is public and precedes auth", async run(t) {
      expectResponse(await t.call("get", "GET", "/health"), 200, JSON_TYPE, HEALTH);
      expectResponse(await t.call("query", "GET", "/health?probe=1"), 200, JSON_TYPE, HEALTH);
      expectResponse(await t.call("bad cookie", "GET", "/health", { headers: { cookie: "session=garbage" } }), 200, JSON_TYPE, HEALTH);
      expectResponse(await t.call("bad key", "GET", "/health", { headers: { "x-api-key": "nope" } }), 200, JSON_TYPE, HEALTH);
      expectResponse(await t.call("head", "HEAD", "/health"), 200, JSON_TYPE, "");
      // Only GET /health is public: anything else falls through to the auth middleware.
      expectResponse(await t.call("post", "POST", "/health"), 401, JSON_TYPE, signIn("write"));
      expectResponse(await t.call("trailing slash", "GET", "/health/"), 401, JSON_TYPE, signIn("read"));
      expectResponse(await t.call("case", "GET", "/Health"), 401, JSON_TYPE, signIn("read"));
    },
  },
  {
    profile: "mldsa", name: "OPTIONS skips auth and reaches the router", async run(t) {
      expectResponse(await t.call("automations", "OPTIONS", "/automations"), 404, TEXT_TYPE, NOT_FOUND);
      expectResponse(await t.call("health", "OPTIONS", "/health"), 404, TEXT_TYPE, NOT_FOUND);
      expectResponse(await t.call("bad cookie", "OPTIONS", "/automations/x/runs", { headers: { cookie: "session=garbage" } }), 404, TEXT_TYPE, NOT_FOUND);
      expectResponse(await t.call("preflight", "OPTIONS", "/automations", { headers: { origin: "https://auto.basyrix.com", "access-control-request-method": "POST" } }), 404, TEXT_TYPE, NOT_FOUND);
    },
  },
  {
    profile: "mldsa", name: "guest is asked to sign in, with the action the route needs", async run(t) {
      expectResponse(await t.call("list", "GET", "/automations"), 401, JSON_TYPE, signIn("read"));
      expectResponse(await t.call("get", "GET", "/automations/abc"), 401, JSON_TYPE, signIn("read"));
      expectResponse(await t.call("create", "POST", "/automations", { body: "{}" }), 401, JSON_TYPE, signIn("write"));
      expectResponse(await t.call("put", "PUT", "/automations/abc"), 401, JSON_TYPE, signIn("write"));
      expectResponse(await t.call("delete", "DELETE", "/automations/abc"), 401, JSON_TYPE, signIn("write"));
      expectResponse(await t.call("patch", "PATCH", "/automations/abc"), 401, JSON_TYPE, signIn("write"));
      expectResponse(await t.call("run", "POST", "/automations/abc/runs"), 401, JSON_TYPE, signIn("execute"));
      expectResponse(await t.call("runs list", "GET", "/automations/abc/runs"), 401, JSON_TYPE, signIn("read"));
      expectResponse(await t.call("run, empty id", "POST", "/automations//runs"), 401, JSON_TYPE, signIn("write"));
      expectResponse(await t.call("run, trailing slash", "POST", "/automations/abc/runs/"), 401, JSON_TYPE, signIn("write"));
      expectResponse(await t.call("run, encoded slash", "POST", "/automations/a%2Fb/runs"), 401, JSON_TYPE, signIn("execute"));
      expectResponse(await t.call("unknown route", "GET", "/nope"), 401, JSON_TYPE, signIn("read"));
      expectResponse(await t.call("root", "GET", "/"), 401, JSON_TYPE, signIn("read"));
      // HEAD is routed as GET but the middleware sees the real method, so it asks for write.
      expectResponse(await t.call("head", "HEAD", "/automations"), 401, JSON_TYPE, "");
      // A tenant header never names a tenant for an anonymous caller.
      expectResponse(await t.call("tenant header", "GET", "/automations", { headers: { "x-tenant-id": t.fx.tenants.a } }), 401, JSON_TYPE, signIn("read"));
    },
  },
  {
    profile: "mldsa", name: "unknown routes are 404 only after auth passes", async run(t) {
      const cred = key(t.fx.keys.custA);
      for (const [label, method, path] of [
        ["unknown", "GET", "/nope"], ["root", "GET", "/"], ["list trailing slash", "GET", "/automations/"],
        ["deep", "GET", "/automations/a/runs/b"], ["post on id", "POST", "/automations/a"], ["put on list", "PUT", "/automations"],
        ["delete on list", "DELETE", "/automations"], ["patch", "PATCH", "/automations/a"], ["delete runs", "DELETE", "/automations/a/runs"],
        ["doubled slash", "GET", "//automations"], ["case", "GET", "/Automations"], ["health slash", "GET", "/health/"],
      ]) expectResponse(await t.call(label, method, path, cred), 404, TEXT_TYPE, NOT_FOUND);
      expectResponse(await t.call("head unknown", "HEAD", "/nope", cred), 404, TEXT_TYPE, "");
    },
  },

  // ---------------------------------------------------------------- sessions, ML-DSA-87 profile
  {
    profile: "mldsa", name: "session cookie outcomes (ML-DSA-87 handles)", async run(t) {
      const S = t.fx.mldsa;
      expectResponse(await t.call("valid", "GET", "/automations/none", cookie(S.custA)), 404, JSON_TYPE, missing("none"));
      // Under the strict profile verifySessionCookie rejects a revoked row before the middleware's own check.
      expectResponse(await t.call("revoked", "GET", "/automations", cookie(S.revoked)), 401, JSON_TYPE, INVALID);
      expectResponse(await t.call("expired claims", "GET", "/automations", cookie(S.expiredClaims)), 401, JSON_TYPE, INVALID);
      expectResponse(await t.call("expired row", "GET", "/automations", cookie(S.expiredRow)), 401, JSON_TYPE, detail("session expired"));
      expectResponse(await t.call("unparseable expiry", "GET", "/automations", cookie(S.unparseableExpiry)), 401, JSON_TYPE, detail("session expired"));
      expectResponse(await t.call("row tenant changed", "GET", "/automations", cookie(S.rowTenantChanged)), 401, JSON_TYPE, detail("session identity mismatch"));
      expectResponse(await t.call("row user changed", "GET", "/automations", cookie(S.rowUserChanged)), 401, JSON_TYPE, detail("session identity mismatch"));
      expectResponse(await t.call("user moved tenant", "GET", "/automations", cookie(S.moved)), 401, JSON_TYPE, detail("session identity mismatch"));
      expectResponse(await t.call("user deleted", "GET", "/automations", cookie(S.ghost)), 401, JSON_TYPE, detail("session user no longer exists"));
      // A pending account signs in clamped to the `pending` role (Shield basic and read-only Atlas),
      // whatever its roles column says, so Automation answers "no access" rather than "pending".
      expectResponse(await t.call("pending", "GET", "/automations", cookie(S.pending)), 403, JSON_TYPE, noRole("read"));
      expectResponse(await t.call("disabled", "GET", "/automations", cookie(S.disabled)), 403, JSON_TYPE, detail("account disabled"));
      expectResponse(await t.call("envelope missing", "GET", "/automations", cookie(S.envelopeStripped)), 401, JSON_TYPE, INVALID);
      expectResponse(await t.call("guessed secret half", "GET", "/automations", cookie(S.guessedHandle)), 401, JSON_TYPE, INVALID);
      expectResponse(await t.call("unknown handle", "GET", "/automations", cookie(S.unknownHandle)), 401, JSON_TYPE, INVALID);
      expectResponse(await t.call("session roles not JSON", "GET", "/automations", cookie(S.badRoles)), 500, TEXT_TYPE, SERVER_ERROR);
      // The strict profile never accepts a legacy HS256 JWT, even a correctly signed one.
      expectResponse(await t.call("hs256 jwt", "GET", "/automations", cookie(t.fx.hs.custA)), 401, JSON_TYPE, INVALID);
    },
  },
  {
    profile: "mldsa", name: "cookie header parsing", async run(t) {
      const S = t.fx.mldsa;
      const raw = S.custA.header.slice("session=".length);
      const ok = (res) => expectResponse(res, 404, JSON_TYPE, missing("none"));
      const bad = (res) => expectResponse(res, 401, JSON_TYPE, INVALID);
      const send = (label, value) => t.call(label, "GET", "/automations/none", { headers: { cookie: value } });
      ok(await send("among others", `theme=dark; session=${raw}; other=1`));
      ok(await send("no space after semicolon", `a=b;session=${raw}`));
      ok(await send("padded", `  session=${raw}  `));
      ok(await send("first of two wins", `session=${raw}; session=garbage`));
      bad(await send("first of two wins, bad first", `session=garbage; session=${raw}`));
      bad(await send("empty", "session="));
      bad(await send("malformed percent", "session=%E0%A4%A"));
      bad(await send("uppercase hex handle", `session=${raw.toUpperCase()}`));
      bad(await send("trailing data", `session=${raw}x`));
      bad(await send("quoted", `session="${raw}"`));
      // Not a session cookie at all: resolves to guest, not to a rejected credential.
      expectResponse(await send("other cookie only", "theme=dark"), 401, JSON_TYPE, signIn("read"));
      expectResponse(await send("name is case sensitive", `Session=${raw}`), 401, JSON_TYPE, signIn("read"));
      expectResponse(await send("prefix name", `xsession=${raw}`), 401, JSON_TYPE, signIn("read"));
      expectResponse(await send("empty header", ""), 401, JSON_TYPE, signIn("read"));
      // A presented-but-bad cookie is never rescued by a good API key.
      bad(await t.call("bad cookie plus good key", "GET", "/automations/none", { headers: { cookie: "session=garbage", "x-api-key": t.fx.keys.custA.key } }));
      // And a good cookie wins over a bad key.
      ok(await t.call("good cookie plus bad key", "GET", "/automations/none", { headers: { cookie: S.custA.header, "x-api-key": "nope" } }));
    },
  },
  {
    profile: "mldsa", name: "roles decide read, write and execute", async run(t) {
      const S = t.fx.mldsa;
      const demo = cookie(S.demo);
      await purge(t, key(t.fx.keys.custA));
      expectResponse(await t.call("demo list", "GET", "/automations", demo), 200, JSON_TYPE, "[]");
      expectResponse(await t.call("demo create", "POST", "/automations", withBody(demo, { name: "x", workflow: {} })), 403, JSON_TYPE, noRole("write"));
      expectResponse(await t.call("demo put", "PUT", "/automations/x", withBody(demo, {})), 403, JSON_TYPE, noRole("write"));
      expectResponse(await t.call("demo delete", "DELETE", "/automations/x", demo), 403, JSON_TYPE, noRole("write"));
      expectResponse(await t.call("demo run", "POST", "/automations/x/runs", withBody(demo, { summary: "s" })), 403, JSON_TYPE, noRole("execute"));
      expectResponse(await t.call("demo head", "HEAD", "/automations", demo), 403, JSON_TYPE, "");
      expectResponse(await t.call("demo options", "OPTIONS", "/automations", demo), 404, TEXT_TYPE, NOT_FOUND);
      expectResponse(await t.call("demo unknown route", "GET", "/nope", demo), 404, TEXT_TYPE, NOT_FOUND);
      expectResponse(await t.call("demo unknown write route", "POST", "/nope", demo), 403, JSON_TYPE, noRole("write"));
      expectResponse(await t.call("shield_atlas list", "GET", "/automations", cookie(S.shield)), 403, JSON_TYPE, noRole("read"));
      expectResponse(await t.call("shield_atlas run", "POST", "/automations/x/runs", cookie(S.shield)), 403, JSON_TYPE, noRole("execute"));
      // Roles union: shield_atlas + atlas + operate_approver reads automation through `atlas`.
      expectResponse(await t.call("union list", "GET", "/automations", cookie(S.multi)), 200, JSON_TYPE, "[]");
      expectResponse(await t.call("union create", "POST", "/automations", withBody(cookie(S.multi), { name: "x", workflow: {} })), 403, JSON_TYPE, noRole("write"));
      expectResponse(await t.call("customer head", "HEAD", "/automations", cookie(S.custA)), 200, JSON_TYPE, "");
    },
  },

  // ---------------------------------------------------------------- API keys
  {
    profile: "mldsa", name: "api key outcomes", async run(t) {
      const K = t.fx.keys;
      const get = (label, headers) => t.call(label, "GET", "/automations/none", { headers });
      const ok = (res) => expectResponse(res, 404, JSON_TYPE, missing("none"));
      const no = (res) => expectResponse(res, 401, JSON_TYPE, UNAUTHORIZED);
      ok(await get("x-api-key", { "x-api-key": K.custA.key }));
      ok(await get("bearer", { authorization: `Bearer ${K.custA.key}` }));
      ok(await get("bearer lowercase", { authorization: `bearer ${K.custA.key}` }));
      ok(await get("bearer mixed case, extra space", { authorization: `BeArEr    ${K.custA.key}  ` }));
      ok(await get("bearer tab", { authorization: `Bearer\t${K.custA.key}` }));
      ok(await get("x-api-key wins over bearer", { "x-api-key": K.custA.key, authorization: "Bearer nope" }));
      no(await get("bad x-api-key not rescued by bearer", { "x-api-key": "nope", authorization: `Bearer ${K.custA.key}` }));
      no(await get("unknown key", { "x-api-key": "bxk_unknown" }));
      no(await get("empty x-api-key", { "x-api-key": "" }));
      no(await get("key with surrounding space", { "x-api-key": ` ${K.custA.key} x` }));
      no(await get("basic auth", { authorization: "Basic dXNlcjpwYXNz" }));
      no(await get("bearer without token", { authorization: "Bearer" }));
      no(await get("bearer with only spaces", { authorization: "Bearer   " }));
      no(await get("no space after scheme", { authorization: `Bearer${K.custA.key}` }));
      // The local dev proxy drops an empty Authorization header before the Worker sees it, so this
      // one is recorded for the comparison rather than pinned to a value.
      await get("empty authorization", { authorization: "" });
      no(await get("revoked", { "x-api-key": K.revoked.key }));
      expectResponse(await get("expired", { "x-api-key": K.expired.key }), 401, JSON_TYPE, detail("api key expired"));
      expectResponse(await get("unparseable expiry", { "x-api-key": K.unparseableExpiry.key }), 401, JSON_TYPE, detail("api key expired"));
      ok(await get("future expiry", { "x-api-key": K.notYetExpired.key }));
      no(await get("owner disabled", { "x-api-key": K.ownerDisabled.key }));
      no(await get("owner pending", { "x-api-key": K.ownerPending.key }));
      no(await get("owner deleted", { "x-api-key": K.ownerGone.key }));
      no(await get("owner in another tenant", { "x-api-key": K.ownerElsewhere.key }));
      no(await get("owner lost every granted surface", { "x-api-key": K.clampedToNothing.key }));
      no(await get("scoped to nothing", { "x-api-key": K.emptyScopes.key }));
      ok(await get("legacy key without owner", { "x-api-key": K.legacyCustomer.key }));
      ok(await get("touch", { "x-api-key": K.touch[t.target].key }));
    },
  },
  {
    profile: "mldsa", name: "scoped keys: run-only, read-only, other surface, clamped", async run(t) {
      const K = t.fx.keys;
      const owner = key(K.custA);
      const wf = await create(t, owner, { name: "scoped", workflow: {} });
      const run = withBody(key(K.runOnly), { summary: "ci run" });
      const runRes = await t.call("run-only runs", "POST", `/automations/${wf.id}/runs`, run);
      expectResponse(runRes, 200, JSON_TYPE);
      matchShape(runRes.text, `{"id":"<uuid>","tenant_id":"${t.fx.tenants.a}","workflow_id":"${wf.id}","ts":"<ts>","halted":false,"summary":"ci run"}`);
      // Any grant on a surface implies read.
      expectResponse(await t.call("run-only reads", "GET", `/automations/${wf.id}/runs`, key(K.runOnly)), 200, JSON_TYPE);
      expectResponse(await t.call("run-only create", "POST", "/automations", withBody(key(K.runOnly), { name: "x", workflow: {} })), 403, JSON_TYPE, noScope("write"));
      expectResponse(await t.call("run-only put", "PUT", `/automations/${wf.id}`, withBody(key(K.runOnly), {})), 403, JSON_TYPE, noScope("write"));
      expectResponse(await t.call("run-only delete", "DELETE", `/automations/${wf.id}`, key(K.runOnly)), 403, JSON_TYPE, noScope("write"));
      // Paths that only look like a run are writes.
      expectResponse(await t.call("run-only empty id", "POST", "/automations//runs", run), 403, JSON_TYPE, noScope("write"));
      expectResponse(await t.call("run-only trailing slash", "POST", `/automations/${wf.id}/runs/`, run), 403, JSON_TYPE, noScope("write"));
      expectResponse(await t.call("run-only encoded slash id", "POST", "/automations/a%2Fb/runs", run), 404, JSON_TYPE, missing("a/b"));
      expectResponse(await t.call("run-only head", "HEAD", "/automations", key(K.runOnly)), 403, JSON_TYPE, "");

      expectResponse(await t.call("read-only reads", "GET", `/automations/${wf.id}/runs`, key(K.readOnly)), 200, JSON_TYPE);
      expectResponse(await t.call("read-only run", "POST", `/automations/${wf.id}/runs`, withBody(key(K.readOnly), { summary: "s" })), 403, JSON_TYPE, noScope("execute"));
      expectResponse(await t.call("read-only create", "POST", "/automations", withBody(key(K.readOnly), { name: "x", workflow: {} })), 403, JSON_TYPE, noScope("write"));
      expectResponse(await t.call("legacy scoped reads", "GET", `/automations/${wf.id}`, key(K.legacyScoped)), 200, JSON_TYPE);
      expectResponse(await t.call("legacy scoped write", "DELETE", `/automations/${wf.id}`, key(K.legacyScoped)), 403, JSON_TYPE, noScope("write"));
      expectResponse(await t.call("other surface", "GET", "/automations", key(K.otherSurface)), 403, JSON_TYPE, noScope("read"));
      expectResponse(await t.call("write scope run", "POST", `/automations/${wf.id}/runs`, withBody(key(K.writeScope), { summary: "s" })), 200, JSON_TYPE);
      // Owner demoted to demo: the role gate answers before the scope gate.
      expectResponse(await t.call("clamped reads", "GET", `/automations/${wf.id}`, key(K.clampedToRead)), 200, JSON_TYPE);
      expectResponse(await t.call("clamped run", "POST", `/automations/${wf.id}/runs`, withBody(key(K.clampedToRead), { summary: "s" })), 403, JSON_TYPE, noRole("execute"));
      expectResponse(await t.call("demoted owner write", "DELETE", `/automations/${wf.id}`, key(K.unscopedDemotedOwner)), 403, JSON_TYPE, noRole("write"));
      expectResponse(await t.call("demoted owner read", "GET", `/automations/${wf.id}`, key(K.unscopedDemotedOwner)), 200, JSON_TYPE);
      await t.quiet("DELETE", `/automations/${wf.id}`, owner);
    },
  },

  // ---------------------------------------------------------------- CRUD
  {
    profile: "mldsa", name: "create, get, list: field order and millisecond timestamps", async run(t) {
      const cred = key(t.fx.keys.custA);
      const A = t.fx.tenants.a;
      await purge(t, cred);
      expectResponse(await t.call("empty list", "GET", "/automations", cred), 200, JSON_TYPE, "[]");
      const res = await t.call("create", "POST", "/automations", withBody(cred, { workflow: { steps: [] }, name: "  SOC Alert Triage  ", ignored: true }));
      expectResponse(res, 200, JSON_TYPE);
      const made = matchShape(res.text, `{"id":"<uuid>","tenant_id":"${A}","name":"  SOC Alert Triage  ","trigger_event":"{}","workflow":{"steps":[]},"created_at":"<ts>","updated_at":"<ts>"}`);
      const [id] = made.uuid;
      assert.equal(made.ts[0], made.ts[1], "created_at and updated_at are the same instant");
      assert.ok(Math.abs(Date.parse(made.ts[0]) - Date.now()) < 60_000, "timestamp is now");
      expectResponse(await t.call("get", "GET", `/automations/${id}`, cred), 200, JSON_TYPE, res.text);
      expectResponse(await t.call("get with query", "GET", `/automations/${id}?x=1#frag`, cred), 200, JSON_TYPE, res.text);
      expectResponse(await t.call("head", "HEAD", `/automations/${id}`, cred), 200, JSON_TYPE, "");
      await sleep(5);
      const second = await create(t, cred, { name: "B", trigger_event: '{"alert":1}', workflow: [1, 2] }, "create second");
      expectResponse(
        await t.call("list newest first", "GET", "/automations", cred), 200, JSON_TYPE,
        `[{"id":"${second.id}","tenant_id":"${A}","name":"B","updated_at":"${second.updated_at}"},{"id":"${id}","tenant_id":"${A}","name":"  SOC Alert Triage  ","updated_at":"${made.ts[1]}"}]`
      );
      expectResponse(await t.call("get second", "GET", `/automations/${second.id}`, cred), 200, JSON_TYPE,
        `{"id":"${second.id}","tenant_id":"${A}","name":"B","trigger_event":"{\\"alert\\":1}","workflow":[1,2],"created_at":"${second.created_at}","updated_at":"${second.updated_at}"}`);
    },
  },
  {
    profile: "mldsa", name: "create validation and body shapes", async run(t) {
      const cred = key(t.fx.keys.custA);
      const post = (label, body) => t.call(label, "POST", "/automations", withBody(cred, body));
      const nameRequired = (res) => expectResponse(res, 400, JSON_TYPE, detail("name is required"));
      nameRequired(await post("no name", { workflow: {} }));
      nameRequired(await post("blank name", { name: " \t\n ﻿", workflow: {} }));
      nameRequired(await post("empty name", { name: "", workflow: {} }));
      nameRequired(await post("numeric name", { name: 7, workflow: {} }));
      nameRequired(await post("null name", { name: null, workflow: {} }));
      nameRequired(await post("array name", { name: ["x"], workflow: {} }));
      nameRequired(await post("empty object", {}));
      nameRequired(await post("array body", "[]"));
      nameRequired(await post("string body", '"name"'));
      nameRequired(await post("number body", "5"));
      nameRequired(await post("true body", "true"));
      expectResponse(await post("no workflow", { name: "x" }), 400, JSON_TYPE, detail("workflow is required"));
      // Failures Hono turns into its default plain-text 500.
      const boom = (res) => expectResponse(res, 500, TEXT_TYPE, SERVER_ERROR);
      boom(await post("null body", "null"));
      boom(await post("malformed json", '{"name":'));
      boom(await post("trailing comma", '{"name":"x","workflow":{},}'));
      boom(await post("empty body", ""));
      boom(await t.call("no body at all", "POST", "/automations", cred));
      boom(await post("single quotes", "{'name':'x'}"));
      // The body is parsed as JSON whatever the content type says.
      const plain = await t.call("text/plain body", "POST", "/automations", { headers: { ...cred.headers, "content-type": "text/plain" }, body: '{"name":"plain","workflow":0}' });
      expectResponse(plain, 200, JSON_TYPE);
      // workerd's Request.text() keeps a leading byte order mark, which JSON.parse then rejects.
      boom(await post("utf-8 bom", '﻿{"name":"bom","workflow":0}'));
      const ws = await t.call("surrounding whitespace", "POST", "/automations", withBody(cred, ' \n{ "name" : "ws" , "workflow" : [ ] }\n '));
      expectResponse(ws, 200, JSON_TYPE);
      for (const res of [plain, ws]) await t.quiet("DELETE", `/automations/${JSON.parse(res.text).id}`, cred);
    },
  },
  {
    profile: "mldsa", name: "workflow and trigger_event values survive exactly as JavaScript would store them", async run(t) {
      const cred = key(t.fx.keys.custA);
      const A = t.fx.tenants.a;
      const roundTrip = async (label, bodyText, expectedTail) => {
        const res = await t.call(label, "POST", "/automations", withBody(cred, bodyText));
        expectResponse(res, 200, JSON_TYPE);
        const { uuid: [id] } = matchShape(res.text, `{"id":"<uuid>","tenant_id":"${A}",${expectedTail},"created_at":"<ts>","updated_at":"<ts>"}`);
        expectResponse(await t.call(`${label}: read back`, "GET", `/automations/${id}`, cred), 200, JSON_TYPE, res.text);
        return id;
      };
      const ids = [];
      ids.push(await roundTrip("null workflow", '{"name":"n","workflow":null}', '"name":"n","trigger_event":"{}","workflow":null'));
      ids.push(await roundTrip("false workflow", '{"name":"n","workflow":false}', '"name":"n","trigger_event":"{}","workflow":false'));
      ids.push(await roundTrip("string workflow", '{"name":"n","workflow":"just text"}', '"name":"n","trigger_event":"{}","workflow":"just text"'));
      ids.push(await roundTrip("non-string trigger_event falls back", '{"name":"n","workflow":1,"trigger_event":{"a":1}}', '"name":"n","trigger_event":"{}","workflow":1'));
      ids.push(await roundTrip("empty trigger_event kept", '{"name":"n","workflow":1,"trigger_event":""}', '"name":"n","trigger_event":"","workflow":1'));
      ids.push(await roundTrip("numbers are JavaScript numbers",
        '{"name":"n","workflow":[1.0,1.50,-0,0.0,1e21,1E3,1e-7,123456789012345678901234567890,9007199254740993,0.1,5e-324,1.7976931348623157e308,-1.5e+3]}',
        '"name":"n","trigger_event":"{}","workflow":[1,1.5,0,0,1e+21,1000,1e-7,1.2345678901234568e+29,9007199254740992,0.1,5e-324,1.7976931348623157e+308,-1500]'));
      ids.push(await roundTrip("integer-like keys sort first, duplicates keep the last value",
        '{"name":"n","workflow":{"b":1,"10":"ten","2":"two","a":{"z":1,"1":2},"b":2,"-1":0,"01":0,"4294967295":0,"4294967294":0}}',
        '"name":"n","trigger_event":"{}","workflow":{"2":"two","10":"ten","4294967294":0,"b":2,"a":{"1":2,"z":1},"-1":0,"01":0,"4294967295":0}'));
      ids.push(await roundTrip("string escapes",
        '{"name":"n\\u00e9\\n\\"q\\"","workflow":{"s":"\\u0000\\u001f\\u007f\\u2028\\ud83d\\ude00\\/\\\\<>&\'","t":"é中😀"}}',
        '"name":"né\\n\\"q\\"","trigger_event":"{}","workflow":{"s":"\\u0000\\u001f\u007f 😀/\\\\<>&\'","t":"é中😀"}'));
      ids.push(await roundTrip("duplicate top-level keys keep the last",
        '{"name":"first","workflow":1,"name":"last","workflow":2}', '"name":"last","trigger_event":"{}","workflow":2'));
      ids.push(await roundTrip("__proto__ is an ordinary key",
        '{"name":"n","workflow":{"__proto__":{"x":1},"constructor":2}}', '"name":"n","trigger_event":"{}","workflow":{"__proto__":{"x":1},"constructor":2}'));
      ids.push(await roundTrip("deep nesting",
        `{"name":"n","workflow":${"[".repeat(200)}${"]".repeat(200)}}`, `"name":"n","trigger_event":"{}","workflow":${"[".repeat(200)}${"]".repeat(200)}`));
      // Unpaired surrogates are legal in a JavaScript string and not in a Rust one. Recorded for
      // the comparison: what comes back straight away, and what D1 hands back afterwards.
      for (const [label, body] of [
        ["unpaired surrogate in the workflow", '{"name":"n","workflow":{"s":"a\ud800b","\udc00":1}}'],
        ["unpaired surrogate in the name", '{"name":"a\ud800b","workflow":1}'],
        ["unpaired surrogate in trigger_event", '{"name":"n","workflow":1,"trigger_event":"\udfff"}'],
        ["unpaired surrogate as an extra key", '{"name":"n","workflow":1,"\ud800":true}'],
        ["name that is only an unpaired surrogate", '{"name":"\ud800","workflow":1}'],
      ]) {
        const res = await t.call(label, "POST", "/automations", withBody(cred, body));
        if (res.status === 200) {
          const id = JSON.parse(res.text).id;
          await t.call(`${label}: read back`, "GET", `/automations/${id}`, cred);
          await t.call(`${label}: run`, "POST", `/automations/${id}/runs`, withBody(cred, '{"summary":"s\ud83d","halted":"\ud800"}'));
          await t.call(`${label}: runs`, "GET", `/automations/${id}/runs`, cred);
          await t.call(`${label}: put`, "PUT", `/automations/${id}`, withBody(cred, '{"name":"x\udc00","workflow":["\ud800"]}'));
          await t.call(`${label}: read back after put`, "GET", `/automations/${id}`, cred);
          ids.push(id);
        }
      }
      // Nesting deeper than a recursive parser's default limit, and deep enough to matter.
      for (const depth of [1000, 4000]) {
        const res = await t.call(`nesting depth ${depth}`, "POST", "/automations", withBody(cred, `{"name":"deep","workflow":${"[".repeat(depth)}${"]".repeat(depth)}}`));
        if (res.status === 200) {
          const id = JSON.parse(res.text).id;
          await t.call(`nesting depth ${depth}: read back`, "GET", `/automations/${id}`, cred);
          await t.call(`nesting depth ${depth}: put`, "PUT", `/automations/${id}`, withBody(cred, `{"workflow":${"{\"a\":".repeat(depth)}1${"}".repeat(depth)}}`));
          ids.push(id);
        }
      }
      for (const id of ids) await t.quiet("DELETE", `/automations/${id}`, cred);
    },
  },
  {
    profile: "mldsa", name: "put: nullish fields keep the stored value, anything else replaces it", async run(t) {
      const cred = key(t.fx.keys.custA);
      const A = t.fx.tenants.a;
      const wf = await create(t, cred, { name: "orig", trigger_event: "{\"e\":1}", workflow: { steps: [1] } });
      const put = (label, body, id = wf.id) => t.call(label, "PUT", `/automations/${id}`, withBody(cred, body));
      const shape = (tail) => `{"id":"${wf.id}","tenant_id":"${A}",${tail},"created_at":"${wf.created_at}","updated_at":"<ts>"}`;
      const expectPut = async (label, body, tail) => {
        await sleep(3);
        const res = await put(label, body);
        expectResponse(res, 200, JSON_TYPE);
        const { ts: [updated] } = matchShape(res.text, shape(tail));
        assert.ok(updated > wf.created_at, "updated_at moves forward");
        return res;
      };
      const ORIG = '"name":"orig","trigger_event":"{\\"e\\":1}","workflow":{"steps":[1]}';
      const empty = await expectPut("empty patch", {}, ORIG);
      expectResponse(await t.call("get after empty patch", "GET", `/automations/${wf.id}`, cred), 200, JSON_TYPE, empty.text);
      await expectPut("nulls keep", { name: null, trigger_event: null, workflow: null }, ORIG);
      await expectPut("array body is an empty patch", "[]", ORIG);
      await expectPut("string body is an empty patch", '"x"', ORIG);
      await expectPut("name only", { name: "renamed" }, '"name":"renamed","trigger_event":"{\\"e\\":1}","workflow":{"steps":[1]}');
      await expectPut("falsy values replace", { name: "", trigger_event: "", workflow: 0 }, '"name":"","trigger_event":"","workflow":0');
      await expectPut("workflow false", { workflow: false }, '"name":"","trigger_event":"","workflow":false');
      // PUT does not validate types: the value is echoed as sent and D1 stores what it makes of it.
      await expectPut("numeric name", { name: 123, trigger_event: 4.5 }, '"name":123,"trigger_event":4.5,"workflow":false');
      await t.call("get after numeric name", "GET", `/automations/${wf.id}`, cred);
      await t.call("list after numeric name", "GET", "/automations", cred);
      await t.call("empty patch after numeric name", "PUT", `/automations/${wf.id}`, withBody(cred, {}));
      await t.call("boolean name", "PUT", `/automations/${wf.id}`, withBody(cred, { name: true }));
      await t.call("get after boolean name", "GET", `/automations/${wf.id}`, cred);
      await t.call("big integer name", "PUT", `/automations/${wf.id}`, withBody(cred, '{"name":12345678901234567890,"trigger_event":1e21}'));
      await t.call("get after big integer name", "GET", `/automations/${wf.id}`, cred);
      // D1 cannot bind a plain object, so this fails after the lookup succeeded.
      expectResponse(await put("object name", { name: { a: 1 } }), 500, TEXT_TYPE, SERVER_ERROR);
      // An array binds as a blob: accepted, echoed, and read back as D1 returns blobs.
      await t.call("byte array trigger_event", "PUT", `/automations/${wf.id}`, withBody(cred, { trigger_event: [65, 66] }));
      await t.call("get after byte array trigger_event", "GET", `/automations/${wf.id}`, cred);
      await t.call("array trigger_event", "PUT", `/automations/${wf.id}`, withBody(cred, { trigger_event: [1, 2, 300] }));
      await t.call("get after array trigger_event", "GET", `/automations/${wf.id}`, cred);
      await t.call("array name", "PUT", `/automations/${wf.id}`, withBody(cred, { name: ["a", "b"] }));
      await t.call("get after array name", "GET", `/automations/${wf.id}`, cred);
      await t.call("list after array name", "GET", "/automations", cred);
      await expectPut("restore", { name: "back", trigger_event: "{}", workflow: { ok: true } }, '"name":"back","trigger_event":"{}","workflow":{"ok":true}');

      expectResponse(await put("unknown id", {}, "nope"), 404, JSON_TYPE, missing("nope"));
      expectResponse(await put("null body", "null"), 500, TEXT_TYPE, SERVER_ERROR);
      expectResponse(await put("null body, unknown id", "null", "nope"), 500, TEXT_TYPE, SERVER_ERROR);
      expectResponse(await put("malformed json, unknown id", "{", "nope"), 500, TEXT_TYPE, SERVER_ERROR);
      expectResponse(await t.call("no body", "PUT", `/automations/${wf.id}`, cred), 500, TEXT_TYPE, SERVER_ERROR);
      await t.quiet("DELETE", `/automations/${wf.id}`, cred);
    },
  },
  {
    profile: "mldsa", name: "404 bodies quote the decoded id", async run(t) {
      const cred = key(t.fx.keys.custA);
      const get = (label, path, id) => t.call(label, "GET", path, cred).then((res) => expectResponse(res, 404, JSON_TYPE, missing(id)));
      await get("plain", "/automations/nope", "nope");
      await get("uuid-shaped", "/automations/00000000-0000-4000-8000-000000000000", "00000000-0000-4000-8000-000000000000");
      await get("encoded space", "/automations/a%20b", "a b");
      await get("encoded slash", "/automations/a%2Fb", "a/b");
      await get("encoded slash lowercase", "/automations/a%2fb", "a/b");
      await get("encoded quote", "/automations/a%22b%27c", "a\"b'c");
      await get("encoded utf-8", "/automations/%C3%A9%E4%B8%AD", "é中");
      await get("encoded percent", "/automations/100%25", "100%");
      await get("double encoded", "/automations/a%252Fb", "a%2Fb");
      await get("plus is literal", "/automations/a+b", "a+b");
      await get("encoded question mark", "/automations/a%3Fb", "a?b");
      await get("encoded hash", "/automations/a%23b", "a#b");
      await get("dots", "/automations/a.b..c", "a.b..c");
      await get("id named runs", "/automations/runs", "runs");
      await get("runs of runs", "/automations/runs/runs", "runs");
      // Percent sequences that are not valid UTF-8 or not hex: recorded, both builds must agree.
      await t.call("invalid utf-8 escape", "GET", "/automations/%E0%A4%A", cred);
      await t.call("lone percent", "GET", "/automations/50%", cred);
      await t.call("non-hex escape", "GET", "/automations/%zz", cred);
      await t.call("truncated escape then valid", "GET", "/automations/%E9x%41", cred);
      await t.call("mixed valid and invalid", "GET", "/automations/%41%FF%42", cred);
      await t.call("invalid escape on runs", "GET", "/automations/%FF/runs", cred);
      await t.call("encoded route word", "GET", "/%61utomations", cred);
      await t.call("encoded health", "GET", "/%68ealth");
      await t.call("backslash", "GET", "/automations/a%5Cb", cred);
      await t.call("encoded newline", "GET", "/automations/a%0Ab", cred);
      expectResponse(await t.call("delete unknown", "DELETE", "/automations/nope", cred), 404, JSON_TYPE, missing("nope"));
      expectResponse(await t.call("runs unknown", "GET", "/automations/nope/runs", cred), 404, JSON_TYPE, missing("nope"));
    },
  },
  {
    profile: "mldsa", name: "runs: validation order, Boolean(halted), newest first, deleted with the workflow", async run(t) {
      const cred = key(t.fx.keys.custA);
      const A = t.fx.tenants.a;
      const wf = await create(t, cred, { name: "runs", workflow: {} });
      const post = (label, body, id = wf.id) => t.call(label, "POST", `/automations/${id}/runs`, withBody(cred, body));
      const summaryRequired = (res) => expectResponse(res, 400, JSON_TYPE, detail("summary is required"));
      summaryRequired(await post("no summary", { halted: false }));
      summaryRequired(await post("blank summary", { summary: "  \n" }));
      summaryRequired(await post("numeric summary", { summary: 3 }));
      summaryRequired(await post("array body", "[]"));
      // Validation runs before the lookup, the lookup before nothing else.
      summaryRequired(await post("no summary, unknown id", {}, "nope"));
      expectResponse(await post("unknown id", { summary: "x" }, "nope"), 404, JSON_TYPE, missing("nope"));
      expectResponse(await post("null body", "null"), 500, TEXT_TYPE, SERVER_ERROR);
      expectResponse(await post("malformed json", "{"), 500, TEXT_TYPE, SERVER_ERROR);
      expectResponse(await t.call("empty history", "GET", `/automations/${wf.id}/runs`, cred), 200, JSON_TYPE, "[]");

      const cases = [
        ["true", "true", true], ["false", "false", false], ["null", "null", false], ["0", "0", false], ["-0", "-0", false],
        ["0.0", "0.0", false], ["0e5", "0e5", false], ["1", "1", true], ["-1", "-1", true], ["1e-400", "1e-400", false],
        ["empty string", '""', false], ["string false", '"false"', true], ["string 0", '"0"', true], ["space", '" "', true],
        ["empty array", "[]", true], ["empty object", "{}", true],
      ];
      const made = [];
      for (const [label, literal, expected] of cases) {
        await sleep(3);
        const res = await post(`halted ${label}`, `{"summary":" ${label} ","halted":${literal}}`);
        expectResponse(res, 200, JSON_TYPE);
        const got = matchShape(res.text, `{"id":"<uuid>","tenant_id":"${A}","workflow_id":"${wf.id}","ts":"<ts>","halted":${expected},"summary":" ${label} "}`);
        made.push({ id: got.uuid[0], ts: got.ts[0], halted: expected, summary: ` ${label} ` });
      }
      await sleep(3);
      const absent = await post("halted absent", { summary: "absent" });
      const got = matchShape(absent.text, `{"id":"<uuid>","tenant_id":"${A}","workflow_id":"${wf.id}","ts":"<ts>","halted":false,"summary":"absent"}`);
      made.push({ id: got.uuid[0], ts: got.ts[0], halted: false, summary: "absent" });

      const expectedList = "[" + made.reverse().map((r) =>
        `{"id":"${r.id}","tenant_id":"${A}","workflow_id":"${wf.id}","ts":"${r.ts}","halted":${r.halted},"summary":${JSON.stringify(r.summary)}}`).join(",") + "]";
      expectResponse(await t.call("history newest first", "GET", `/automations/${wf.id}/runs`, cred), 200, JSON_TYPE, expectedList);

      expectResponse(await t.call("delete", "DELETE", `/automations/${wf.id}`, cred), 200, JSON_TYPE, '{"deleted":true}');
      expectResponse(await t.call("delete again", "DELETE", `/automations/${wf.id}`, cred), 404, JSON_TYPE, missing(wf.id));
      expectResponse(await t.call("get after delete", "GET", `/automations/${wf.id}`, cred), 404, JSON_TYPE, missing(wf.id));
      expectResponse(await t.call("runs after delete", "GET", `/automations/${wf.id}/runs`, cred), 404, JSON_TYPE, missing(wf.id));
      expectResponse(await post("run after delete", { summary: "x" }), 404, JSON_TYPE, missing(wf.id));
      t.state.deletedWorkflow ??= {};
      t.state.deletedWorkflow[t.target] = wf.id;
    },
  },

  // ---------------------------------------------------------------- tenancy
  {
    profile: "mldsa", name: "tenants cannot see or change each other's workflows", async run(t) {
      const a = key(t.fx.keys.custA);
      const b = cookie(t.fx.mldsa.custB);
      await purge(t, a);
      await purge(t, b);
      const wf = await create(t, a, { name: "A's", workflow: {} });
      await t.quiet("POST", `/automations/${wf.id}/runs`, withBody(a, { summary: "a run" }));
      expectResponse(await t.call("b list", "GET", "/automations", b), 200, JSON_TYPE, "[]");
      expectResponse(await t.call("b get", "GET", `/automations/${wf.id}`, b), 404, JSON_TYPE, missing(wf.id));
      expectResponse(await t.call("b put", "PUT", `/automations/${wf.id}`, withBody(b, { name: "stolen" })), 404, JSON_TYPE, missing(wf.id));
      expectResponse(await t.call("b delete", "DELETE", `/automations/${wf.id}`, b), 404, JSON_TYPE, missing(wf.id));
      expectResponse(await t.call("b run", "POST", `/automations/${wf.id}/runs`, withBody(b, { summary: "x" })), 404, JSON_TYPE, missing(wf.id));
      expectResponse(await t.call("b runs", "GET", `/automations/${wf.id}/runs`, b), 404, JSON_TYPE, missing(wf.id));
      // A tenant_id in the body or a header is ignored: the credential's tenant is what is stored.
      const spoof = await t.call("b create with spoofed tenant", "POST", "/automations",
        { headers: { ...b.headers, "content-type": "application/json", "x-tenant-id": t.fx.tenants.a }, body: JSON.stringify({ name: "B's", workflow: {}, tenant_id: t.fx.tenants.a, id: "chosen" }) });
      matchShape(spoof.text, `{"id":"<uuid>","tenant_id":"${t.fx.tenants.b}","name":"B's","trigger_event":"{}","workflow":{},"created_at":"<ts>","updated_at":"<ts>"}`);
      const still = await t.call("a still has it", "GET", `/automations/${wf.id}`, a);
      assert.equal(JSON.parse(still.text).name, "A's");
      assert.equal(JSON.parse((await t.call("a runs intact", "GET", `/automations/${wf.id}/runs`, a)).text).length, 1);
      const listA = JSON.parse((await t.call("a list", "GET", "/automations", a)).text);
      assert.deepEqual(listA.map((w) => w.id), [wf.id]);
    },
  },
  {
    profile: "mldsa", name: "admin reads and writes across tenants", async run(t) {
      const { tenants: T, keys: K, mldsa: S } = t.fx;
      const a = key(K.custA), b = key(K.custB);
      for (const [label, admin] of [["admin session", cookie(S.admin)], ["admin key", key(K.admin)], ["ownerless admin key", key(K.legacyAdmin)]]) {
        await purge(t, a);
        await purge(t, b);
        const wfA = await create(t, a, { name: "in A", workflow: { v: 1 } }, `${label}: seed A`);
        await sleep(5);
        const wfB = await create(t, b, { name: "in B", workflow: {} }, `${label}: seed B`);
        await sleep(5);
        const own = await t.call(`${label}: create`, "POST", "/automations", withBody(admin, { name: "in ops", workflow: {} }));
        const ownId = matchShape(own.text, `{"id":"<uuid>","tenant_id":"${T.ops}","name":"in ops","trigger_event":"{}","workflow":{},"created_at":"<ts>","updated_at":"<ts>"}`).uuid[0];

        const all = JSON.parse((await t.quiet("GET", "/automations", admin)).text);
        const mine = all.filter((w) => [wfA.id, wfB.id, ownId].includes(w.id));
        t.note(`${label}: cross-tenant list`, mine.map((w) => `${w.name}@${w.tenant_id === T.a ? "A" : w.tenant_id === T.b ? "B" : "ops"}`));
        assert.deepEqual(mine.map((w) => w.id), [ownId, wfB.id, wfA.id], "every tenant, newest first");
        assert.deepEqual(Object.keys(all[0]), ["id", "tenant_id", "name", "updated_at"]);

        expectResponse(await t.call(`${label}: get A`, "GET", `/automations/${wfA.id}`, admin), 200, JSON_TYPE,
          `{"id":"${wfA.id}","tenant_id":"${T.a}","name":"in A","trigger_event":"{}","workflow":{"v":1},"created_at":"${wfA.created_at}","updated_at":"${wfA.updated_at}"}`);
        await sleep(3);
        const put = await t.call(`${label}: put A`, "PUT", `/automations/${wfA.id}`, withBody(admin, { name: "renamed by ops" }));
        matchShape(put.text, `{"id":"${wfA.id}","tenant_id":"${T.a}","name":"renamed by ops","trigger_event":"{}","workflow":{"v":1},"created_at":"${wfA.created_at}","updated_at":"<ts>"}`);
        // A run logged by the operator belongs to the workflow's tenant, not the operator's.
        const run = await t.call(`${label}: run on A`, "POST", `/automations/${wfA.id}/runs`, withBody(admin, { summary: "ops run", halted: 1 }));
        matchShape(run.text, `{"id":"<uuid>","tenant_id":"${T.a}","workflow_id":"${wfA.id}","ts":"<ts>","halted":true,"summary":"ops run"}`);
        expectResponse(await t.call(`${label}: A sees the run`, "GET", `/automations/${wfA.id}/runs`, a), 200, JSON_TYPE, `[${run.text}]`);
        expectResponse(await t.call(`${label}: runs of A`, "GET", `/automations/${wfA.id}/runs`, admin), 200, JSON_TYPE, `[${run.text}]`);
        expectResponse(await t.call(`${label}: A sees the rename`, "GET", `/automations/${wfA.id}`, a), 200, JSON_TYPE, put.text);
        expectResponse(await t.call(`${label}: delete B's`, "DELETE", `/automations/${wfB.id}`, admin), 200, JSON_TYPE, '{"deleted":true}');
        expectResponse(await t.call(`${label}: B lost it`, "GET", `/automations/${wfB.id}`, b), 404, JSON_TYPE, missing(wfB.id));
        expectResponse(await t.call(`${label}: unknown`, "GET", "/automations/nope", admin), 404, JSON_TYPE, missing("nope"));
        // The operator's own workflow sits in the ops tenant: tenant A cannot reach it.
        expectResponse(await t.call(`${label}: A cannot read ops`, "GET", `/automations/${ownId}`, a), 404, JSON_TYPE, missing(ownId));
        await t.quiet("DELETE", `/automations/${ownId}`, admin);
        await t.quiet("DELETE", `/automations/${wfA.id}`, admin);
      }
    },
  },
  {
    profile: "mldsa", name: "rows for the other implementation to read back", async run(t) {
      const cred = key(t.fx.keys.carry);
      const wf = await create(t, cred, { name: "carried", trigger_event: '{"k":[1,2]}', workflow: { "2": "b", "1": "a", steps: [{ n: 1.5e3, s: "é\n" }], big: 9007199254740993 } }, "create");
      await t.quiet("PUT", `/automations/${wf.id}`, withBody(cred, { name: 42 }));
      await t.quiet("POST", `/automations/${wf.id}/runs`, withBody(cred, { summary: "first", halted: "yes" }));
      await sleep(5);
      await t.quiet("POST", `/automations/${wf.id}/runs`, withBody(cred, { summary: "second" }));
      t.state.carry ??= {};
      t.state.carry[t.target] = {
        id: wf.id,
        workflow: (await t.quiet("GET", `/automations/${wf.id}`, cred)).text,
        runs: (await t.quiet("GET", `/automations/${wf.id}/runs`, cred)).text,
      };
    },
  },

  // ---------------------------------------------------------------- cross-read (see run.mjs)
  {
    profile: "crossread", name: "reads what the other implementation wrote, byte for byte", async run(t) {
      const cred = key(t.fx.keys.carry);
      const other = t.state.carry?.[t.other];
      assert.ok(other, `no rows carried over from ${t.other}`);
      expectResponse(await t.quiet("GET", `/automations/${other.id}`, cred), 200, JSON_TYPE, other.workflow);
      expectResponse(await t.quiet("GET", `/automations/${other.id}/runs`, cred), 200, JSON_TYPE, other.runs);
      const list = JSON.parse((await t.quiet("GET", "/automations", cred)).text);
      assert.ok(list.some((w) => w.id === other.id), "listed");
      // And can change them: a run added here lands on the other implementation's workflow.
      const run = await t.quiet("POST", `/automations/${other.id}/runs`, withBody(cred, { summary: `added by ${t.target}` }));
      expectResponse(run, 200, JSON_TYPE);
      const runs = JSON.parse((await t.quiet("GET", `/automations/${other.id}/runs`, cred)).text);
      assert.equal(runs.length, JSON.parse(other.runs).length + 1);
      assert.equal(runs[0].summary, `added by ${t.target}`);
      const gone = t.state.deletedWorkflow?.[t.other];
      if (gone) expectResponse(await t.quiet("GET", `/automations/${gone}`, key(t.fx.keys.custA)), 404, JSON_TYPE, missing(gone));
    },
  },

  // ---------------------------------------------------------------- table layouts
  {
    profile: "legacy", name: "tables that gained tenant_id by ALTER: row keys follow column order", async run(t) {
      const sys = cookie(t.fx.mldsa.system);
      const admin = key(t.fx.keys.admin);
      // SELECT * rows are spread into the response, so tenant_id comes last on these tables.
      const LEGACY = '{"id":"legacy-wf","name":"Legacy","trigger_event":"{}","workflow":{"steps":[1,2]},"created_at":"2025-01-01T00:00:00.000Z","updated_at":"2025-01-02T00:00:00.000Z","tenant_id":"system"}';
      const RUN = '{"id":"legacy-run","workflow_id":"legacy-wf","ts":"2025-01-03T00:00:00.000Z","halted":true,"summary":"old run","tenant_id":"system"}';
      expectResponse(await t.call("get", "GET", "/automations/legacy-wf", sys), 200, JSON_TYPE, LEGACY);
      expectResponse(await t.call("admin get", "GET", "/automations/legacy-wf", admin), 200, JSON_TYPE, LEGACY);
      expectResponse(await t.call("runs", "GET", "/automations/legacy-wf/runs", sys), 200, JSON_TYPE, `[${RUN}]`);
      expectResponse(await t.call("list", "GET", "/automations", sys), 200, JSON_TYPE, '[{"id":"legacy-wf","tenant_id":"system","name":"Legacy","updated_at":"2025-01-02T00:00:00.000Z"}]');
      expectResponse(await t.call("other tenant", "GET", "/automations/legacy-wf", key(t.fx.keys.custA)), 404, JSON_TYPE, missing("legacy-wf"));
      // Objects the handler builds itself keep the handler's order, whatever the table looks like.
      const made = await t.call("create", "POST", "/automations", withBody(sys, { name: "new", workflow: {} }));
      const id = matchShape(made.text, '{"id":"<uuid>","tenant_id":"system","name":"new","trigger_event":"{}","workflow":{},"created_at":"<ts>","updated_at":"<ts>"}').uuid[0];
      const read = await t.call("get created", "GET", `/automations/${id}`, sys);
      matchShape(read.text, `{"id":"${id}","name":"new","trigger_event":"{}","workflow":{},"created_at":"<ts>","updated_at":"<ts>","tenant_id":"system"}`);
      const put = await t.call("put", "PUT", "/automations/legacy-wf", withBody(sys, { name: "Legacy 2" }));
      matchShape(put.text, '{"id":"legacy-wf","name":"Legacy 2","trigger_event":"{}","workflow":{"steps":[1,2]},"created_at":"2025-01-01T00:00:00.000Z","updated_at":"<ts>","tenant_id":"system"}');
      const run = await t.call("run", "POST", "/automations/legacy-wf/runs", withBody(sys, { summary: "new run" }));
      const runGot = matchShape(run.text, '{"id":"<uuid>","tenant_id":"system","workflow_id":"legacy-wf","ts":"<ts>","halted":false,"summary":"new run"}');
      expectResponse(await t.call("runs after", "GET", "/automations/legacy-wf/runs", sys), 200, JSON_TYPE,
        `[{"id":"${runGot.uuid[0]}","workflow_id":"legacy-wf","ts":"${runGot.ts[0]}","halted":false,"summary":"new run","tenant_id":"system"},${RUN}]`);
    },
  },
  {
    profile: "fresh", name: "an empty database gets its tables on first use", async run(t) {
      const cred = key(t.fx.keys.custA);
      expectResponse(await t.call("list", "GET", "/automations", cred), 200, JSON_TYPE, "[]");
      const made = await create(t, cred, { name: "first", workflow: {} });
      expectResponse(await t.call("get", "GET", `/automations/${made.id}`, cred), 200, JSON_TYPE,
        `{"id":"${made.id}","tenant_id":"${t.fx.tenants.a}","name":"first","trigger_event":"{}","workflow":{},"created_at":"${made.created_at}","updated_at":"${made.updated_at}"}`);
      expectResponse(await t.call("runs", "GET", `/automations/${made.id}/runs`, cred), 200, JSON_TYPE, "[]");
    },
  },

  // ---------------------------------------------------------------- other auth profiles
  {
    profile: "hs256", name: "pre-cutover profile: HS256 JWT cookies", async run(t) {
      const H = t.fx.hs;
      const get = (label, s) => t.call(label, "GET", "/automations/none", cookie(s));
      expectResponse(await get("valid", H.custA), 404, JSON_TYPE, missing("none"));
      expectResponse(await get("whitespace inside signature", H.spacedSignature), 404, JSON_TYPE, missing("none"));
      expectResponse(await get("fractional exp", H.floatExp), 404, JSON_TYPE, missing("none"));
      // Without the envelope check in front, the middleware's own revocation branch answers.
      expectResponse(await get("revoked", H.revoked), 401, JSON_TYPE, detail("session revoked"));
      expectResponse(await get("unknown session id", H.unknownSid), 401, JSON_TYPE, detail("session revoked"));
      expectResponse(await get("expired row", H.expiredRow), 401, JSON_TYPE, detail("session expired"));
      expectResponse(await get("expired claims", H.expiredClaims), 401, JSON_TYPE, INVALID);
      expectResponse(await get("row tenant changed", H.rowTenantChanged), 401, JSON_TYPE, detail("session identity mismatch"));
      expectResponse(await get("user deleted", H.ghost), 401, JSON_TYPE, detail("session user no longer exists"));
      expectResponse(await get("pending", H.pending), 403, JSON_TYPE, noRole("read"));
      expectResponse(await get("disabled", H.disabled), 403, JSON_TYPE, detail("account disabled"));
      expectResponse(await get("signed with another secret", H.wrongSecret), 401, JSON_TYPE, INVALID);
      expectResponse(await get("tampered signature", H.tampered), 401, JSON_TYPE, INVALID);
      expectResponse(await get("two parts", H.twoParts), 401, JSON_TYPE, INVALID);
      expectResponse(await get("mfa challenge token", H.mfaToken), 401, JSON_TYPE, INVALID);
      expectResponse(await get("roles not all strings", H.rolesNotStrings), 401, JSON_TYPE, INVALID);
      expectResponse(await get("no sid", H.missingSid), 401, JSON_TYPE, INVALID);
      expectResponse(await get("ml-dsa handle", t.fx.mldsa.custA), 401, JSON_TYPE, INVALID);
      expectResponse(await get("garbage", { header: "session=garbage" }), 401, JSON_TYPE, INVALID);
      expectResponse(await get("three empty parts", { header: "session=.." }), 401, JSON_TYPE, INVALID);
      expectResponse(await get("oversized", { header: `session=${"a".repeat(8200)}.b.c` }), 401, JSON_TYPE, INVALID);
      expectResponse(await t.call("demo is read-only", "POST", "/automations", withBody(cookie(H.demo), { name: "x", workflow: {} })), 403, JSON_TYPE, noRole("write"));
      expectResponse(await t.call("admin", "GET", "/automations/none", cookie(H.admin)), 404, JSON_TYPE, missing("none"));
      expectResponse(await t.call("api key", "GET", "/automations/none", key(t.fx.keys.custA)), 404, JSON_TYPE, missing("none"));
      expectResponse(await t.call("guest", "GET", "/automations"), 401, JSON_TYPE, signIn("read"));
    },
  },
  ...["mldsa-nokeys", "unconfigured", "unknown-profile", "short-secret", "mldsa-bad-kid"].map((profile) => ({
    profile, name: "a cookie on a Worker with no usable signing key is a server error, not a guest", async run(t) {
      const S = t.fx.mldsa, H = t.fx.hs;
      for (const [label, s] of [["ml-dsa cookie", S.custA], ["hs256 cookie", H.custA], ["garbage cookie", { header: "session=garbage" }], ["empty cookie", { header: "session=" }]]) {
        expectResponse(await t.call(label, "GET", "/automations", cookie(s)), 500, JSON_TYPE, NOT_CONFIGURED);
      }
      expectResponse(await t.call("cookie plus key", "GET", "/automations", { headers: { cookie: S.custA.header, "x-api-key": t.fx.keys.custA.key } }), 500, JSON_TYPE, NOT_CONFIGURED);
      // Everything that does not present a cookie is unaffected.
      expectResponse(await t.call("health", "GET", "/health", cookie(S.custA)), 200, JSON_TYPE, HEALTH);
      expectResponse(await t.call("options", "OPTIONS", "/automations", cookie(S.custA)), 404, TEXT_TYPE, NOT_FOUND);
      expectResponse(await t.call("guest", "GET", "/automations"), 401, JSON_TYPE, signIn("read"));
      expectResponse(await t.call("other cookie", "GET", "/automations", { headers: { cookie: "theme=dark" } }), 401, JSON_TYPE, signIn("read"));
      expectResponse(await t.call("api key", "GET", "/automations/none", key(t.fx.keys.custA)), 404, JSON_TYPE, missing("none"));
      expectResponse(await t.call("bad api key", "GET", "/automations", { headers: { "x-api-key": "nope" } }), 401, JSON_TYPE, UNAUTHORIZED);
    },
  })),
  {
    profile: "mldsa-bad-key", name: "an undecodable ML-DSA public key fails the request, never opens it", async run(t) {
      expectResponse(await t.call("valid handle", "GET", "/automations", cookie(t.fx.mldsa.custA)), 500, TEXT_TYPE, SERVER_ERROR);
      // Rejected before the key is needed.
      expectResponse(await t.call("unknown handle", "GET", "/automations", cookie(t.fx.mldsa.unknownHandle)), 401, JSON_TYPE, INVALID);
      expectResponse(await t.call("api key", "GET", "/automations/none", key(t.fx.keys.custA)), 404, JSON_TYPE, missing("none"));
    },
  },
  {
    profile: "mldsa-other-key", name: "a session signed by a different issuer key is rejected", async run(t) {
      expectResponse(await t.call("valid handle, wrong verifier", "GET", "/automations", cookie(t.fx.mldsa.custA)), 401, JSON_TYPE, INVALID);
      expectResponse(await t.call("api key", "GET", "/automations/none", key(t.fx.keys.custA)), 404, JSON_TYPE, missing("none"));
    },
  },
];
