// The Basyrix Shield HTTP contract. Each scenario runs against the TypeScript Worker and the Rust
// Worker, each on its own empty spyshield database, and every recorded response (status, headers,
// body) must be identical between the two. Statuses asserted here pin the cases that matter most;
// the transcript comparison in run.mjs covers everything else.
//
// Nothing here leaves the machine on purpose: SecOps is an unbound service in local dev, webhooks
// point at a .invalid host, and the feed refreshes that pull from the internet are not exercised
// (the Rust host tests cover them against a stubbed network).
import assert from "node:assert/strict";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const json = (cred, body) => ({ headers: { ...(cred?.headers ?? {}), "content-type": "application/json" }, body: typeof body === "string" ? body : JSON.stringify(body) });
const PEGASUS = "weather4free.com";
const INFECTED = { platform: "ios", source: "sysdiagnose", device: { os_version: "26.7.1", model: "iPhone" }, artifacts: { domains: [`Sub.${PEGASUS}.`], processes: [{ name: "bh" }] } };
const CLEAN = { platform: "ios", source: "manual", device: { os_version: "26.7.1" }, artifacts: {} };
const ANDROID = {
  platform: "android", source: "android_app", device: { model: "Pixel 9", label: "Field phone" },
  artifacts: {
    packages: [{ id: "com.android.updater.core", label: "System Update", installer: null, launcher: false, permissions: ["android.permission.READ_SMS", "android.permission.RECORD_AUDIO", "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION"] }],
    accessibility_services: ["com.android.updater.core/.A11y"], posture: { rooted: true, adb_enabled: true }, urls: ["http://1.2.3.4/a", `https://${PEGASUS}/x`],
  },
};

/** Sends each row and checks its status: [label, method, path, options, status]. */
async function each(t, rows) {
  for (const [label, method, path, opts, status] of rows) {
    const res = await t.call(label, method, path, opts);
    assert.equal(res.status, status, `[${label}] ${method} ${path}: ${res.text.slice(0, 300)}`);
  }
}

/** Records a response whose body carries one-time secrets, with those blanked. */
async function redacted(t, label, method, path, opts, secrets) {
  const res = await t.quiet(method, path, opts);
  const body = JSON.parse(res.text);
  let text = res.text;
  for (const name of secrets) if (typeof body[name] === "string") text = text.split(body[name]).join(`<${name}>`);
  // content-length would differ by nothing, but the secret's own length is random-free: keep headers.
  t.note(label, { status: res.status, headers: res.headers, body: t.normalize(text) });
  return { status: res.status, body };
}

const consumer = [
  {
    name: "routing, health and account auth", async run(t) {
      const { keys } = t.fx;
      await each(t, [
        ["health", "GET", "/spyshield/health", undefined, 200],
        ["health head", "HEAD", "/spyshield/health", undefined, 200],
        ["health post", "POST", "/spyshield/health", undefined, 401],
        ["outside the prefix", "GET", "/elsewhere", undefined, 404],
        ["root", "GET", "/", undefined, 404],
        ["prefix only, anonymous", "GET", "/spyshield", undefined, 401],
        ["unknown path, anonymous", "GET", "/spyshield/nope", undefined, 401],
        ["unknown path, signed in", "GET", "/spyshield/nope", keys.free, 404],
        ["trailing slash", "GET", "/spyshield/me/", keys.free, 404],
        ["encoded segment", "GET", "/spyshield/scans/a%2Fb", keys.free, 404],
        ["bad key", "GET", "/spyshield/me", { headers: { "x-api-key": "nope" } }, 401],
        ["bad cookie", "GET", "/spyshield/me", { headers: { cookie: "session=garbage" } }, 401],
        ["no shield role", "GET", "/spyshield/me", keys.atlas, 403],
        ["options", "OPTIONS", "/spyshield/scans", undefined, 404],
        ["options under family", "OPTIONS", "/spyshield/family/circles", undefined, 500],
        ["me free", "GET", "/spyshield/me", keys.free, 200],
        ["me pro", "GET", "/spyshield/me", keys.pro, 200],
        ["me business", "GET", "/spyshield/me", keys.bizA, 200],
        ["me admin", "GET", "/spyshield/me", keys.admin, 200],
        ["me session", "GET", "/spyshield/me", t.fx.sessions.free, 200],
        ["me head", "HEAD", "/spyshield/me", keys.free, 200],
      ]);
    },
  },
  {
    name: "public status, link checker and CORS", async run(t) {
      const origin = { headers: { origin: "https://basyrix.com" } };
      const stranger = { headers: { origin: "https://evil.example" } };
      const check = (body, cred) => json(cred, body);
      await each(t, [
        ["status", "GET", "/spyshield/public/status", undefined, 200],
        ["status from the home page", "GET", "/spyshield/public/status", origin, 200],
        ["status from www", "GET", "/spyshield/public/status", { headers: { origin: "https://www.basyrix.com" } }, 200],
        ["status from elsewhere", "GET", "/spyshield/public/status", stranger, 200],
        ["status head", "HEAD", "/spyshield/public/status", origin, 200],
        ["preflight", "OPTIONS", "/spyshield/public/check-link", origin, 204],
        ["preflight refused", "OPTIONS", "/spyshield/public/check-link", stranger, 403],
        ["preflight without origin", "OPTIONS", "/spyshield/public/anything", undefined, 403],
        ["unknown public path", "GET", "/spyshield/public/nope", origin, 401],
        ["known spyware link", "POST", "/spyshield/public/check-link", check({ url: `https://${PEGASUS}/x` }), 200],
        ["bare domain in text", "POST", "/spyshield/public/check-link", check({ text: `have a look at ${PEGASUS.toUpperCase()} and www.example.org, also bit.ly/abc.` }), 200],
        ["suspicious shapes", "POST", "/spyshield/public/check-link", check({ url: "http://1.2.3.4/a", text: "https://safe.example@evil.example/ a.b.c.d.e.example.com" }), 200],
        ["harmless link", "POST", "/spyshield/public/check-link", check({ url: "https://example.com/ok" }), 200],
        ["unicode text", "POST", "/spyshield/public/check-link", check({ text: "ünïcode.example.com/ß <https://in.brackets.example/x> İstanbul.example" }), 200],
        ["duplicates", "POST", "/spyshield/public/check-link", check({ text: "https://one.example https://one.example HTTPS://ONE.example" }), 200],
        ["non-string fields", "POST", "/spyshield/public/check-link", check({ url: 5, text: ["x.example"] }), 400],
        ["no link", "POST", "/spyshield/public/check-link", check({ text: "no links here" }), 400],
        ["empty object", "POST", "/spyshield/public/check-link", check({}), 400],
        ["not JSON", "POST", "/spyshield/public/check-link", check("not json"), 400],
        ["array body", "POST", "/spyshield/public/check-link", check("[]"), 400],
        ["null body is rejected", "POST", "/spyshield/public/check-link", check("null"), 400],
        ["null body is rejected, with CORS", "POST", "/spyshield/public/check-link", { ...check("null"), headers: { ...origin.headers, "content-type": "application/json" } }, 400],
        ["pro detail", "POST", "/spyshield/public/check-link", check({ url: `https://${PEGASUS}/x` }, t.fx.keys.pro), 200],
        ["bad credentials fall back to free", "POST", "/spyshield/public/check-link", check({ url: `https://${PEGASUS}/x` }, { headers: { "x-api-key": "nope" } }), 200],
        ["from the home page", "POST", "/spyshield/public/check-link", { ...check({ url: PEGASUS }), headers: { ...origin.headers, "content-type": "application/json" } }, 200],
      ]);
    },
  },
  {
    name: "the link checker is rate limited per client", async run(t) {
      const from = (ip) => ({ ...json(undefined, {}), headers: { "content-type": "application/json", "cf-connecting-ip": ip } });
      for (let i = 0; i < 60; i++) assert.equal((await t.quiet("POST", "/spyshield/public/check-link", from("203.0.113.9"))).status, 400);
      await each(t, [
        ["sixty-first", "POST", "/spyshield/public/check-link", from("203.0.113.9"), 429],
        ["another client", "POST", "/spyshield/public/check-link", from("203.0.113.10"), 400],
      ]);
    },
  },
  {
    name: "scans, history, plans and alerts", async run(t) {
      const { keys } = t.fx;
      await each(t, [
        ["wrong platform", "POST", "/spyshield/scans", json(keys.free, { platform: "windows" }), 400],
        ["not JSON", "POST", "/spyshield/scans", json(keys.free, "not json"), 400],
        ["null", "POST", "/spyshield/scans", json(keys.free, "null"), 400],
        ["anonymous", "POST", "/spyshield/scans", json(undefined, INFECTED), 401],
        ["empty enrollment header is not a fleet scan", "POST", "/spyshield/scans", { ...json(undefined, INFECTED), headers: { "x-spyshield-enrollment": "" } }, 401],
        ["history starts empty", "GET", "/spyshield/scans", keys.free, 200],
      ]);
      const mine = [];
      for (const [who, label, body] of [["free", "free infected", INFECTED], ["free", "free android", ANDROID], ["pro", "pro infected", INFECTED], ["pro", "pro android", ANDROID], ["pro", "pro clean", CLEAN], ["bizA", "business infected", INFECTED]]) {
        const res = await t.call(label, "POST", "/spyshield/scans", json(keys[who], body));
        assert.equal(res.status, 200, res.text);
        if (who === "free") mine.push(JSON.parse(res.text).id);
      }
      const companion = await t.call("free Android companion provenance review", "POST", "/spyshield/scans", json(keys.free, { platform: "android", source: "android_app", artifacts: { packages: [{ id: "com.samsung.android.testfixture", label: "Galaxy Watch5 Manager", installer: "com.samsung.android.app.watchmanager", launcher: false }] } }));
      assert.equal(companion.status, 200, companion.text);
      const review = JSON.parse(companion.text);
      assert.equal(review.verdict, "at_risk");
      assert.equal(review.score, 5);
      assert.equal(review.locked_count, 0);
      assert.equal(review.findings[0].severity, "low");
      assert.match(review.findings[0].title, /Review app installation source/);
      const watch = { id: "com.samsung.android.testwatch", label: "Galaxy Watch5 Manager", installer: "com.samsung.android.app.watchmanager", system: false, launcher: false, permissions: ["android.permission.READ_SMS", "android.permission.READ_CALL_LOG", "android.permission.RECORD_AUDIO", "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION"] };
      const buds = { id: "com.samsung.accessory.zenithmgr", label: "Galaxy Buds2 Pro", installer: "com.samsung.accessory.budsunitemgr", system: false, launcher: false };
      const wearable = { platform: "android", source: "android_app", artifacts: { packages: [watch, buds], notification_listeners: [watch.id + "/.Listener", buds.id + "/.Listener"] } };
      for (const plan of ["free", "pro", "bizA"]) {
        const res = await t.call(`${plan} Android sensitive capability review`, "POST", "/spyshield/scans", json(keys[plan], wearable));
        assert.equal(res.status, 200, res.text);
        const parsed = JSON.parse(res.text);
        assert.equal(parsed.verdict, "at_risk");
        assert.equal(parsed.score, 30);
        assert.equal(parsed.locked_count, 0);
        assert.equal(parsed.findings.length, 2);
        for (const f of parsed.findings) {
          assert.equal(f.kind, "hygiene");
          assert.equal(f.severity, "medium");
          assert.match(f.title, /Review sensitive app access/);
          assert.doesNotMatch(f.remediation.join(" "), /factory.reset|assume.*monitored|restart.*daily|upgrade/i);
        }
      }
      const impersonation = { ...wearable, artifacts: { packages: [{ ...watch, cert_sha256: ["a".repeat(64)] }], notification_listeners: [watch.id], accessibility_services: [watch.id], device_admins: [watch.id] } };
      const suspicious = await t.call("Android spoofed companion with active control", "POST", "/spyshield/scans", json(keys.free, impersonation));
      assert.equal(suspicious.status, 200, suspicious.text);
      assert.equal(JSON.parse(suspicious.text).verdict, "suspicious");
      assert.equal(JSON.parse(suspicious.text).findings[0].severity, "high");
      const known = await t.call("Android companion label with known spyware IOC", "POST", "/spyshield/scans", json(keys.free, { ...wearable, artifacts: { ...wearable.artifacts, packages: [{ ...watch, cert_sha256: ["3ac97735164824657b683e805133b1274b2dedabf9fdd6aa9aca31089d501e64"] }] } }));
      assert.equal(known.status, 200, known.text);
      assert.equal(JSON.parse(known.text).verdict, "compromised");
      assert.ok(JSON.parse(known.text).findings.some((f) => f.kind === "ioc" && f.confidence === "high"));
      for (let i = 0; i < 3; i++) await t.quiet("POST", "/spyshield/scans", json(keys.free, CLEAN));
      await each(t, [
        ["free history is three deep", "GET", "/spyshield/scans", keys.free, 200],
        ["pro history", "GET", "/spyshield/scans", keys.pro, 200],
        ["business history", "GET", "/spyshield/scans", keys.bizA, 200],
        ["another business sees none", "GET", "/spyshield/scans", keys.bizB, 200],
        ["one scan", "GET", `/spyshield/scans/${mine[0]}`, keys.free, 200],
        // A key's subject is the key, not its owner: the person's session has a separate history.
        ["a key's scan is not its owner's", "GET", `/spyshield/scans/${mine[0]}`, t.fx.sessions.free, 404],
        ["someone else's scan", "GET", `/spyshield/scans/${mine[0]}`, keys.pro, 404],
        ["someone else's key delete", "DELETE", `/spyshield/scans/${mine[0]}`, keys.pro, 401],
        ["own key delete refused", "DELETE", `/spyshield/scans/${mine[0]}`, keys.free, 401],
        ["key scan still exists", "GET", `/spyshield/scans/${mine[0]}`, keys.free, 200],
        ["alerts", "GET", "/spyshield/alerts", keys.free, 200],
        ["unknown alert", "POST", "/spyshield/alerts/nope/read", keys.free, 404],
        ["an API key cannot erase an account", "POST", "/spyshield/account/delete", keys.free, 401],
      ]);
      // Deletion is strictly a personal-cookie action, not a key or fleet-read action.
      const sameOrigin = (session) => ({ headers: { ...session.headers, origin: "https://spyshield.basyrix.com", "sec-fetch-site": "same-origin" } });
      const owner = sameOrigin(t.fx.sessions.free), other = sameOrigin(t.fx.sessions.pro);
      const ownIds = [];
      for (let i = 0; i < 4; i++) {
        const made = await t.call(`personal scan ${i}`, "POST", "/spyshield/scans", json(owner, CLEAN));
        assert.equal(made.status, 200);
        ownIds.push(JSON.parse(made.text).id);
      }
      const foreign = await t.call("other personal scan", "POST", "/spyshield/scans", json(other, CLEAN));
      assert.equal(foreign.status, 200);
      const foreignId = JSON.parse(foreign.text).id;
      const path = "/spyshield/scans/delete";
      await each(t, [
        ["foreign personal delete", "DELETE", `/spyshield/scans/${ownIds[0]}`, other, 404],
        ["personal cannot delete key history", "DELETE", `/spyshield/scans/${mine[0]}`, owner, 404],
        ["no origin", "POST", path, json(t.fx.sessions.free,{ ids:[ownIds[0]], confirm:true }),403],
        ["wrong origin", "POST", path, json({headers:{...owner.headers,origin:"https://evil.example"}},{all:true,confirm:true}),403],
        ["wrong fetch site", "POST", path, json({headers:{...owner.headers,"sec-fetch-site":"cross-site"}},{all:true,confirm:true}),403],
        ["key bulk refused", "POST", path, json(keys.free,{all:true,confirm:true}),401],
        ["mixed foreign selection fails entirely", "POST", path, json(owner,{ids:[ownIds[0],foreignId],confirm:true}),404],
        ["no confirmation", "POST", path, json(owner,{ids:[ownIds[0]],confirm:false}),400],
        ["oversized body", "POST", path, json(owner," ".repeat(32001)),413],
        ["first still exists after mixed selection", "GET", `/spyshield/scans/${ownIds[0]}`, owner, 200],
        ["second still exists after mixed selection", "GET", `/spyshield/scans/${ownIds[1]}`, owner, 200],
      ]);
      const selected = await t.call("select two owned scans", "POST", path, json(owner,{ids:[ownIds[0],ownIds[1]],confirm:true}));
      assert.equal(selected.status,200,selected.text);
      assert.deepEqual(JSON.parse(selected.text),{deleted:2});
      await each(t, [
        ["selected first gone", "GET", `/spyshield/scans/${ownIds[0]}`, owner,404],
        ["selected second gone", "GET", `/spyshield/scans/${ownIds[1]}`, owner,404],
        ["retry stale selection", "POST", path, json(owner,{ids:[ownIds[0]],confirm:true}),404],
        ["single personal delete", "DELETE", `/spyshield/scans/${ownIds[2]}`, owner,200],
        ["single personal repeat", "DELETE", `/spyshield/scans/${ownIds[2]}`, owner,404],
      ]);
      const bulk = await t.call("delete all personal history", "POST", path, json(owner,{all:true,confirm:true}));
      assert.equal(bulk.status,200,bulk.text);
      assert.deepEqual(JSON.parse(bulk.text),{deleted:1});
      const retry = await t.call("repeat delete all", "POST", path, json(owner,{all:true,confirm:true}));
      assert.equal(retry.status,200,retry.text);
      assert.deepEqual(JSON.parse(retry.text),{deleted:0});
      const history = await t.call("personal history empty", "GET", "/spyshield/scans", owner);
      assert.equal(history.status,200);
      assert.deepEqual(JSON.parse(history.text),[]);
      await each(t, [
        ["personal account still signed in", "GET", "/spyshield/me", owner,200],
        ["foreign personal scan intact", "GET", `/spyshield/scans/${foreignId}`, other,200],
        ["key-owned scan intact", "GET", `/spyshield/scans/${mine[0]}`, keys.free,200],
        ["account delete", "POST", "/spyshield/account/delete", t.fx.sessions.free,200],
        ["key history separate", "GET", "/spyshield/scans", keys.free,200],
      ]);
    },
  },
  {
    name: "platform admin", async run(t) {
      const { keys } = t.fx;
      await each(t, [
        ["feeds refused", "GET", "/spyshield/feeds", keys.bizA, 403],
        ["refresh refused", "POST", "/spyshield/feeds/refresh", keys.pro, 403],
        ["retrohunt refused", "POST", "/spyshield/retrohunt", keys.bizA, 403],
        ["feeds", "GET", "/spyshield/feeds", keys.admin, 200],
        ["refresh of an unknown feed pulls nothing", "POST", "/spyshield/feeds/refresh?feed=no-such-feed", keys.admin, 200],
        ["retrohunt", "POST", "/spyshield/retrohunt", keys.admin, 200],
        ["retrohunt again", "POST", "/spyshield/retrohunt", keys.admin, 200],
      ]);
    },
  },
  {
    name: "Family Shield", async run(t) {
      const { ana, ben, benKey } = t.fx.family[t.target];
      const fam = "/spyshield/family";
      await each(t, [
        ["API keys cannot reach it", "GET", `${fam}/circles`, benKey, 401],
        ["anonymous", "GET", `${fam}/circles`, undefined, 401],
        ["prefix only", "GET", fam, ana, 404],
        ["unknown path", "GET", `${fam}/nope`, ana, 404],
        ["no circles yet", "GET", `${fam}/circles`, ana, 200],
        ["name required", "POST", `${fam}/circles`, json(ana, {}), 400],
        ["name too long", "POST", `${fam}/circles`, json(ana, { name: "x".repeat(41) }), 400],
        ["array body", "POST", `${fam}/circles`, json(ana, "[]"), 400],
      ]);
      const made = await t.call("create circle", "POST", `${fam}/circles`, json(ana, { name: " Home\u0007  base ", display_name: "Ana" }));
      assert.equal(made.status, 201, made.text);
      const id = JSON.parse(made.text).id;
      const capability = await t.call("native safety capability", "GET", `${fam}/location-capability`, ana);
      assert.equal(capability.status, 200);
      assert.deepEqual(JSON.parse(capability.text), { enabled: false, safetyVersion: 1 });
      assert.ok(capability.headers.includes("cache-control: no-store"));
      assert.ok(capability.headers.includes("x-content-type-options: nosniff"));
      await each(t, [
        ["one circle each", "POST", `${fam}/circles`, json(ana, { name: "Second" }), 409],
        ["not a member", "GET", `${fam}/circles/${id}/map`, ben, 404],
        ["not a member, invites", "POST", `${fam}/circles/${id}/invites`, ben, 404],
      ]);
      const invite = await redacted(t, "invite", "POST", `${fam}/circles/${id}/invites`, ana, ["code"]);
      assert.equal(invite.status, 201);
      const accept = (body) => json(ben, body);
      await each(t, [
        ["consent is required", "POST", `${fam}/invites/accept`, accept({ code: invite.body.code, display_name: "Ben" }), 400],
        ["consent must be true", "POST", `${fam}/invites/accept`, accept({ code: invite.body.code, display_name: "Ben", consent: "true" }), 400],
        ["malformed code", "POST", `${fam}/invites/accept`, accept({ code: "short", display_name: "Ben", consent: true }), 400],
        ["unknown code", "POST", `${fam}/invites/accept`, accept({ code: "ZZZZZZZZ", display_name: "Ben", consent: true }), 404],
        ["accept", "POST", `${fam}/invites/accept`, accept({ code: ` ${invite.body.code.toLowerCase()} `, display_name: "Ben", consent: true }), 201],
        ["single use", "POST", `${fam}/invites/accept`, accept({ code: invite.body.code, display_name: "Ben", consent: true }), 404],
        ["members are not guardians", "POST", `${fam}/circles/${id}/invites`, ben, 403],
        ["not sharing: nothing stored", "POST", `${fam}/location`, json(ben, { lat: 51.5, lon: -0.12 }), 409],
        ["bad coordinates", "POST", `${fam}/location`, json(ben, { lat: 91, lon: 0 }), 400],
        ["bad battery", "POST", `${fam}/location`, json(ben, { lat: 1, lon: 1, battery: "low" }), 400],
        ["place needs a guardian", "POST", `${fam}/circles/${id}/places`, json(ben, { name: "School", lat: 51.5, lon: -0.12, radius_m: 150 }), 403],
        ["place radius", "POST", `${fam}/circles/${id}/places`, json(ana, { name: "School", lat: 51.5, lon: -0.12, radius_m: 20 }), 400],
      ]);
      const place = await t.call("place", "POST", `${fam}/circles/${id}/places`, json(ana, { name: "School", lat: 51.5, lon: -0.12, radius_m: 150.5 }));
      assert.equal(place.status, 201, place.text);
      const safetyCircles = await t.call("native safety circles omit places", "GET", `${fam}/circles?view=safety`, ben);
      assert.equal(safetyCircles.status, 200);
      assert.deepEqual(JSON.parse(safetyCircles.text).circles[0].places, []);
      await each(t, [
        ["enabled must be boolean", "POST", `${fam}/circles/${id}/me/sharing`, json(ben, { enabled: "yes" }), 400],
        ["bad duration", "POST", `${fam}/circles/${id}/me/sharing`, json(ben, { enabled: true, duration_minutes: 0 }), 400],
        ["legacy sharing refused", "POST", `${fam}/circles/${id}/me/sharing`, json(ben, { enabled: true, duration_minutes: 90.5 }), 409],
        ["visibility", "GET", `${fam}/me/visibility`, ben, 200],
        ["recipient review current member", "GET", `${fam}/circles/${id}/consent-review`, ben, 200],
        ["legacy update refused", "POST", `${fam}/location`, json(ben, { lat: 51.5, lon: -0.12, accuracy: 12.5, battery: 9.6 }), 409],
        ["second legacy update refused", "POST", `${fam}/location`, json(ben, { lat: 51.5001, lon: -0.12, battery: 9 }), 409],
        ["legacy update remains refused", "POST", `${fam}/location`, json(ben, { lat: 52.5, lon: -0.12 }), 409],
        ["map", "GET", `${fam}/circles/${id}/map`, ana, 200],
        ["share protection", "POST", `${fam}/circles/${id}/me/protection-sharing`, json(ben, { enabled: true }), 200],
        ["an infected scan", "POST", "/spyshield/scans", json(ben, INFECTED), 200],
        ["map remains frozen", "GET", `${fam}/circles/${id}/map`, ana, 200],
        ["check in", "POST", `${fam}/circles/${id}/checkin`, json(ana, { note: "  home\n safe " }), 201],
      ]);
      const sos = await t.call("sos", "POST", `${fam}/circles/${id}/sos`, json(ben, { note: "help" }));
      assert.equal(sos.status, 201, sos.text);
      assert.equal(JSON.parse(sos.text).shared_position, false);
      const sosId = JSON.parse(sos.text).id;
      const blocked = (origin, site) => ({ ...json(ben, { include_location: false }), headers: { ...ben.headers, "content-type": "application/json", origin, "sec-fetch-site": site } });
      await each(t, [
        ["cross-site Family mutation rejected", "POST", `${fam}/circles/${id}/sos`, blocked("https://outside.example", "cross-site"), 403],
        ["sibling-site Family mutation rejected", "POST", `${fam}/circles/${id}/sos`, blocked("https://basyrix.com", "same-site"), 403],
      ]);
      const safeSos = await t.call("location-free native SOS", "POST", `${fam}/circles/${id}/sos`, {
        ...json(ben, { include_location: false, lat: 0, lon: 0 }),
        headers: { ...ben.headers, "content-type": "application/json", origin: "https://spyshield.basyrix.com" },
      });
      assert.equal(safeSos.status, 201);
      assert.equal(JSON.parse(safeSos.text).shared_position, false);
      const safeEvents = await t.call("native safety events omit all historical SOS coordinates", "GET", `${fam}/circles/${id}/events?view=safety`, ana);
      assert.equal(safeEvents.status, 200);
      assert.ok(JSON.parse(safeEvents.text).events.every(event => !("lat" in event) && !("lon" in event)));
      await each(t, [
        ["acknowledge", "POST", `${fam}/circles/${id}/events/${sosId}/ack`, ana, 200],
        ["acknowledge again", "POST", `${fam}/circles/${id}/events/${sosId}/ack`, ana, 404],
        ["events", "GET", `${fam}/circles/${id}/events`, ana, 200],
        ["events as the other member", "GET", `${fam}/circles/${id}/events?limit=3`, ben, 200],
        ["events with a bad limit", "GET", `${fam}/circles/${id}/events?limit=abc`, ana, 200],
        ["circles", "GET", `${fam}/circles`, ana, 200],
        ["erase my location", "DELETE", `${fam}/me/location`, ben, 200],
        ["map after erasing", "GET", `${fam}/circles/${id}/map`, ana, 200],
        ["delete place", "DELETE", `${fam}/circles/${id}/places/${JSON.parse(place.text).id}`, ana, 200],
        ["delete place again", "DELETE", `${fam}/circles/${id}/places/${JSON.parse(place.text).id}`, ana, 404],
        ["unknown member", "DELETE", `${fam}/circles/${id}/members/nope`, ana, 404],
        ["leave the circle", "DELETE", `${fam}/circles/${id}/me`, ben, 200],
        ["left", "GET", `${fam}/circles`, ben, 200],
        ["last one out", "DELETE", `${fam}/circles/${id}/me`, ana, 200],
        ["circle is gone", "GET", `${fam}/circles`, ana, 200],
      ]);
    },
  },
];

/** Served by both Workers: spyshield-api mounts the business routes too. */
const business = [
  {
    name: "fleet enrollment, device scans, delivery and God's Eye", async run(t) {
      const { keys } = t.fx;
      await each(t, [
        ["health", "GET", "/spyshield/health", undefined, 200],
        ["list refused", "GET", "/spyshield/enrollments", keys.pro, 403],
        ["create refused", "POST", "/spyshield/enrollments", json(keys.pro, { label: "x" }), 403],
        ["godseye refused", "GET", "/spyshield/godseye", keys.free, 403],
        ["anonymous", "GET", "/spyshield/enrollments", undefined, 401],
        ["label required", "POST", "/spyshield/enrollments", json(keys.bizA, {}), 400],
        ["label blank", "POST", "/spyshield/enrollments", json(keys.bizA, { label: "   " }), 400],
        ["label too long", "POST", "/spyshield/enrollments", json(keys.bizA, { label: "x".repeat(129) }), 400],
        ["not JSON", "POST", "/spyshield/enrollments", json(keys.bizA, "not json"), 400],
        ["null body is rejected", "POST", "/spyshield/enrollments", json(keys.bizA, "null"), 400],
        ["private webhook", "POST", "/spyshield/enrollments", json(keys.bizA, { label: "x", webhook_url: "https://10.0.0.5/" }), 400],
        ["plain http webhook", "POST", "/spyshield/enrollments", json(keys.bizA, { label: "x", webhook_url: "http://hooks.example.com/" }), 400],
        ["webhook not a string", "POST", "/spyshield/enrollments", json(keys.bizA, { label: "x", webhook_url: 7 }), 400],
        ["empty list", "GET", "/spyshield/enrollments", keys.bizA, 200],
      ]);
      const secrets = ["code", "webhook_secret"];
      const fleet = await redacted(t, "create", "POST", "/spyshield/enrollments", json(keys.bizA, { label: "  Exec phones ", webhook_url: "https://hooks.contract.invalid/shield?x=1" }), secrets);
      const silent = await redacted(t, "create with no destination", "POST", "/spyshield/enrollments", json(keys.bizA, { label: "Lab", webhook_url: "", forward_secops: false }), secrets);
      assert.equal(fleet.status, 201);
      assert.equal(silent.status, 201);
      const device = (code, body) => ({ ...json(undefined, body), headers: { "content-type": "application/json", "x-spyshield-enrollment": code } });
      await each(t, [
        ["list", "GET", "/spyshield/enrollments", keys.bizA, 200],
        ["another tenant's list", "GET", "/spyshield/enrollments", keys.bizB, 200],
        ["unknown code", "POST", "/spyshield/scans", device("wrong", INFECTED), 401],
        ["bad submission", "POST", "/spyshield/scans", device(fleet.body.code, { platform: "windows" }), 400],
        ["clean device", "POST", "/spyshield/scans", device(fleet.body.code, CLEAN), 200],
        ["infected device", "POST", "/spyshield/scans", device(fleet.body.code, INFECTED), 200],
        ["device with its own label", "POST", "/spyshield/scans", device(silent.body.code, ANDROID), 200],
      ]);
      // Deliveries run after the response: wait until both outcomes are on record.
      for (let i = 0; i < 100; i++) {
        const rows = JSON.parse((await t.quiet("GET", "/spyshield/enrollments", keys.bizA)).text);
        const delivery = rows.find((row) => row.id === fleet.body.id)?.delivery ?? {};
        if (delivery.secops && delivery.webhook) break;
        await sleep(200);
      }
      await each(t, [
        ["list with delivery health", "GET", "/spyshield/enrollments", keys.bizA, 200],
        ["test another tenant's", "POST", `/spyshield/enrollments/${fleet.body.id}/test`, keys.bizB, 404],
        ["test unknown", "POST", "/spyshield/enrollments/nope/test", keys.bizA, 404],
        ["test with nowhere to send", "POST", `/spyshield/enrollments/${silent.body.id}/test`, keys.bizA, 400],
        ["test", "POST", `/spyshield/enrollments/${fleet.body.id}/test`, keys.bizA, 200],
        ["list after a failed test", "GET", "/spyshield/enrollments", keys.bizA, 200],
        ["godseye", "GET", "/spyshield/godseye", keys.bizA, 200],
        ["godseye week", "GET", "/spyshield/godseye?days=7", keys.bizA, 200],
        ["godseye odd windows", "GET", "/spyshield/godseye?days=0.5&scope=tenant", keys.bizA, 200],
        ["godseye bad window", "GET", "/spyshield/godseye?days=abc", keys.bizA, 200],
        ["godseye huge window", "GET", "/spyshield/godseye?days=9999", keys.bizA, 200],
        ["godseye other tenant", "GET", "/spyshield/godseye", keys.bizB, 200],
        ["godseye operator", "GET", "/spyshield/godseye", keys.admin, 200],
        ["godseye operator, own tenant", "GET", "/spyshield/godseye?scope=tenant", keys.admin, 200],
        ["revoke another tenant's", "DELETE", `/spyshield/enrollments/${fleet.body.id}`, keys.bizB, 404],
        ["revoke", "DELETE", `/spyshield/enrollments/${fleet.body.id}`, keys.bizA, 200],
        ["revoke again", "DELETE", `/spyshield/enrollments/${fleet.body.id}`, keys.bizA, 404],
        ["revoked code", "POST", "/spyshield/scans", device(fleet.body.code, INFECTED), 401],
        ["test revoked", "POST", `/spyshield/enrollments/${fleet.body.id}/test`, keys.bizA, 404],
        ["list after revoking", "GET", "/spyshield/enrollments", keys.bizA, 200],
      ]);
    },
  },
];

/** What the business Worker must not serve. */
const businessOnly = [
  {
    name: "the business Worker serves no consumer route", async run(t) {
      const { keys } = t.fx;
      await each(t, [
        ["me", "GET", "/spyshield/me", keys.bizA, 404],
        ["scans without a code", "POST", "/spyshield/scans", json(keys.bizA, CLEAN), 404],
        ["history", "GET", "/spyshield/scans", keys.bizA, 404],
        ["public status needs an account here", "GET", "/spyshield/public/status", undefined, 401],
        ["public status signed in", "GET", "/spyshield/public/status", keys.bizA, 404],
        ["no CORS preflight", "OPTIONS", "/spyshield/public/check-link", { headers: { origin: "https://basyrix.com" } }, 404],
        ["family", "GET", "/spyshield/family/circles", t.fx.sessions.free, 404],
        ["feeds", "GET", "/spyshield/feeds", keys.admin, 404],
      ]);
    },
  },
];

/** Reads of a database the other implementation wrote. */
const crossread = [
  {
    name: "what the other implementation stored reads the same", async run(t) {
      const { keys } = t.fx;
      await each(t, [
        ["pro history", "GET", "/spyshield/scans", keys.pro, 200],
        ["business history", "GET", "/spyshield/scans", keys.bizA, 200],
        ["enrollments", "GET", "/spyshield/enrollments", keys.bizA, 200],
        ["godseye", "GET", "/spyshield/godseye", keys.bizA, 200],
        ["feeds", "GET", "/spyshield/feeds", keys.admin, 200],
        ["status", "GET", "/spyshield/public/status", undefined, 200],
      ]);
      const list = JSON.parse((await t.quiet("GET", "/spyshield/scans", keys.pro)).text);
      for (const [index, scan] of list.entries()) assert.equal((await t.call(`scan ${index}`, "GET", `/spyshield/scans/${scan.id}`, keys.pro)).status, 200);
    },
  },
];

export const SUITES = { consumer: [...consumer, ...business], business: [...business, ...businessOnly], crossread };
