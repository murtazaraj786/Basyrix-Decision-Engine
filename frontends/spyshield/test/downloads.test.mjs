// Agent downloads on spyshield.basyrix.com: public metadata, files only for approved sessions.
import { test } from "node:test";
import assert from "node:assert/strict";
import { serveAgentDownload, serveDownload } from "../src/index.js";

const META = "downloads/agents/shield-agents-release.json";
const EXE = "downloads/agents/basyrix-shield-windows-x64.exe";
const ZIP = "downloads/agents/basyrix-shield-browser.zip";

function bucket(keys) {
  return {
    async get(key) {
      if (!(key in keys)) return null;
      return { body: new Blob([keys[key]]).stream(), httpEtag: '"e1"' };
    },
  };
}
function auth(identity) {
  return {
    async fetch(request) {
      assert.equal(new URL(request.url).pathname, "/auth/me");
      if (!identity) return Response.json({ detail: "sign in" }, { status: 401 });
      return Response.json(identity);
    },
  };
}
const env = (identity, keys = { [META]: '{"version":"0.1.0"}', [EXE]: "MZ", [ZIP]: "PK" }) => ({ DOWNLOADS: bucket(keys), AUTH_API: auth(identity) });
const get = (path, method = "GET") => new Request(`https://spyshield.basyrix.com/${path}`, { method });
const approved = { kind: "session", roles: ["spyshield"] };

test("release metadata is public and cacheable", async () => {
  const res = await serveAgentDownload(get(META), env(null));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type"), "application/json");
  assert.match(res.headers.get("cache-control"), /public/);
  assert.deepEqual(await res.json(), { version: "0.1.0" });
});

test("agent files send signed-out visitors to sign in, then to the agents", async () => {
  for (const path of [EXE, ZIP]) {
    const res = await serveAgentDownload(get(path), env(null));
    assert.equal(res.status, 302, path);
    const to = new URL(res.headers.get("location"));
    assert.equal(to.pathname, "/login.html");
    assert.equal(to.searchParams.get("redirect"), "/protection#agents");
  }
});

test("an API key or guest identity is not a session", async () => {
  const res = await serveAgentDownload(get(EXE), env({ kind: "api_key", roles: ["customer"] }));
  assert.equal(res.status, 302);
});

test("accounts awaiting approval cannot download the agents", async () => {
  const res = await serveAgentDownload(get(EXE), env({ kind: "session", roles: ["pending"] }));
  assert.equal(res.status, 403);
  assert.match((await res.json()).detail, /approves your account/);
});

test("approved sessions get the file as a private attachment", async () => {
  const res = await serveAgentDownload(get(EXE), env(approved));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-disposition"), 'attachment; filename="basyrix-shield-windows-x64.exe"');
  assert.equal(res.headers.get("cache-control"), "private, no-store");
  assert.equal(await res.text(), "MZ");
  const zip = await serveAgentDownload(get(ZIP), env(approved));
  assert.equal(zip.headers.get("content-type"), "application/zip");
  const head = await serveAgentDownload(get(ZIP, "HEAD"), env(approved));
  assert.equal(head.status, 200);
  assert.equal(await head.text(), "");
});

test("nothing published yet answers 404, not a broken file", async () => {
  const res = await serveAgentDownload(get(EXE), env(approved, {}));
  assert.equal(res.status, 404);
  assert.equal((await serveAgentDownload(get(META), env(null, {}))).status, 404);
});

test("only the listed keys are served; the bucket is not browsable", async () => {
  for (const path of ["downloads/agents/", "downloads/agents/other.exe", "downloads/agents/../spyshield.apk"]) {
    assert.equal(await serveAgentDownload(get(path), env(approved)), null, path);
  }
  assert.equal((await serveAgentDownload(get(EXE, "POST"), env(approved))).status, 405);
});

test("the Android download is unchanged", async () => {
  const keys = { "downloads/spyshield.apk": "APK" };
  const res = await serveDownload(get("downloads/spyshield.apk"), { DOWNLOADS: bucket(keys) });
  assert.equal(res.headers.get("content-disposition"), 'attachment; filename="Basyrix-Shield.apk"');
});
