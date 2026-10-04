import { beforeEach, describe, expect, it } from "vitest";
import worker, { type Env } from "../src/index";
import { app as spyshieldApp } from "../../spyshield-api/src/index";
import { resetIndexCache } from "../../spyshield-api/src/iocs";
import { resetSchemaCache } from "../../spyshield-api/src/store";
import { createOAuthToken, createUser, hashApiKey } from "../../shared/auth";
import { FakeAuthD1 } from "../../spyshield-api/test/fake-auth-d1";
import { SqliteD1 } from "../../spyshield-api/test/sqlite-d1";

const RESOURCE = "https://spyshield.basyrix.com/mcp";
const SECRET = "test-signing-secret-at-least-32-chars-long";

let env: Env;
let auth: FakeAuthD1;

beforeEach(() => {
  resetIndexCache();
  resetSchemaCache();
  auth = new FakeAuthD1();
  const spyEnv = { SPYSHIELD_DB: new SqliteD1().asD1(), AUTH_DB: auth as unknown as D1Database, JWT_SIGNING_SECRET: SECRET };
  env = {
    AUTH_DB: auth as unknown as D1Database,
    JWT_SIGNING_SECRET: SECRET,
    // The service binding, wired to the real spyshield-api app.
    SPYSHIELD_API: { fetch: (req: Request) => spyshieldApp.fetch(req, spyEnv) } as unknown as Fetcher,
  };
});

/** A user plus an OAuth access token for them, minted through the same store call auth-api uses. */
async function tokenFor(roles: string[], audience = RESOURCE) {
  const db = auth as unknown as D1Database;
  const user = await createUser(db, { tenant_id: `t-${crypto.randomUUID()}`, email: `${crypto.randomUUID()}@example.com`, password_hash: "x", roles });
  const token = `bxo_${crypto.randomUUID()}`;
  await createOAuthToken(db, {
    access_hash: await hashApiKey(token),
    refresh_hash: await hashApiKey(`bxt_${crypto.randomUUID()}`),
    client_id: "bxc_chatgpt",
    user_id: user.id,
    scope: "spyshield",
    resource: audience,
  });
  return token;
}

let rpcId = 0;
async function rpc(method: string, params: Record<string, unknown> = {}, token?: string) {
  const res = await worker.fetch(
    new Request(RESOURCE, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }),
    }),
    env
  );
  return { res, body: res.status === 202 ? null : await res.json() };
}
const call = async (name: string, args: Record<string, unknown>, token?: string) => (await rpc("tools/call", { name, arguments: args }, token)).body.result;

describe("discovery and protocol", () => {
  it("serves OAuth protected-resource metadata pointing at the Shield issuer", async () => {
    for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
      const meta = await (await worker.fetch(new Request(`https://spyshield.basyrix.com${path}`), env)).json();
      expect(meta.resource).toBe(RESOURCE);
      expect(meta.authorization_servers).toEqual(["https://spyshield.basyrix.com"]);
      expect(meta.scopes_supported).toEqual(["spyshield"]);
    }
  });

  it("negotiates the protocol version and advertises tools and resources", async () => {
    const { body } = await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } });
    expect(body.result.protocolVersion).toBe("2025-06-18");
    expect(body.result.capabilities.tools).toBeTruthy();
    expect(body.result.capabilities.resources).toBeTruthy();
    expect((await rpc("initialize", { protocolVersion: "1999-01-01" })).body.result.protocolVersion).toBe("2025-11-25");
  });

  it("acknowledges notifications with 202 and refuses GET streams", async () => {
    const note = await worker.fetch(new Request(RESOURCE, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) }), env);
    expect(note.status).toBe(202);
    expect((await worker.fetch(new Request(RESOURCE), env)).status).toBe(405);
    expect((await rpc("no/such/method")).body.error.code).toBe(-32601);
  });

  it("declares auth per tool, in both places ChatGPT reads it, and hides the widget-only tool from the model", async () => {
    const { tools } = (await rpc("tools/list")).body.result;
    const byName = Object.fromEntries(tools.map((t: { name: string }) => [t.name, t]));
    expect(Object.keys(byName).sort()).toEqual(
      ["check_device_findings", "check_link", "get_hunt_guide", "get_scan", "get_shield_account", "list_scans", "scan_device_file", "submit_device_scan"].sort()
    );
    for (const t of tools) {
      expect(t.securitySchemes, t.name).toBeTruthy();
      expect(t._meta.securitySchemes, t.name).toEqual(t.securitySchemes);
      expect(typeof t.annotations.readOnlyHint, t.name).toBe("boolean");
    }
    expect(byName.get_hunt_guide.securitySchemes).toEqual([{ type: "noauth" }]);
    expect(byName.check_device_findings.securitySchemes).toEqual([{ type: "oauth2", scopes: ["spyshield"] }]);
    expect(byName.submit_device_scan._meta.ui.visibility).toEqual(["app"]);
    expect(byName.scan_device_file._meta.ui.resourceUri).toBe("ui://basyrix-shield/scan-device-file.html");
    expect(byName.scan_device_file._meta["openai/outputTemplate"]).toBe("ui://basyrix-shield/scan-device-file.html");
  });

  it("serves the widget as an MCP Apps resource with the on-device parser inlined and no network allowed", async () => {
    const { resources } = (await rpc("resources/list")).body.result;
    expect(resources[0].mimeType).toBe("text/html;profile=mcp-app");
    const { contents } = (await rpc("resources/read", { uri: resources[0].uri })).body.result;
    expect(contents[0].text).toContain("export async function extractSysdiagnose");
    expect(contents[0].text).toContain("export async function extractBugreport");
    expect(contents[0].text).not.toContain("/*__SHIELD_PARSERS__*/");
    expect(contents[0]._meta.ui.csp).toEqual({ connectDomains: [], resourceDomains: [] });
  });
});

describe("authentication", () => {
  it("asks ChatGPT to link an account when a protected tool is called signed out", async () => {
    const result = await call("check_device_findings", { platform: "android", posture: { adb_enabled: true } });
    expect(result.isError).toBe(true);
    expect(result._meta["mcp/www_authenticate"][0]).toContain('resource_metadata="https://spyshield.basyrix.com/.well-known/oauth-protected-resource"');
  });

  it("answers a bad or foreign token with HTTP 401 and a WWW-Authenticate challenge", async () => {
    for (const token of ["bxo_not-a-real-token", await tokenFor(["spyshield"], "https://someone-else.example/mcp")]) {
      const { res } = await rpc("tools/list", {}, token);
      expect(res.status).toBe(401);
      expect(res.headers.get("www-authenticate")).toContain("resource_metadata=");
    }
  });

  it("works for free and Pro accounts alike", async () => {
    for (const roles of [["spyshield"], ["spyshield_pro"]]) {
      const result = await call("get_shield_account", {}, await tokenFor(roles));
      expect(result.isError, roles[0]).toBeFalsy();
      expect(result.structuredContent.plan).toBe(roles[0] === "spyshield" ? "free" : "pro");
    }
  });
});

describe("hunting for indicators on the device", () => {
  it("checks a pasted message without an account", async () => {
    const result = await call("check_link", { text: "Your parcel is held: https://weather4free.com/track?id=1" });
    expect(result.structuredContent.verdict).toBe("compromised");
    expect(result.content[0].text).toContain("COMPROMISED");
    expect(result.content[0].text).toContain("Pegasus");
  });

  it("gives a guide for each platform that starts with safety and ends with the deep scan", async () => {
    for (const platform of ["ios", "android"]) {
      const result = await call("get_hunt_guide", { platform });
      const steps = result.structuredContent.steps;
      expect(steps[0].id).toBe("safety");
      expect(steps.at(-1).id).toBe("deep_scan");
      expect(result.content[0].text).toContain("one step at a time");
    }
  });

  it("flags an unknown Android app with the spyware capability profile, from what the user reported", async () => {
    const token = await tokenFor(["spyshield_pro"]);
    const result = await call(
      "check_device_findings",
      {
        platform: "android",
        device: { os_version: "14", security_patch: "2024-01-05" },
        apps: [
          {
            name: "System Service",
            from_store: false,
            icon_visible: false,
            has_accessibility: true,
            is_device_admin: true,
            reads_notifications: true,
            permissions: ["sms", "microphone", "location_always"],
          },
          { name: "WhatsApp", package_id: "com.whatsapp", from_store: true, reads_notifications: true },
        ],
        posture: { unknown_sources: true, play_protect: false },
      },
      token
    );
    expect(result.isError).toBeFalsy();
    const findings = result.structuredContent.findings;
    const spy = findings.find((f: { id: string }) => f.id.startsWith("android.spyware_profile."));
    expect(spy.title).toContain("System Service");
    expect(spy.severity).toBe("high");
    expect(findings.some((f: { id: string }) => f.id.includes("whatsapp"))).toBe(false);
    expect(findings.some((f: { title: string }) => f.title === "Google Play Protect is off")).toBe(true);
    expect(result.structuredContent.source).toBe("manual");
  });

  it("matches a known stalkerware package id and still counts it toward a free user's verdict", async () => {
    const result = await call("check_device_findings", { platform: "android", apps: [{ name: "Sync", package_id: "com.apspy.app" }] }, await tokenFor(["spyshield"]));
    expect(result.structuredContent.verdict).toBe("compromised");
  });

  it("matches a known iOS configuration profile", async () => {
    const result = await call("check_device_findings", { platform: "ios", profiles: ["76DAB334-7E17-475D-A5D6-0794EB5818A5"] }, await tokenFor(["spyshield_pro"]));
    expect(result.structuredContent.verdict).toBe("compromised");
    expect(result.structuredContent.findings[0].family).toBe("Predator");
  });

  it("refuses an empty report instead of implying the phone was checked", async () => {
    const result = await call("check_device_findings", { platform: "ios" }, await tokenFor(["spyshield"]));
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("Nothing to check yet");
  });

  it("never says clean without saying what was checked", async () => {
    const result = await call("check_device_findings", { platform: "ios", device: { os_version: "26.0" }, posture: { lockdown_mode: true } }, await tokenFor(["spyshield"]));
    expect(result.content[0].text).toContain("only covers what was checked");
  });
});

describe("diagnostic files and history", () => {
  it("accepts indicators the widget extracted, and lists and fetches them afterwards", async () => {
    const token = await tokenFor(["spyshield_pro"]);
    const opened = await call("scan_device_file", { platform: "ios" }, token);
    expect(opened.structuredContent).toEqual({ platform: "ios", plan: "pro" });

    const submitted = await call(
      "submit_device_scan",
      { platform: "ios", source: "sysdiagnose", device: { os_version: "17.4.1" }, artifacts: { domains: ["weather4free.com"] } },
      token
    );
    expect(submitted.structuredContent.verdict).toBe("compromised");
    const id = submitted.structuredContent.id;

    const list = await call("list_scans", {}, token);
    expect(list.structuredContent.scans.map((s: { id: string }) => s.id)).toContain(id);
    const one = await call("get_scan", { id }, token);
    expect(one.structuredContent.id).toBe(id);
    expect((await call("get_scan", { id: "../../etc" }, token)).isError).toBe(true);
  });

  it("only lets the widget submit diagnostic-file sources", async () => {
    const result = await call("submit_device_scan", { platform: "ios", source: "android_app", artifacts: {} }, await tokenFor(["spyshield"]));
    expect(result.isError).toBe(true);
  });

  it("keeps each user's history to themselves", async () => {
    const alice = await tokenFor(["spyshield"]);
    const bob = await tokenFor(["spyshield"]);
    const { structuredContent } = await call("check_device_findings", { platform: "android", posture: { adb_enabled: true } }, alice);
    expect((await call("get_scan", { id: structuredContent.id }, bob)).isError).toBe(true);
    expect((await call("list_scans", {}, bob)).structuredContent.scans).toEqual([]);
  });
});
