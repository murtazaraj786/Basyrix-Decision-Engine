import { beforeEach, describe, expect, it, vi } from "vitest";
import { app } from "../src/index";
import { createApiKey, createUser, hashApiKey } from "../../shared/auth";
import { resetIndexCache } from "../src/iocs";
import { retrohunt } from "../src/ops";
import { signWebhook } from "../src/outbound";
import { resetSchemaCache, saveScan } from "../src/store";
import type { Env } from "../src/env";
import { FakeAuthD1 } from "./fake-auth-d1";
import { SqliteD1 } from "./sqlite-d1";

const KEYS = {
  free: { key: "free-key", tenant: "t-free", roles: ["spyshield"] },
  free2: { key: "free2-key", tenant: "t-free2", roles: ["spyshield"] },
  pro: { key: "pro-key", tenant: "t-pro", roles: ["spyshield_pro"] },
  biz: { key: "biz-key", tenant: "t-biz", roles: ["customer"] },
  admin: { key: "admin-key", tenant: "t-admin", roles: ["admin"] },
  soc: { key: "soc-key", tenant: "t-soc", roles: ["soc"] },
};
type Who = keyof typeof KEYS;

let db: SqliteD1;
let env: Env;
let secopsCalls: { url: string; body: any; key: string | null }[];

beforeEach(async () => {
  resetIndexCache();
  resetSchemaCache();
  db = new SqliteD1();
  const auth = new FakeAuthD1() as unknown as D1Database;
  for (const k of Object.values(KEYS)) await createApiKey(auth, { tenant_id: k.tenant, key_hash: await hashApiKey(k.key), label: k.key, roles: k.roles });
  secopsCalls = [];
  env = {
    SPYSHIELD_DB: db.asD1(),
    AUTH_DB: auth,
    JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long",
    SECOPS_INGEST_KEY: "ingest-key",
    SECOPS_PORTAL: {
      fetch: async (url: string, init: RequestInit) => {
        secopsCalls.push({ url, body: JSON.parse(String(init.body)), key: new Headers(init.headers).get("x-api-key") });
        return new Response("{}", { status: 200 });
      },
    } as unknown as Fetcher,
  } as Env;
});

const req = (path: string, who: Who | null, init: RequestInit = {}) =>
  app.request(path, { ...init, headers: { "content-type": "application/json", ...(who ? { "x-api-key": KEYS[who].key } : {}), ...(init.headers ?? {}) } }, env);
const post = (path: string, who: Who | null, body: unknown, headers: Record<string, string> = {}) => req(path, who, { method: "POST", body: JSON.stringify(body), headers });

const PREDATOR_SCAN = { platform: "android", source: "android_app", device: { model: "Pixel 7" }, artifacts: { file_paths: ["/data/local/tmp/wd/pred.so"] } };
const PEGASUS_SCAN = { platform: "ios", source: "sysdiagnose", device: { os_version: "17.6.1" }, artifacts: { domains: ["weather4free.com"] } };

describe("public", () => {
  it("serves health and feed status without an account", async () => {
    expect((await req("/spyshield/health", null)).status).toBe(200);
    const status = await (await req("/spyshield/public/status", null)).json();
    expect(status.indicators).toBeGreaterThan(10_000);
  });

  it("checks a link anonymously, Pegasus in full", async () => {
    const res = await post("/spyshield/public/check-link", null, { text: "Your parcel: https://weather4free.com/track?id=1" });
    const body = await res.json();
    expect(body.verdict).toBe("compromised");
    expect(body.findings[0].family).toBe("Pegasus");
  });

  it("locks non-Pegasus link detail for anonymous users but keeps the verdict", async () => {
    const body = await (await post("/spyshield/public/check-link", null, { url: "https://02s.co/x" })).json();
    expect(body.verdict).toBe("compromised");
    expect(body.findings[0].locked).toBe(true);
  });

  it("gives Pro users full link detail", async () => {
    const body = await (await post("/spyshield/public/check-link", "pro", { url: "https://02s.co/x" })).json();
    expect(body.findings[0].family).toBe("Predator");
  });

  it("rejects text with no link", async () => {
    expect((await post("/spyshield/public/check-link", null, { text: "hello" })).status).toBe(400);
  });
});

describe("accounts and plans", () => {
  it("requires an account to scan", async () => {
    expect((await post("/spyshield/scans", null, PEGASUS_SCAN)).status).toBe(401);
  });

  it("keeps roles without the spyshield surface out", async () => {
    expect((await req("/spyshield/me", "soc")).status).toBe(403);
  });

  it("reports the plan", async () => {
    expect((await (await req("/spyshield/me", "free")).json()).plan).toBe("free");
    expect((await (await req("/spyshield/me", "pro")).json()).plan).toBe("pro");
    expect((await (await req("/spyshield/me", "biz")).json()).plan).toBe("enterprise");
  });

  it("free scan: Pegasus in full, other families locked, verdict intact", async () => {
    const peg = await (await post("/spyshield/scans", "free", PEGASUS_SCAN)).json();
    expect(peg.verdict).toBe("compromised");
    expect(peg.findings[0].family).toBe("Pegasus");
    const pred = await (await post("/spyshield/scans", "free", PREDATOR_SCAN)).json();
    expect(pred.verdict).toBe("compromised");
    expect(pred.findings.find((f: any) => f.id.startsWith("ioc.predator")).locked).toBe(true);
  });

  it("validates input", async () => {
    expect((await post("/spyshield/scans", "free", { platform: "windows", artifacts: {} })).status).toBe(400);
  });

  it("isolates consumers from each other", async () => {
    const mine = await (await post("/spyshield/scans", "free", PEGASUS_SCAN)).json();
    expect((await req(`/spyshield/scans/${mine.id}`, "free2")).status).toBe(404);
    expect(await (await req("/spyshield/scans", "free2")).json()).toEqual([]);
    expect((await req(`/spyshield/scans/${mine.id}`, "free", { method: "DELETE" })).status).toBe(200);
    expect((await req(`/spyshield/scans/${mine.id}`, "free")).status).toBe(404);
  });

  it("caps free history at 3 and hides non-Pegasus family names there", async () => {
    for (let i = 0; i < 4; i++) await post("/spyshield/scans", "free", PREDATOR_SCAN);
    const list = await (await req("/spyshield/scans", "free")).json();
    expect(list).toHaveLength(3);
    expect(list[0].families).toEqual([]);
    const pro = await (await post("/spyshield/scans", "pro", PREDATOR_SCAN)).json();
    expect(pro.findings[0].family).toBe("Predator");
  });

  it("rate limits scans per account", async () => {
    let last = 0;
    for (let i = 0; i < 31; i++) last = (await post("/spyshield/scans", "pro", { platform: "ios", artifacts: {} })).status;
    expect(last).toBe(429);
  });
});

describe("enterprise", () => {
  it("forwards enterprise detections into SecOps", async () => {
    await post("/spyshield/scans", "biz", PREDATOR_SCAN);
    expect(secopsCalls).toHaveLength(1);
    expect(secopsCalls[0].url).toContain("/ingest/torq/dashboard-event");
    expect(secopsCalls[0].key).toBe("ingest-key");
    expect(secopsCalls[0].body.tenant_id).toBe("t-biz");
    expect(secopsCalls[0].body.source_systems).toEqual(["spyshield"]);
    expect(secopsCalls[0].body.title).toContain("Predator");
  });

  it("does not forward consumer scans or clean scans", async () => {
    await post("/spyshield/scans", "pro", PREDATOR_SCAN);
    await post("/spyshield/scans", "biz", { platform: "ios", device: { os_version: "18.6" }, artifacts: {} });
    expect(secopsCalls).toHaveLength(0);
  });

  it("enrolls a fleet device that scans with a code, signed webhook included", async () => {
    expect((await post("/spyshield/enrollments", "pro", { label: "x" })).status).toBe(403);
    expect((await post("/spyshield/enrollments", "biz", { label: "CFO iPhone", webhook_url: "http://insecure.example" })).status).toBe(400);
    const enr = await (await post("/spyshield/enrollments", "biz", { label: "CFO iPhone", webhook_url: "https://siem.example.com/hook" })).json();
    expect(enr.code).toMatch(/^ss_enr_/);
    expect(enr.webhook_secret).toMatch(/^ss_whs_/);

    const deliveries: { url: string; headers: Headers; body: string }[] = [];
    const realFetch = globalThis.fetch;
    globalThis.fetch = vi.fn(async (url: any, init: any) => {
      deliveries.push({ url: String(url), headers: new Headers(init.headers), body: init.body });
      return new Response("ok");
    }) as any;
    try {
      const res = await post("/spyshield/scans", null, PREDATOR_SCAN, { "x-spyshield-enrollment": enr.code });
      expect(res.status).toBe(200);
      expect((await res.json()).device.model).toBe("Pixel 7");
    } finally {
      globalThis.fetch = realFetch;
    }
    expect(secopsCalls).toHaveLength(1);
    expect(deliveries).toHaveLength(1);
    const d = deliveries[0];
    expect(d.url).toBe("https://siem.example.com/hook");
    expect(d.headers.get("x-spyshield-signature")).toBe(await signWebhook(enr.webhook_secret, d.headers.get("x-spyshield-timestamp")!, d.body));

    // The fleet scan shows up for the business, not for anyone else.
    const fleet = await (await req("/spyshield/scans", "biz")).json();
    expect(fleet[0].device.label).toBe("CFO iPhone");

    // Revoked codes stop working.
    expect((await req(`/spyshield/enrollments/${enr.id}`, "biz", { method: "DELETE" })).status).toBe(200);
    expect((await post("/spyshield/scans", null, PREDATOR_SCAN, { "x-spyshield-enrollment": enr.code })).status).toBe(401);
  });

  it("rejects unknown enrollment codes", async () => {
    expect((await post("/spyshield/scans", null, PREDATOR_SCAN, { "x-spyshield-enrollment": "ss_enr_nope" })).status).toBe(401);
  });
});

describe("God's Eye", () => {
  it("is for business and admin only", async () => {
    expect((await req("/spyshield/godseye", "pro")).status).toBe(403);
  });

  it("gives the admin a global, anonymous aggregate", async () => {
    await post("/spyshield/scans", "free", PEGASUS_SCAN, { "cf-connecting-ip": "1.1.1.1" });
    await post("/spyshield/scans", "biz", PREDATOR_SCAN);
    await post("/spyshield/scans", "pro", { platform: "ios", device: { os_version: "18.6" }, artifacts: {} });
    const g = await (await req("/spyshield/godseye", "admin")).json();
    expect(g.scope).toBe("global");
    expect(g.totals.scans).toBe(3);
    expect(g.totals.compromised).toBe(2);
    expect(g.families.map((f: any) => f.family).sort()).toEqual(["Pegasus", "Predator"]);
    expect(g.recent).toHaveLength(2);
    for (const r of g.recent) {
      expect(r).not.toHaveProperty("device");
      expect(r).not.toHaveProperty("subject");
    }
    expect(g.intel.indicators).toBeGreaterThan(10_000);
  });

  it("scopes a business to its own fleet, with device names", async () => {
    await post("/spyshield/scans", "free", PEGASUS_SCAN);
    await post("/spyshield/scans", "biz", PREDATOR_SCAN);
    const g = await (await req("/spyshield/godseye", "biz")).json();
    expect(g.scope).toBe("tenant");
    expect(g.totals.scans).toBe(1);
    expect(g.recent[0].device).toBe("Pixel 7");
  });
});

describe("retro-hunt", () => {
  it("alerts when a past scan matches indicators published after it", async () => {
    // A scan stored with a result from before Pegasus's indicators were known.
    const stale = { verdict: "clean" as const, score: 0, findings: [], summary: "", feeds_version: "old", indicators_checked: 0 };
    await saveScan(db.asD1(), {
      tenant_id: "t-free",
      subject: "api-key:free-key",
      submission: { platform: "ios", source: "sysdiagnose", device: {}, artifacts: { domains: ["smscentro.com"] } },
      result: stale,
      country: "GB",
      enrollment_id: null,
    });
    const report = await retrohunt(env);
    expect(report.new_hits).toHaveLength(1);
    expect(report.new_hits[0].verdict).toBe("compromised");
    const alerts = await (await req("/spyshield/alerts", "free")).json();
    expect(alerts).toHaveLength(1);
    expect(alerts[0].verdict).toBe("compromised");
    // Second pass: nothing new.
    expect((await retrohunt(env)).new_hits).toHaveLength(0);
  });

  it("is admin-only over HTTP", async () => {
    expect((await post("/spyshield/retrohunt", "biz", {})).status).toBe(403);
    expect((await post("/spyshield/feeds/refresh", "pro", {})).status).toBe(403);
  });
});

describe("account deletion", () => {
  it("deletes only the caller's own scans, alerts and counters", async () => {
    const { deleteSubjectData } = await import("../src/store");
    await post("/spyshield/scans", "free", PEGASUS_SCAN);
    await post("/spyshield/scans", "free", PEGASUS_SCAN);
    await post("/spyshield/scans", "free2", PEGASUS_SCAN);
    const out = await deleteSubjectData(db.asD1(), "api-key:free-key");
    expect(out.scans).toBe(2);
    expect(await (await req("/spyshield/scans", "free")).json()).toEqual([]);
    expect(await (await req("/spyshield/scans", "free2")).json()).toHaveLength(1);
  });

  it("only accepts a signed-in session, never an API key", async () => {
    expect((await post("/spyshield/account/delete", "free", {})).status).toBe(401);
  });
});

describe("CORS for the basyrix.com home page", () => {
  it("allows basyrix.com on public routes only, without credentials", async () => {
    const pre = await app.request("/spyshield/public/check-link", { method: "OPTIONS", headers: { origin: "https://basyrix.com", "access-control-request-method": "POST" } }, env);
    expect(pre.status).toBe(204);
    expect(pre.headers.get("access-control-allow-origin")).toBe("https://basyrix.com");
    expect(pre.headers.get("access-control-allow-credentials")).toBeNull();
    const res = await app.request("/spyshield/public/status", { headers: { origin: "https://www.basyrix.com" } }, env);
    expect(res.headers.get("access-control-allow-origin")).toBe("https://www.basyrix.com");
  });

  it("refuses other origins and never opens private routes", async () => {
    const evil = await app.request("/spyshield/public/check-link", { method: "OPTIONS", headers: { origin: "https://evil.example" } }, env);
    expect(evil.status).toBe(403);
    const res = await app.request("/spyshield/public/status", { headers: { origin: "https://evil.example" } }, env);
    expect(res.headers.get("access-control-allow-origin")).toBeNull();
    const priv = await app.request("/spyshield/me", { headers: { origin: "https://basyrix.com", "x-api-key": "free-key" } }, env);
    expect(priv.headers.get("access-control-allow-origin")).toBeNull();
  });
});

describe("OAuth tokens from the ChatGPT plugin", () => {
  const MCP = "https://spyshield.basyrix.com/mcp";

  /** A real user plus an OAuth access token row for them, as auth-api would mint. */
  async function oauthToken(roles: string[], audience = MCP) {
    const auth = env.AUTH_DB as unknown as FakeAuthD1;
    const user = await createUser(env.AUTH_DB, { tenant_id: `t-${roles[0]}`, email: `${roles[0]}-${Math.random()}@example.com`, password_hash: "x", roles });
    const token = `bxo_${crypto.randomUUID()}`;
    auth.oauthTokens.push({
      id: crypto.randomUUID(),
      access_hash: await hashApiKey(token),
      refresh_hash: crypto.randomUUID(),
      client_id: "bxc_chatgpt",
      user_id: user.id,
      scope: "spyshield",
      resource: audience,
      access_expires_at: new Date(Date.now() + 3600_000).toISOString(),
      refresh_expires_at: new Date(Date.now() + 86400_000).toISOString(),
      family_id: "fam",
      created_at: new Date().toISOString(),
      revoked_at: null,
    });
    return token;
  }
  const bearer = (token: string, path: string, init: RequestInit = {}) =>
    app.request(path, { ...init, headers: { "content-type": "application/json", authorization: `Bearer ${token}` } }, env);

  it("can run a scan and read history with the user's own plan", async () => {
    const token = await oauthToken(["spyshield_pro"]);
    expect((await (await bearer(token, "/spyshield/me")).json()).plan).toBe("pro");
    const scan = await (await bearer(token, "/spyshield/scans", { method: "POST", body: JSON.stringify(PREDATOR_SCAN) })).json();
    expect(scan.verdict).toBe("compromised");
    expect(scan.findings[0].family).toBe("Predator");
    expect((await bearer(token, "/spyshield/scans")).status).toBe(200);
    expect((await bearer(token, `/spyshield/scans/${scan.id}`)).status).toBe(200);
  });

  it("keeps a free user's plan gating", async () => {
    const token = await oauthToken(["spyshield"]);
    const scan = await (await bearer(token, "/spyshield/scans", { method: "POST", body: JSON.stringify(PREDATOR_SCAN) })).json();
    expect(scan.verdict).toBe("compromised");
    expect(scan.findings[0].locked).toBe(true);
  });

  it("can't reach fleet, God's Eye or admin routes, even for an admin or business account", async () => {
    for (const roles of [["customer"], ["admin"]]) {
      const token = await oauthToken(roles);
      for (const [method, path] of [
        ["GET", "/spyshield/enrollments"],
        ["POST", "/spyshield/enrollments"],
        ["GET", "/spyshield/godseye"],
        ["GET", "/spyshield/feeds"],
        ["POST", "/spyshield/feeds/refresh"],
        ["DELETE", "/spyshield/scans/x"],
        ["POST", "/spyshield/account/delete"],
      ]) {
        const res = await bearer(token, path, { method, ...(method === "POST" ? { body: "{}" } : {}) });
        expect(res.status, `${roles[0]} ${method} ${path}`).toBe(403);
      }
    }
  });

  it("refuses a token minted for some other resource", async () => {
    const token = await oauthToken(["spyshield_pro"], "https://elsewhere.example/mcp");
    expect((await bearer(token, "/spyshield/me")).status).toBe(401);
    // ...and doesn't let it buy Pro detail on the public link check either.
    const body = await (await bearer(token, "/spyshield/public/check-link", { method: "POST", body: JSON.stringify({ url: "https://02s.co/x" }) })).json();
    expect(body.findings[0].locked).toBe(true);
  });
});
