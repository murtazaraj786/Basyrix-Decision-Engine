import { beforeEach, describe, expect, it, vi } from "vitest";
import { app } from "../src/index";
import { createApiKey, hashApiKey } from "../../shared/auth";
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
  basic: { key: "basic-key", tenant: "t-basic", roles: ["shield_atlas"] },
  basic2: { key: "basic2-key", tenant: "t-basic2", roles: ["shield_atlas"] },
  ent: { key: "ent-key", tenant: "t-ent", roles: ["enterprise_customer"] },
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

  it("returns passive companion source review visibly on a free Android scan", async () => {
    const id = "com.samsung.android.testfixture";
    const result = await (await post("/spyshield/scans", "free", { platform: "android", source: "android_app", artifacts: { packages: [{ id, label: "Galaxy Watch5 Manager", installer: "com.samsung.android.app.watchmanager", launcher: false }] } })).json();
    expect(result.verdict).toBe("at_risk");
    expect(result.score).toBe(5);
    expect(result.locked_count).toBe(0);
    expect(result.findings[0]).toMatchObject({ id: "android.hygiene.unverified_install." + id, kind: "hygiene", severity: "low" });
  });

  it("validates input", async () => {
    expect((await post("/spyshield/scans", "free", { platform: "windows", artifacts: {} })).status).toBe(400);
  });

  it("isolates consumers from each other", async () => {
    const mine = await (await post("/spyshield/scans", "free", PEGASUS_SCAN)).json();
    expect((await req(`/spyshield/scans/${mine.id}`, "free2")).status).toBe(404);
    expect(await (await req("/spyshield/scans", "free2")).json()).toEqual([]);
    expect((await req(`/spyshield/scans/${mine.id}`, "free", { method: "DELETE" })).status).toBe(401);
    expect((await req(`/spyshield/scans/${mine.id}`, "free")).status).toBe(200);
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

describe("Atlas and Shield customers (shield_atlas)", () => {
  it("get the basic plan: scans and reports, with no business entitlements", async () => {
    const me = await (await req("/spyshield/me", "basic")).json();
    expect(me.plan).toBe("free");
    expect(me.entitlements).toMatchObject({ fleet: false, secops: false, godseye: false });
  });

  it("can scan and read their own reports", async () => {
    const scan = await (await post("/spyshield/scans", "basic", PEGASUS_SCAN)).json();
    expect(scan.verdict).toBe("compromised");
    expect(scan.findings[0].family).toBe("Pegasus");
    const list = await (await req("/spyshield/scans", "basic")).json();
    expect(list.scans?.length ?? list.length).toBe(1);
    expect((await req(`/spyshield/scans/${scan.id}`, "basic")).status).toBe(200);
  });

  it("see the basic plan's locked detail for other families, never a clean verdict", async () => {
    const scan = await (await post("/spyshield/scans", "basic", PREDATOR_SCAN)).json();
    expect(scan.verdict).toBe("compromised");
    expect(scan.findings[0].locked).toBe(true);
  });

  it("cannot enroll a fleet, list enrollments, or open God's Eye", async () => {
    expect((await post("/spyshield/enrollments", "basic", { label: "CFO iPhone" })).status).toBe(403);
    expect((await req("/spyshield/enrollments", "basic")).status).toBe(403);
    expect((await req("/spyshield/godseye", "basic")).status).toBe(403);
    expect((await req("/spyshield/godseye?scope=tenant", "basic")).status).toBe(403);
  });

  it("do not forward detections to SecOps", async () => {
    await post("/spyshield/scans", "basic", PEGASUS_SCAN);
    expect(secopsCalls).toHaveLength(0);
  });

  it("only see their own scans", async () => {
    const scan = await (await post("/spyshield/scans", "basic", PEGASUS_SCAN)).json();
    expect((await req(`/spyshield/scans/${scan.id}`, "basic2")).status).toBe(404);
  });
});

describe("enterprise_customer", () => {
  it("gets the enterprise plan with every business entitlement", async () => {
    const me = await (await req("/spyshield/me", "ent")).json();
    expect(me.plan).toBe("enterprise");
    expect(me.entitlements).toMatchObject({ fleet: true, secops: true, godseye: true });
  });

  it("can enroll a fleet and open God's Eye for its own tenant", async () => {
    expect((await post("/spyshield/enrollments", "ent", { label: "CFO iPhone" })).status).toBe(201);
    expect((await req("/spyshield/godseye?scope=tenant", "ent")).status).toBe(200);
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

describe("fleet delivery health", () => {
  const withFetch = async <T>(impl: (url: string, init: any) => Promise<Response>, fn: () => Promise<T>) => {
    const real = globalThis.fetch;
    globalThis.fetch = vi.fn(impl as any) as any;
    try { return await fn(); } finally { globalThis.fetch = real; }
  };
  const list = async () => (await (await req("/spyshield/enrollments", "biz")).json()) as any[];

  it("records each destination's outcome on a fleet detection, including failures", async () => {
    const enr = await (await post("/spyshield/enrollments", "biz", { label: "CFO iPhone", webhook_url: "https://siem.example.com/hook" })).json();
    env.SECOPS_PORTAL = { fetch: async () => new Response("{}", { status: 401 }) } as unknown as Fetcher;
    await withFetch(async () => new Response("boom", { status: 503 }), () => post("/spyshield/scans", null, PREDATOR_SCAN, { "x-spyshield-enrollment": enr.code }));
    const d = (await list())[0].delivery;
    expect(d.secops).toMatchObject({ ok: false, status: 401, detail: "SecOps rejected the ingest key", kind: "scan", fail_streak: 1, last_ok_at: null });
    expect(d.webhook).toMatchObject({ ok: false, status: 503, detail: "siem.example.com answered HTTP 503", fail_streak: 1 });

    // A second failure extends the streak; a success resets it and stamps last_ok_at.
    await withFetch(async () => new Response("boom", { status: 503 }), () => post("/spyshield/scans", null, PREDATOR_SCAN, { "x-spyshield-enrollment": enr.code }));
    expect((await list())[0].delivery.secops.fail_streak).toBe(2);
    env.SECOPS_PORTAL = { fetch: async () => new Response("{}", { status: 200 }) } as unknown as Fetcher;
    await withFetch(async () => new Response("ok"), () => post("/spyshield/scans", null, PREDATOR_SCAN, { "x-spyshield-enrollment": enr.code }));
    const after = (await list())[0].delivery;
    expect(after.secops).toMatchObject({ ok: true, fail_streak: 0, detail: "Delivered to SecOps" });
    expect(after.secops.last_ok_at).toBe(after.secops.at);
    expect(after.webhook).toMatchObject({ ok: true, fail_streak: 0 });
  });

  it("test checks the SecOps link without creating an alert and sends a signed test webhook", async () => {
    const enr = await (await post("/spyshield/enrollments", "biz", { label: "CEO iPad", webhook_url: "https://siem.example.com/hook" })).json();
    const hooks: { body: string; headers: Headers }[] = [];
    const res = await withFetch(async (_u, init) => { hooks.push({ body: init.body, headers: new Headers(init.headers) }); return new Response("ok"); },
      () => post(`/spyshield/enrollments/${enr.id}/test`, "biz", {}));
    expect(res.status).toBe(200);
    const r = await res.json();
    expect(r.secops).toMatchObject({ ok: true, detail: "SecOps accepted the link" });
    expect(r.webhook).toMatchObject({ ok: true, detail: "Delivered to siem.example.com" });
    expect(secopsCalls).toHaveLength(1);
    expect(secopsCalls[0].url).toContain("/ingest/torq/verify");
    expect(secopsCalls[0].key).toBe("ingest-key");
    expect(JSON.parse(hooks[0].body)).toMatchObject({ type: "spyshield.test", enrollment: { id: enr.id, label: "CEO iPad" } });
    expect(hooks[0].headers.get("x-spyshield-signature")).toBe(await signWebhook(enr.webhook_secret, hooks[0].headers.get("x-spyshield-timestamp")!, hooks[0].body));
    expect((await list())[0].delivery.secops.kind).toBe("test");
  });

  it("explains an unconfigured SecOps link instead of failing silently", async () => {
    const enr = await (await post("/spyshield/enrollments", "biz", { label: "CTO phone" })).json();
    delete (env as any).SECOPS_INGEST_KEY;
    const r = await (await post(`/spyshield/enrollments/${enr.id}/test`, "biz", {})).json();
    expect(r.secops).toMatchObject({ ok: false, status: null, detail: "SecOps forwarding is not configured on this Worker" });
    expect(r.webhook).toBeUndefined();
  });

  it("is tenant-scoped, enterprise-only, rate-limited and refuses enrollments with nowhere to send", async () => {
    const enr = await (await post("/spyshield/enrollments", "biz", { label: "CFO iPhone" })).json();
    expect((await post(`/spyshield/enrollments/${enr.id}/test`, "ent", {})).status).toBe(404);
    expect((await post(`/spyshield/enrollments/${enr.id}/test`, "pro", {})).status).toBe(403);
    expect((await post(`/spyshield/enrollments/enr_nope/test`, "biz", {})).status).toBe(404);
    const silent = await (await post("/spyshield/enrollments", "biz", { label: "Kiosk", forward_secops: false })).json();
    expect((await post(`/spyshield/enrollments/${silent.id}/test`, "biz", {})).status).toBe(400);
    for (let i = 0; i < 6; i++) expect((await post(`/spyshield/enrollments/${enr.id}/test`, "biz", {})).status).toBe(200);
    expect((await post(`/spyshield/enrollments/${enr.id}/test`, "biz", {})).status).toBe(429);
    await req(`/spyshield/enrollments/${enr.id}`, "biz", { method: "DELETE" });
    expect((await post(`/spyshield/enrollments/${enr.id}/test`, "biz", {})).status).toBe(404);
  });

  it("retro-hunt deliveries are recorded too", async () => {
    const enr = await (await post("/spyshield/enrollments", "biz", { label: "CFO iPhone", webhook_url: "https://siem.example.com/hook" })).json();
    // A fleet scan stored with a result from before Pegasus's indicators were known.
    const stale = { verdict: "clean" as const, score: 0, findings: [], summary: "", feeds_version: "old", indicators_checked: 0 };
    await saveScan(db.asD1(), {
      tenant_id: "t-biz",
      subject: `enrollment:${enr.id}`,
      submission: { platform: "ios", source: "sysdiagnose", device: {}, artifacts: { domains: ["smscentro.com"] } },
      result: stale,
      country: "GB",
      enrollment_id: enr.id,
    });
    const report = await retrohunt(env, 200, async () => new Response("nope", { status: 410 }));
    expect(report.new_hits).toHaveLength(1);
    const d = (await list())[0].delivery;
    expect(d.secops).toMatchObject({ ok: true, kind: "retrohunt" });
    expect(d.webhook).toMatchObject({ ok: false, status: 410, kind: "retrohunt", fail_streak: 1 });
    expect(secopsCalls.at(-1)!.body.event_id).toContain("-retro-");
  });
});
