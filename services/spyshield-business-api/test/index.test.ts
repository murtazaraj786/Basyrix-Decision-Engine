import { beforeEach, describe, expect, it } from "vitest";
import { app } from "../src/index";
import { createApiKey, hashApiKey } from "../../shared/auth";
import { resetIndexCache } from "../../spyshield-api/src/iocs";
import { resetSchemaCache } from "../../spyshield-api/src/store";
import type { Env } from "../../spyshield-api/src/env";
import { FakeAuthD1 } from "../../spyshield-api/test/fake-auth-d1";
import { SqliteD1 } from "../../spyshield-api/test/sqlite-d1";

const KEYS = {
  basic: { key: "basic-key", tenant: "t-basic", roles: ["shield_atlas"] },
  pro: { key: "pro-key", tenant: "t-pro", roles: ["spyshield_pro"] },
  ent: { key: "ent-key", tenant: "t-ent", roles: ["enterprise_customer"] },
  other: { key: "other-key", tenant: "t-other", roles: ["enterprise_customer"] },
  admin: { key: "admin-key", tenant: "t-admin", roles: ["admin"] },
};
type Who = keyof typeof KEYS;

let env: Env;
let secopsCalls: unknown[];

beforeEach(async () => {
  resetIndexCache();
  resetSchemaCache();
  const auth = new FakeAuthD1() as unknown as D1Database;
  for (const k of Object.values(KEYS)) await createApiKey(auth, { tenant_id: k.tenant, key_hash: await hashApiKey(k.key), label: k.key, roles: k.roles });
  secopsCalls = [];
  env = {
    SPYSHIELD_DB: new SqliteD1().asD1(),
    AUTH_DB: auth,
    JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long",
    SECOPS_INGEST_KEY: "ingest-key",
    SECOPS_PORTAL: {
      fetch: async (_url: string, init: RequestInit) => {
        secopsCalls.push(JSON.parse(String(init.body)));
        return new Response("{}", { status: 200 });
      },
    } as unknown as Fetcher,
  } as Env;
});

const req = (path: string, who: Who | null, init: RequestInit = {}) =>
  app.request(path, { ...init, headers: { "content-type": "application/json", ...(who ? { "x-api-key": KEYS[who].key } : {}), ...(init.headers ?? {}) } }, env);
const post = (path: string, who: Who | null, body: unknown, headers: Record<string, string> = {}) =>
  req(path, who, { method: "POST", body: JSON.stringify(body), headers });

const PREDATOR_SCAN = { platform: "android", source: "android_app", device: { model: "Pixel 7" }, artifacts: { file_paths: ["/data/local/tmp/wd/pred.so"] } };

describe("spyshield-business-api", () => {
  it("answers health as itself", async () => {
    expect(await (await req("/spyshield/health", null)).json()).toEqual({ service: "spyshield-business-api", status: "ok" });
  });

  it("keeps anonymous callers and consumer plans out of every business route", async () => {
    expect((await req("/spyshield/enrollments", null)).status).toBe(401);
    for (const who of ["basic", "pro"] as const) {
      expect((await req("/spyshield/enrollments", who)).status).toBe(403);
      expect((await post("/spyshield/enrollments", who, { label: "x" })).status).toBe(403);
      expect((await req("/spyshield/godseye", who)).status).toBe(403);
    }
  });

  it("does not serve the consumer routes", async () => {
    for (const path of ["/spyshield/family/circles", "/spyshield/scans", "/spyshield/me", "/spyshield/public/status"]) {
      const res = await req(path, "ent");
      expect(res.status, path).toBe(404);
    }
  });

  it("enrolls a device, takes its scan by code, forwards to SecOps, and isolates tenants", async () => {
    expect((await post("/spyshield/enrollments", "ent", { label: "x", webhook_url: "http://insecure.example" })).status).toBe(400);
    const enr = await (await post("/spyshield/enrollments", "ent", { label: "CFO iPhone" })).json();
    expect(enr.code).toMatch(/^ss_enr_/);

    const scan = await post("/spyshield/scans", null, PREDATOR_SCAN, { "x-spyshield-enrollment": enr.code });
    expect(scan.status).toBe(200);
    expect((await scan.json()).device.model).toBe("Pixel 7");
    expect(secopsCalls).toHaveLength(1);

    expect((await post("/spyshield/scans", null, PREDATOR_SCAN, { "x-spyshield-enrollment": "ss_enr_nope" })).status).toBe(401);
    expect((await (await req("/spyshield/enrollments", "ent")).json()).length).toBe(1);
    expect((await (await req("/spyshield/enrollments", "other")).json()).length).toBe(0);
    expect((await req(`/spyshield/enrollments/${enr.id}`, "other", { method: "DELETE" })).status).toBe(404);

    const g = await (await req("/spyshield/godseye?scope=tenant", "ent")).json();
    expect(g).toBeTruthy();
    expect((await req(`/spyshield/enrollments/${enr.id}`, "ent", { method: "DELETE" })).status).toBe(200);
    expect((await post("/spyshield/scans", null, PREDATOR_SCAN, { "x-spyshield-enrollment": enr.code })).status).toBe(401);
  });

  it("serves the delivery test and shows the result in the enrollment list", async () => {
    const enr = await (await post("/spyshield/enrollments", "ent", { label: "CFO iPhone" })).json();
    const r = await (await post(`/spyshield/enrollments/${enr.id}/test`, "ent", {})).json();
    expect(r.secops).toMatchObject({ ok: true, detail: "SecOps accepted the link" });
    expect(secopsCalls).toHaveLength(1);
    expect((await post(`/spyshield/enrollments/${enr.id}/test`, "other", {})).status).toBe(404);
    const list = await (await req("/spyshield/enrollments", "ent")).json();
    expect(list[0].delivery.secops).toMatchObject({ ok: true, kind: "test", fail_streak: 0 });
  });
});
