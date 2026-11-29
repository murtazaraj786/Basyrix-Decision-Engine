import { afterEach, describe, expect, it, vi } from "vitest";
import { recordFeedSync } from "../src/store";
import { app } from "../src/index";
import { sqliteD1 } from "./sqlite-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../shared/auth";
import type { Env } from "../src/env";

afterEach(() => vi.unstubAllGlobals());
const auth = (key: string) => ({ "x-api-key": key, "content-type": "application/json" });
async function setup() {
  const db = sqliteD1();
  const authDb = new FakeAuthD1() as unknown as D1Database;
  for (const [tenant, key] of [["tenant-a", "key-a"], ["tenant-b", "key-b"]]) {
    await createApiKey(authDb, { tenant_id: tenant, key_hash: await hashApiKey(key), label: tenant, roles: ["customer"] });
  }
  const env = { SOC_MONITOR_DB: db, AUTH_DB: authDb, JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long" } as Env;
  vi.stubGlobal("fetch", vi.fn(async () => new Response("<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>")));
  return { db, env };
}

describe("CSPM routes with real SQLite", () => {
  it("encrypts credentials and isolates connections, results and summaries by tenant", async () => {
    const { db, env } = await setup();
    const created = await app.request("/cspm/connections", { method: "POST", headers: auth("key-a"), body: JSON.stringify({ provider: "aws", name: "Production", access_key_id: "AKIATEST", secret_access_key: "top-secret", regions: ["us-east-1"] }) }, env);
    expect(created.status).toBe(201);
    const connection = await created.json() as any;
    expect(connection.account_id).toBe("123456789012");
    expect(JSON.stringify(connection)).not.toContain("top-secret");
    const stored = db.raw.prepare("SELECT encrypted_credentials FROM cspm_connections WHERE id = ?").get(connection.id) as { encrypted_credentials: string };
    expect(stored.encrypted_credentials).not.toContain("top-secret");
    expect(stored.encrypted_credentials).toMatch(/^v1\./);

    const own = await app.request("/cspm/connections", { headers: auth("key-a") }, env);
    expect(await own.json()).toHaveLength(1);
    const other = await app.request("/cspm/connections", { headers: auth("key-b") }, env);
    expect(await other.json()).toEqual([]);
    expect((await app.request(`/cspm/connections/${connection.id}`, { headers: auth("key-b") }, env)).status).toBe(404);
    expect((await app.request(`/cspm/connections/${connection.id}/scan`, { method: "POST", headers: auth("key-b") }, env)).status).toBe(404);
    expect((await app.request(`/cspm/results?connection_id=${connection.id}`, { headers: auth("key-b") }, env)).status).toBe(404);
    expect((await app.request(`/cspm/connections/${connection.id}`, { method: "DELETE", headers: auth("key-b") }, env)).status).toBe(404);
    expect(await (await app.request("/cspm/summary", { headers: auth("key-b") }, env)).json()).toMatchObject({ passed: 0, failed: 0, evaluated: 0 });
  });

  it("rejects a caller supplied endpoint outside lab mode", async () => {
    const { env } = await setup();
    const response = await app.request("/cspm/connections", { method: "POST", headers: auth("key-a"), body: JSON.stringify({ provider: "aws", name: "Unsafe", access_key_id: "a", secret_access_key: "b", endpoint: "https://example.com" }) }, env);
    expect(response.status).toBe(400);
  });

  it("onboards GCP, Azure and OCI without returning their credentials", async () => {
    const { env } = await setup();
    env.CSPM_ALLOW_FLOCI_ENDPOINT = "1";
    vi.stubGlobal("fetch", vi.fn(async (req: Request) => {
      const url = new URL(req.url);
      if (url.port === "4588") return Response.json({ bindings: [] });
      if (url.port === "4577") return Response.json({ value: [] });
      if (url.port === "4599") return Response.json([]);
      return Response.json({}, { status: 404 });
    }));
    const cases = [
      { provider: "gcp", endpoint: "http://localhost:4588", service_account_json: JSON.stringify({ project_id: "lab-project", client_email: "lab@example.test", private_key: "private-gcp" }) },
      { provider: "azure", endpoint: "http://localhost:4577", tenant_id: "tenant", client_id: "client", client_secret: "private-azure", subscription_id: "sub" },
      { provider: "oci", endpoint: "http://localhost:4599", tenancy_ocid: "ocid1.tenancy.lab", user_ocid: "ocid1.user.lab", fingerprint: "aa:bb", private_key: "private-oci" },
    ];
    for (const entry of cases) {
      const res = await app.request("/cspm/connections", { method: "POST", headers: auth("key-a"), body: JSON.stringify({ name: entry.provider, ...entry }) }, env);
      expect(res.status, entry.provider).toBe(201);
      expect(JSON.stringify(await res.json())).not.toMatch(/private-(gcp|azure|oci)/);
    }
    const own = await (await app.request("/cspm/connections", { headers: auth("key-a") }, env)).json() as any[];
    expect(own.map((c) => c.provider).sort()).toEqual(["azure", "gcp", "oci"]);
    expect(await (await app.request("/cspm/connections", { headers: auth("key-b") }, env)).json()).toEqual([]);
  });
});

// Budget pauses preserve a separate operational status, even alongside a real feed failure.
describe("feed status with real SQLite", () => {
  it("distinguishes a spending pause from a feed error", async () => {
    const { db, env } = await setup();
    await recordFeedSync(db, "MalwareBazaar", 10, "MalwareBazaar fetch failed: HTTP 410");
    await recordFeedSync(db, "URLhaus", 100, "daily write budget reached; the rest syncs tomorrow");
    const read = async () => (await app.request("/integrations/feeds/status", { headers: auth("key-a") }, env)).json() as Promise<any>;
    expect(await read()).toMatchObject({ last_error: null, last_sync_upserts: 100, sync_note: expect.stringContaining("midnight UTC") });
    await recordFeedSync(db, "ThreatFox", 0, "upstream HTTP 503");
    expect(await read()).toMatchObject({ last_error: "upstream HTTP 503", sync_note: expect.any(String) });
    await recordFeedSync(db, "URLhaus", 250, null);
    expect(await read()).toMatchObject({ sync_note: null, last_sync_upserts: 250 });
  });
});
