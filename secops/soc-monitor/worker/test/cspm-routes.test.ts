import { afterEach, describe, expect, it, vi } from "vitest";
import { app } from "../src/index";
import { sqliteD1 } from "./sqlite-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../../../services/shared/auth";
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
});
