import { describe, expect, it } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../shared/auth";
import type { Env } from "../src/env";

const CUSTOMER_KEY = "tenant-a-key";
const AUTH = { "X-Api-Key": CUSTOMER_KEY };
const JSON_AUTH = { "Content-Type": "application/json", "X-Api-Key": CUSTOMER_KEY };

async function seedAuthDb(): Promise<D1Database> {
  const db = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(db, { tenant_id: "tenant-a", key_hash: await hashApiKey(CUSTOMER_KEY), label: "customer", roles: ["customer"] });
  return db;
}

const TEST_ENV = async (db: FakeD1): Promise<Env> =>
  ({ AUTOMATIONS_DB: db as unknown as D1Database, AUTH_DB: await seedAuthDb(), JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long" }) as Env;

describe("GET /health", () => {
  it("reports ok", async () => {
    const res = await app.request("/health", { headers: AUTH }, await TEST_ENV(new FakeD1()));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.service).toBe("automations-api");
  });
});

describe("POST /automations", () => {
  it("saves a workflow and returns it", async () => {
    const res = await app.request(
      "/automations",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ name: "SOC Alert Triage", workflow: { steps: [] } }) },
      await TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.id).toBeDefined();
    expect(body.name).toBe("SOC Alert Triage");
  });

  it("rejects a request missing a name", async () => {
    const res = await app.request(
      "/automations",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ workflow: {} }) },
      await TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("rejects a request missing a workflow", async () => {
    const res = await app.request(
      "/automations",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ name: "x" }) },
      await TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });
});

describe("GET /automations", () => {
  it("lists saved workflows", async () => {
    const db = new FakeD1();
    await app.request("/automations", { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ name: "A", workflow: {} }) }, await TEST_ENV(db));
    const res = await app.request("/automations", { headers: AUTH }, await TEST_ENV(db));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body).toHaveLength(1);
    expect(body[0].name).toBe("A");
  });
});

describe("GET/PUT/DELETE /automations/:id", () => {
  it("retrieves, updates, then deletes a saved workflow", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/automations",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ name: "A", workflow: { steps: [] } }) },
      await TEST_ENV(db)
    );
    const saved = await createRes.json();

    const getRes = await app.request(`/automations/${saved.id}`, { headers: AUTH }, await TEST_ENV(db));
    expect(getRes.status).toBe(200);

    const putRes = await app.request(
      `/automations/${saved.id}`,
      { method: "PUT", headers: JSON_AUTH, body: JSON.stringify({ name: "B" }) },
      await TEST_ENV(db)
    );
    expect(putRes.status).toBe(200);
    expect((await putRes.json()).name).toBe("B");

    const delRes = await app.request(`/automations/${saved.id}`, { method: "DELETE", headers: AUTH }, await TEST_ENV(db));
    expect(delRes.status).toBe(200);

    const afterDelete = await app.request(`/automations/${saved.id}`, { headers: AUTH }, await TEST_ENV(db));
    expect(afterDelete.status).toBe(404);
  });

  it("404s for an unknown id on GET/PUT/DELETE", async () => {
    const db = new FakeD1();
    expect((await app.request("/automations/nope", { headers: AUTH }, await TEST_ENV(db))).status).toBe(404);
    expect(
      (await app.request("/automations/nope", { method: "PUT", headers: JSON_AUTH, body: "{}" }, await TEST_ENV(db))).status
    ).toBe(404);
    expect((await app.request("/automations/nope", { method: "DELETE", headers: AUTH }, await TEST_ENV(db))).status).toBe(404);
  });
});

describe("run history", () => {
  it("logs a run and lists it back", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/automations",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ name: "A", workflow: {} }) },
      await TEST_ENV(db)
    );
    const saved = await createRes.json();

    const runRes = await app.request(
      `/automations/${saved.id}/runs`,
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ halted: false, summary: "3/3 steps ok" }) },
      await TEST_ENV(db)
    );
    expect(runRes.status).toBe(200);

    const listRes = await app.request(`/automations/${saved.id}/runs`, { headers: AUTH }, await TEST_ENV(db));
    expect(listRes.status).toBe(200);
    const runs = await listRes.json();
    expect(runs).toHaveLength(1);
    expect(runs[0].summary).toBe("3/3 steps ok");
  });

  it("rejects a run missing a summary", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/automations",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ name: "A", workflow: {} }) },
      await TEST_ENV(db)
    );
    const saved = await createRes.json();
    const res = await app.request(
      `/automations/${saved.id}/runs`,
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ halted: false }) },
      await TEST_ENV(db)
    );
    expect(res.status).toBe(400);
  });

  it("404s logging a run against an unknown workflow", async () => {
    const res = await app.request(
      "/automations/nope/runs",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ halted: false, summary: "x" }) },
      await TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(404);
  });

  it("404s listing runs for an unknown workflow", async () => {
    const res = await app.request("/automations/nope/runs", { headers: AUTH }, await TEST_ENV(new FakeD1()));
    expect(res.status).toBe(404);
  });
});
