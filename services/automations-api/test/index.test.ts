import { describe, expect, it } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import type { Env } from "../src/env";

const TEST_ENV = (db: FakeD1): Env => ({ AUTOMATIONS_DB: db as unknown as D1Database }) as Env;

describe("GET /health", () => {
  it("reports ok", async () => {
    const res = await app.request("/health", {}, TEST_ENV(new FakeD1()));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.service).toBe("automations-api");
  });
});

describe("POST /automations", () => {
  it("saves a workflow and returns it", async () => {
    const res = await app.request(
      "/automations",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "SOC Alert Triage", workflow: { steps: [] } }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.id).toBeDefined();
    expect(body.name).toBe("SOC Alert Triage");
  });

  it("rejects a request missing a name", async () => {
    const res = await app.request(
      "/automations",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ workflow: {} }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });

  it("rejects a request missing a workflow", async () => {
    const res = await app.request(
      "/automations",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "x" }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(400);
  });
});

describe("GET /automations", () => {
  it("lists saved workflows", async () => {
    const db = new FakeD1();
    await app.request("/automations", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "A", workflow: {} }) }, TEST_ENV(db));
    const res = await app.request("/automations", {}, TEST_ENV(db));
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
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "A", workflow: { steps: [] } }) },
      TEST_ENV(db)
    );
    const saved = await createRes.json();

    const getRes = await app.request(`/automations/${saved.id}`, {}, TEST_ENV(db));
    expect(getRes.status).toBe(200);

    const putRes = await app.request(
      `/automations/${saved.id}`,
      { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "B" }) },
      TEST_ENV(db)
    );
    expect(putRes.status).toBe(200);
    expect((await putRes.json()).name).toBe("B");

    const delRes = await app.request(`/automations/${saved.id}`, { method: "DELETE" }, TEST_ENV(db));
    expect(delRes.status).toBe(200);

    const afterDelete = await app.request(`/automations/${saved.id}`, {}, TEST_ENV(db));
    expect(afterDelete.status).toBe(404);
  });

  it("404s for an unknown id on GET/PUT/DELETE", async () => {
    const db = new FakeD1();
    expect((await app.request("/automations/nope", {}, TEST_ENV(db))).status).toBe(404);
    expect(
      (await app.request("/automations/nope", { method: "PUT", headers: { "Content-Type": "application/json" }, body: "{}" }, TEST_ENV(db))).status
    ).toBe(404);
    expect((await app.request("/automations/nope", { method: "DELETE" }, TEST_ENV(db))).status).toBe(404);
  });
});

describe("run history", () => {
  it("logs a run and lists it back", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/automations",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "A", workflow: {} }) },
      TEST_ENV(db)
    );
    const saved = await createRes.json();

    const runRes = await app.request(
      `/automations/${saved.id}/runs`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ halted: false, summary: "3/3 steps ok" }) },
      TEST_ENV(db)
    );
    expect(runRes.status).toBe(200);

    const listRes = await app.request(`/automations/${saved.id}/runs`, {}, TEST_ENV(db));
    expect(listRes.status).toBe(200);
    const runs = await listRes.json();
    expect(runs).toHaveLength(1);
    expect(runs[0].summary).toBe("3/3 steps ok");
  });

  it("rejects a run missing a summary", async () => {
    const db = new FakeD1();
    const createRes = await app.request(
      "/automations",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "A", workflow: {} }) },
      TEST_ENV(db)
    );
    const saved = await createRes.json();
    const res = await app.request(
      `/automations/${saved.id}/runs`,
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ halted: false }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(400);
  });

  it("404s logging a run against an unknown workflow", async () => {
    const res = await app.request(
      "/automations/nope/runs",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ halted: false, summary: "x" }) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(404);
  });

  it("404s listing runs for an unknown workflow", async () => {
    const res = await app.request("/automations/nope/runs", {}, TEST_ENV(new FakeD1()));
    expect(res.status).toBe(404);
  });
});
