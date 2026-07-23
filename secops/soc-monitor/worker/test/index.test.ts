import { describe, expect, it } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import type { Env } from "../src/env";

const TEST_ENV = (db: FakeD1, overrides: Partial<Env> = {}): Env =>
  ({ SOC_MONITOR_DB: db as unknown as D1Database, TORQ_INGEST_API_KEY: "secret-torq", MISP_INGEST_API_KEY: "secret-misp", ...overrides }) as Env;

describe("GET /health", () => {
  it("reports ok", async () => {
    const res = await app.request("/health", {}, TEST_ENV(new FakeD1()));
    expect(await res.json()).toEqual({ status: "ok", service: "soc-monitor" });
  });
});

describe("POST /ingest/torq/workflow-result", () => {
  const payload = {
    id: "wf-result-1",
    workflow_name: "test",
    source_event_id: null,
    status: "completed",
    started_at: "2026-07-23T18:00:00.000Z",
    completed_at: null,
    decisions: [],
    actions_taken: [],
    errors: [],
    ticket_id: null,
    dashboard_event_id: null,
  };

  it("rejects a missing/wrong API key", async () => {
    const res = await app.request(
      "/ingest/torq/workflow-result",
      { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) },
      TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(401);
  });

  it("accepts with the correct key and shows up on the dashboard", async () => {
    const db = new FakeD1();
    const env = TEST_ENV(db);
    const res = await app.request(
      "/ingest/torq/workflow-result",
      { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-torq" }, body: JSON.stringify(payload) },
      env
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ accepted: true, message: "created", id: "wf-result-1" });

    const dashboard = await app.request("/dashboard/workflows", {}, env);
    const results = await dashboard.json();
    expect(results).toHaveLength(1);
    expect(results[0].id).toBe("wf-result-1");
  });
});

describe("POST /ingest/torq/dashboard-event", () => {
  it("requires the API key and then appears on /dashboard/threats", async () => {
    const db = new FakeD1();
    const env = TEST_ENV(db);
    const event = {
      event_id: "evt-1",
      timestamp: "2026-07-23T18:00:00.000Z",
      customer_id: "customer-a",
      category: "threat",
      title: "Test",
      severity: "high",
      confidence: 0.9,
      source_systems: ["sentinel"],
      status: "active",
      summary: "test",
      linked_records: {},
    };
    const unauthorized = await app.request(
      "/ingest/torq/dashboard-event",
      { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(event) },
      env
    );
    expect(unauthorized.status).toBe(401);

    await app.request(
      "/ingest/torq/dashboard-event",
      { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-torq" }, body: JSON.stringify(event) },
      env
    );
    const threats = await (await app.request("/dashboard/threats", {}, env)).json();
    expect(threats).toHaveLength(1);
    expect(threats[0].event_id).toBe("evt-1");
  });
});

describe("POST /ingest/simulate and /ingest/misp/simulate", () => {
  it("need no auth and populate the dashboard/indicators", async () => {
    const db = new FakeD1();
    const env = TEST_ENV(db);
    await app.request("/ingest/simulate", { method: "POST" }, env);
    await app.request("/ingest/misp/simulate", { method: "POST" }, env);

    const threats = await (await app.request("/dashboard/threats", {}, env)).json();
    expect(threats).toHaveLength(1);
    const indicators = await (await app.request("/indicators", {}, env)).json();
    expect(indicators).toHaveLength(2);
  });
});

describe("POST /ingest/misp/indicator", () => {
  it("requires MISP_INGEST_API_KEY, not TORQ_INGEST_API_KEY", async () => {
    const db = new FakeD1();
    const env = TEST_ENV(db);
    const indicator = {
      id: "ind-1",
      value: "1.2.3.4",
      indicator_type: "ip-dst",
      threat_level: "medium",
      confidence: 0.8,
      source: "custom-feed",
      feed_source: null,
      region: null,
      first_seen: null,
      last_seen: null,
      ingested_at: null,
    };
    const wrongKey = await app.request(
      "/ingest/misp/indicator",
      { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-torq" }, body: JSON.stringify(indicator) },
      env
    );
    expect(wrongKey.status).toBe(401);

    const ok = await app.request(
      "/ingest/misp/indicator",
      { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-misp" }, body: JSON.stringify(indicator) },
      env
    );
    expect(ok.status).toBe(200);
  });
});

describe("stub routes ported as-is from the FastAPI backend", () => {
  it("findings, assets, cases are empty; customers has the one static row", async () => {
    const env = TEST_ENV(new FakeD1());
    expect(await (await app.request("/findings", {}, env)).json()).toEqual([]);
    expect(await (await app.request("/assets", {}, env)).json()).toEqual([]);
    expect(await (await app.request("/cases", {}, env)).json()).toEqual([]);
    expect(await (await app.request("/customers", {}, env)).json()).toEqual([{ id: "customer-a", name: "Customer A" }]);
  });

  it("action stubs return queued without doing anything real", async () => {
    const env = TEST_ENV(new FakeD1());
    for (const path of ["/actions/acknowledge", "/actions/escalate", "/actions/create-report"]) {
      const res = await app.request(path, { method: "POST" }, env);
      expect(await res.json()).toEqual({ status: "queued" });
    }
  });
});
