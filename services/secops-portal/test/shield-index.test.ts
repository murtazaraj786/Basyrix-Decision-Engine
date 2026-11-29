import { expect, it } from "vitest";
import { app } from "../src/index";
import { sqliteD1 } from "./sqlite-d1";
import type { Env } from "../src/env";

it("indexes a forwarded Shield detection once, already linked to the tenant's situation", async () => {
  const db = sqliteD1();
  const env = { SOC_MONITOR_DB: db, TORQ_INGEST_API_KEY: "test-ingest" } as unknown as Env;
  const alert = {
    event_id: "shield-endpoint-e1", tenant_id: "tenant-a", customer_id: "tenant-a", timestamp: new Date().toISOString(),
    category: "threat", title: "Shield endpoint detection", severity: "medium", confidence: 0.6, status: "active",
    source_systems: ["shield-endpoint"], summary: "Review the device timeline",
    linked_records: { device_id: "workstation", shield_event_id: "e1", Computer: "ws.example.test",
      metadata: { rule_id: "registry_run_key_set", pid: 42, image: "setup.exe", extra: "omit" } },
  };
  const send = async (body: unknown) => {
    const response = await app.request("/ingest/torq/dashboard-event", {
      method: "POST", headers: { "x-api-key": "test-ingest", "content-type": "application/json" }, body: JSON.stringify(body),
    }, env);
    expect(response.status).toBe(200);
    return await response.json() as { situation_id: string };
  };
  const first = await send(alert);
  await send(alert);
  await send({ ...alert, event_id: "shield-endpoint-e2", linked_records: {
    device_id: "browser", shield_event_id: "e2", metadata: { app: "chatgpt", action: "warn" },
  } });
  await send({ ...alert, event_id: "siem-existing", source_systems: ["defender"] });
  const rows = db.raw.prepare("SELECT * FROM siem_logs").all();
  expect(rows).toHaveLength(1);
  expect(rows[0]).toMatchObject({ tenant_id: "tenant-a", source: "shield-endpoint", alert: 1,
    situation_id: first.situation_id, delivered_ms: expect.any(Number), time_ms: Date.parse(alert.timestamp),
    title: "registry_run_key_set", computer: "ws.example.test", message: "setup.exe" });
  expect(JSON.parse(String(rows[0].data_json))).toEqual({ device_id: "workstation", shield_event_id: "e1",
    rule_id: "registry_run_key_set", pid: 42, image: "setup.exe" });
});
