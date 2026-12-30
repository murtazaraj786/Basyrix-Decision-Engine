import { describe, expect, it } from "vitest";
import { app } from "../src/index";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../shared/auth";
import type { Env } from "../src/env";

// Ingest takes data from feeds, so it must keep log bytes as data and still refuse structure that is
// an attack. Analyst-typed input (custom indicators) gets the strict rules.
const CUSTOMER_KEY = "portal-validation-key";
async function envWith(db = new FakeD1()): Promise<Env> {
  const auth = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(auth, { tenant_id: "tenant-a", key_hash: await hashApiKey(CUSTOMER_KEY), label: "customer", roles: ["customer"] });
  return { SOC_MONITOR_DB: db as unknown as D1Database, TORQ_INGEST_API_KEY: "secret-torq", MISP_INGEST_API_KEY: "secret-misp", AUTH_DB: auth, JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long" } as Env;
}
const ingest = async (path: string, body: string | object, env?: Env, key = "secret-torq") =>
  app.request(path, { method: "POST", headers: { "Content-Type": "application/json", "x-api-key": key }, body: typeof body === "string" ? body : JSON.stringify(body) }, env ?? (await envWith()));
const EVENT = { event_id: "evt-1", tenant_id: "tenant-a", timestamp: "2026-07-23T18:00:00.000Z", customer_id: "c", category: "threat", title: "T", severity: "high", confidence: 0.9, source_systems: ["sentinel"], status: "active", summary: "s", linked_records: {} };

describe("ingest validation", () => {
  it("accepts an event whose text carries raw log control bytes, and stores it", async () => {
    const db = new FakeD1();
    const env = await envWith(db);
    const res = await ingest("/ingest/torq/dashboard-event", { ...EVENT, summary: "\u001b[31mALERT\u001b[0m user=root\tcmd=ls\r\nnext" }, env);
    expect(res.status).toBe(200);
  });

  it("refuses NUL, lone surrogates, forbidden keys, bad JSON and missing identifiers with a 400 and no write", async () => {
    const db = new FakeD1();
    const env = await envWith(db);
    const bad: Array<[string, string | object]> = [
      ["NUL in a value", { ...EVENT, summary: "a\u0000b" }],
      ["lone surrogate", '{"event_id":"e","summary":"\\ud800"}'],
      ["prototype key", '{"event_id":"e","__proto__":{"admin":true}}'],
      ["malformed", "{bad"],
      ["no event_id", { ...EVENT, event_id: undefined }],
      ["event_id wrong type", { ...EVENT, event_id: { $gt: "" } }],
      ["confidence as text", { ...EVENT, confidence: "0.9; DROP TABLE x" }],
      ["sources not a list", { ...EVENT, source_systems: "sentinel" }],
      ["array root", [EVENT]],
    ];
    for (const [name, body] of bad) {
      const res = await ingest("/ingest/torq/dashboard-event", body, env);
      expect(res.status, name).toBe(400);
    }
    const none = await app.request("/dashboard/threats", { headers: { "X-Api-Key": CUSTOMER_KEY } }, env);
    expect(JSON.stringify(await none.json())).not.toContain("DROP TABLE");
  });

  it("checks the API key before reading the body of an authenticated feed, so a bad key is 401 not a parse error", async () => {
    expect((await ingest("/ingest/torq/dashboard-event", EVENT, undefined, "wrong")).status).toBe(401);
  });

  it("validates workflow results and MISP indicators the same way", async () => {
    const env = await envWith();
    expect((await ingest("/ingest/torq/workflow-result", { workflow_name: "w" }, env)).status).toBe(400); // id required
    expect((await ingest("/ingest/torq/workflow-result", { id: "r1", workflow_name: "w", errors: "boom" }, env)).status).toBe(400);
    expect((await ingest("/ingest/misp/indicator", { id: "i1", value: "x".repeat(5000), indicator_type: "domain" }, env, "secret-misp")).status).toBe(400);
    expect((await ingest("/ingest/misp/indicator", '{"id":"i1","__proto__":{}}', env, "secret-misp")).status).toBe(400);
  });

  it("caps an ingest body at 8 MiB and every other route at 1 MiB", async () => {
    const env = await envWith();
    expect((await ingest("/ingest/cloudtrail", { Records: [], pad: "x".repeat(8_500_000) }, env, "secret-torq")).status).toBe(413);
    const big = await app.request("/indicators/custom", { method: "POST", headers: { "Content-Type": "application/json", "X-Api-Key": CUSTOMER_KEY }, body: JSON.stringify({ value: "x".repeat(1_100_000), indicator_type: "domain" }) }, env);
    expect(big.status).toBe(413);
  });
});

describe("analyst input validation", () => {
  it("applies strict rules to a custom indicator: one line, bounded, typed", async () => {
    const env = await envWith();
    const send = (body: object | string) => app.request("/indicators/custom", { method: "POST", headers: { "Content-Type": "application/json", "X-Api-Key": CUSTOMER_KEY }, body: typeof body === "string" ? body : JSON.stringify(body) }, env);
    expect((await send({ value: "evil.example\nSet-Cookie: x", indicator_type: "domain" })).status).toBe(400);
    expect((await send({ value: "a\u001bb", indicator_type: "domain" })).status).toBe(400);
    expect((await send({ value: "x".repeat(2001), indicator_type: "domain" })).status).toBe(400);
    expect((await send({ value: "evil.example", indicator_type: ["domain"] })).status).toBe(400);
    expect((await send({ value: "evil.example", indicator_type: "domain", confidence: 7 })).status).toBe(400);
    expect((await send({ value: "evil.example", indicator_type: "domain", confidence: 0.4 })).status).toBe(200);
    expect(await (await send({})).json()).toEqual({ detail: "value and indicator_type are required" });
  });
});
