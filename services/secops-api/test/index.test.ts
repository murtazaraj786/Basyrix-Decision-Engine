import { describe, expect, it } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import type { Env } from "../src/env";

const TEST_ENV = (db: FakeD1): Env => ({ AUDIT_DB: db as unknown as D1Database }) as Env;

function inlineWorkflow(overrides: Record<string, unknown> = {}) {
  return {
    id: "wf-http-test",
    name: "HTTP test workflow",
    engine_origin: "secops",
    version: "0.1",
    trigger: { type: "manual" },
    nodes: [
      { id: "triage", type: "reason", depends_on: [], prompt: "assess", output_schema: { decision: "a|b" } },
      { id: "gate", type: "gate", depends_on: ["triage"], policy_ref: "test.policy" },
      {
        id: "act",
        type: "action",
        depends_on: ["gate"],
        requires_gate: "gate",
        connector: { mode: "native", target: "svc", operation: "op" },
      },
      { id: "log", type: "audit", depends_on: ["act"], log_fields: [] },
    ],
    ...overrides,
  };
}

describe("POST /runs — inline workflow (not workflow_id)", () => {
  it("accepts the same {workflow: {...fields}} shape that /workflows/compile accepts", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workflow: inlineWorkflow(),
          trigger_event: {},
          reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
        }),
      },
      TEST_ENV(db)
    );
    const body = await res.json();
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.workflow_id).toBe("wf-http-test");
  });

  it("rejects a malformed inline workflow with a CompileError, not a 500", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workflow: { id: "bad" } }),
      },
      TEST_ENV(db)
    );
    expect(res.status).toBe(422);
    const body = await res.json();
    expect(Array.isArray(body.detail.errors)).toBe(true);
  });
});
