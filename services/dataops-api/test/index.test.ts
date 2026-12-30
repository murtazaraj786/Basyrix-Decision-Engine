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

describe("supported Workers AI default", () => {
  const ACTIVE_MODEL = "@cf/ibm-granite/granite-4.0-h-micro";

  it("reports the active default in both reasoner routes and preserves explicit overrides", async () => {
    const env = TEST_ENV(new FakeD1());
    const list = await app.request("/reasoners", {}, env);
    expect(list.status).toBe(200);
    const reasoners = await list.json() as Array<{ model: string; provider: string }>;
    expect(reasoners.length).toBeGreaterThan(0);
    expect(reasoners.every((item) => item.model === ACTIVE_MODEL && item.provider === "workers_ai")).toBe(true);
    const single = await app.request("/reasoners/test.policy", {}, env);
    expect(single.status).toBe(200);
    expect(await single.json()).toMatchObject({ model: ACTIVE_MODEL, provider: "workers_ai" });
    const override = await app.request("/reasoners/test.policy", {}, {
      ...env, BASYRIX_LLM_PROVIDER: "self_hosted", BASYRIX_LLM_MODEL: "explicit-model",
    });
    expect(override.status).toBe(200);
    expect(await override.json()).toMatchObject({ model: "explicit-model", provider: "self_hosted" });
  });

  it.each(["legacy", "openai"])("calls the documented model with the %s response envelope (mock AI only)", async (envelope) => {
    const calls: Array<{ model: string; options: unknown }> = [];
    const env = {
      ...TEST_ENV(new FakeD1()),
      BASYRIX_REASONER_MODE: "live",
      AI: {
        async run(model: string, options: unknown) {
          calls.push({ model, options });
          const content = JSON.stringify({ decision: "a", confidence: 0.9, rationale: "synthetic evidence" });
          return envelope === "legacy" ? { response: content } : { choices: [{ message: { content } }] };
        },
      },
    } as unknown as Env;
    const res = await app.request("/runs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workflow: inlineWorkflow(), trigger_event: {} }),
    }, env);
    const body = await res.json();
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({
      model: ACTIVE_MODEL,
      options: { messages: [{ role: "system" }, { role: "user" }], max_tokens: 2048, temperature: 0 },
    });
    expect(body.nodes.triage.output.reasoner).toMatchObject({ model: ACTIVE_MODEL, provider: "workers_ai", mode: "live" });
    expect(body.nodes.act.status).toBe("not_authorized");
  });

  it("rejects an unavailable explicit model without silently making a decision", async () => {
    const env = {
      ...TEST_ENV(new FakeD1()),
      BASYRIX_REASONER_MODE: "live",
      BASYRIX_LLM_MODEL: "unavailable-explicit-model",
      AI: { async run() { throw new Error("HTTP 410 Gone"); } },
    } as unknown as Env;
    const res = await app.request("/runs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workflow: inlineWorkflow(), trigger_event: {} }),
    }, env);
    expect(res.status).toBe(422);
    expect(await res.json()).toMatchObject({ detail: expect.stringContaining("HTTP 410 Gone") });
  });
});
