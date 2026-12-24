import { describe, expect, it, vi } from "vitest";
import {
  CompileError,
  compileWorkflow,
  controlStatus,
  evaluatePolicy,
  executeRun,
  listAudit,
  writeAudit,
  type Control,
  type Policy,
  type WorkflowDocument,
} from "../src/engine";
import type { Env } from "../src/env";
import { FakeD1 } from "./fake-d1";

function validDoc(overrides: Partial<WorkflowDocument["workflow"]> = {}): WorkflowDocument {
  return {
    workflow: {
      id: "wf-test",
      name: "Test workflow",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event" },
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
        { id: "log", type: "audit", depends_on: ["act"], log_fields: ["triage.decision"] },
      ],
      ...overrides,
    },
  } as WorkflowDocument;
}

const TEST_POLICY: Policy = {
  id: "test.policy",
  version: "1.0",
  description: "test",
  applies_to: ["secops"],
  severity: "high",
  conditions: [
    { field: "triage.decision", operator: "equals", value: "compromise" },
    { field: "triage.confidence", operator: "gte", value: 0.75 },
  ],
  effect: "allow",
  owner: "test",
  review_cycle: "quarterly",
};

describe("compileWorkflow", () => {
  it("compiles a well-formed workflow", () => {
    const compiled = compileWorkflow(validDoc());
    expect(compiled.id).toBe("wf-test");
    expect(compiled.nodes).toHaveLength(4);
  });

  it("rejects an action with no requires_gate", () => {
    const doc = validDoc();
    delete (doc.workflow.nodes[2] as any).requires_gate;
    expect(() => compileWorkflow(doc)).toThrow(CompileError);
    try {
      compileWorkflow(doc);
    } catch (e) {
      expect((e as CompileError).errors.join(" ")).toContain("no requires_gate");
    }
  });

  it("rejects an action whose requires_gate is not in its dependency chain", () => {
    const doc = validDoc();
    doc.workflow.nodes.push({
      id: "stray_gate",
      type: "gate",
      depends_on: [],
      policy_ref: "test.policy",
    } as any);
    (doc.workflow.nodes[2] as any).requires_gate = "stray_gate";
    expect(() => compileWorkflow(doc)).toThrow(/not in its dependency chain/);
  });

  it("rejects a workflow with no audit node", () => {
    const doc = validDoc();
    doc.workflow.nodes = doc.workflow.nodes.filter((n) => n.type !== "audit") as any;
    (doc.workflow.nodes[1] as any).depends_on = ["triage"];
    expect(() => compileWorkflow(doc)).toThrow(/no audit node/);
  });

  it("rejects a non-audit terminal node", () => {
    const doc = validDoc();
    doc.workflow.nodes.push({ id: "orphan_action", type: "action", depends_on: [], requires_gate: "gate", connector: { mode: "native", target: "svc", operation: "op" } } as any);
    expect(() => compileWorkflow(doc)).toThrow(/terminal node 'orphan_action'/);
  });

  it("rejects rationale_required set to false on a reason node", () => {
    const doc = validDoc();
    (doc.workflow.nodes[0] as any).rationale_required = false;
    expect(() => compileWorkflow(doc)).toThrow(/not configurable/);
  });

  it("rejects a non-thin_proxy credential_mode on an action connector", () => {
    const doc = validDoc();
    (doc.workflow.nodes[2] as any).connector.credential_mode = "direct";
    expect(() => compileWorkflow(doc)).toThrow(/fixed to thin_proxy/);
  });

  it("rejects a dependency cycle", () => {
    const doc = validDoc();
    (doc.workflow.nodes[0] as any).depends_on = ["log"];
    expect(() => compileWorkflow(doc)).toThrow(/dependency cycle/);
  });

  it("rejects an unknown engine_origin", () => {
    const doc = validDoc({ engine_origin: "not_an_engine" as any });
    expect(() => compileWorkflow(doc)).toThrow(/engine_origin/);
  });
});

function loopDoc(overrides: Partial<WorkflowDocument["workflow"]> = {}): WorkflowDocument {
  return {
    workflow: {
      id: "wf-loop-test",
      name: "Loop test workflow",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event" },
      nodes: [
        { id: "triage", type: "reason", depends_on: [], prompt: "assess", output_schema: { decision: "a|b" } },
        { id: "gate", type: "gate", depends_on: ["triage"], policy_ref: "test.policy" },
        {
          id: "isolate_each",
          type: "loop",
          depends_on: ["gate"],
          over: "trigger.targets",
          body: ["isolate_action"],
        },
        {
          id: "isolate_action",
          type: "action",
          depends_on: ["isolate_each"],
          requires_gate: "gate",
          connector: { mode: "native", target: "svc", operation: "isolate" },
        },
        { id: "log", type: "audit", depends_on: ["isolate_each"], log_fields: ["triage.decision"] },
      ],
      ...overrides,
    },
  } as WorkflowDocument;
}

describe("compileWorkflow — loop node", () => {
  it("compiles a well-formed loop node", () => {
    const compiled = compileWorkflow(loopDoc());
    expect(compiled.nodes.find((n) => n.id === "isolate_each")?.type).toBe("loop");
  });

  it("rejects a loop with no 'over'", () => {
    const doc = loopDoc();
    delete (doc.workflow.nodes[2] as any).over;
    expect(() => compileWorkflow(doc)).toThrow(/over.*required|required.*over/i);
  });

  it("rejects a loop with an empty body", () => {
    const doc = loopDoc();
    (doc.workflow.nodes[2] as any).body = [];
    expect(() => compileWorkflow(doc)).toThrow(/body/i);
  });

  it("rejects a loop whose body references an unknown node id", () => {
    const doc = loopDoc();
    (doc.workflow.nodes[2] as any).body = ["does_not_exist"];
    expect(() => compileWorkflow(doc)).toThrow(/does_not_exist/);
  });

  it("rejects a loop body node that is not type 'reason' or 'action'", () => {
    const doc = loopDoc();
    (doc.workflow.nodes[2] as any).body = ["gate"];
    expect(() => compileWorkflow(doc)).toThrow(/loop body/i);
  });

  it("does not require loop body nodes to independently terminate in audit", () => {
    // isolate_action (a body node) has nothing depending on it directly other than
    // via the loop's iteration semantics -- it should NOT trip the
    // "terminal node must be audit" rule.
    expect(() => compileWorkflow(loopDoc())).not.toThrow();
  });
});

describe("compileWorkflow — stages", () => {
  function stagedDoc(): WorkflowDocument {
    const doc = loopDoc();
    (doc.workflow as any).stages = [
      { id: "triage_stage", name: "Triage" },
      { id: "response_stage", name: "Response" },
    ];
    (doc.workflow.nodes[0] as any).stage = "triage_stage"; // triage
    (doc.workflow.nodes[1] as any).stage = "triage_stage"; // gate
    (doc.workflow.nodes[2] as any).stage = "response_stage"; // isolate_each (loop)
    (doc.workflow.nodes[3] as any).stage = "response_stage"; // isolate_action
    (doc.workflow.nodes[4] as any).stage = "response_stage"; // log
    return doc;
  }

  it("compiles a workflow with declared stages in order", () => {
    expect(() => compileWorkflow(stagedDoc())).not.toThrow();
  });

  it("rejects a node whose stage is not declared in workflow.stages", () => {
    const doc = stagedDoc();
    (doc.workflow.nodes[0] as any).stage = "no_such_stage";
    expect(() => compileWorkflow(doc)).toThrow(/no_such_stage/);
  });

  it("rejects a node depending on a node in a later stage", () => {
    const doc = stagedDoc();
    // A new triage_stage node that reaches forward into response_stage -- backwards,
    // without introducing a dependency cycle.
    doc.workflow.nodes.push({
      id: "premature",
      type: "reason",
      depends_on: ["isolate_action"],
      stage: "triage_stage",
      prompt: "assess early",
      output_schema: { decision: "a|b" },
    } as any);
    (doc.workflow.nodes[4] as any).depends_on = ["isolate_each", "premature"]; // keep log's terminal-node coverage
    expect(() => compileWorkflow(doc)).toThrow(/later stage/);
  });
});

describe("evaluatePolicy", () => {
  const policies = { "test.policy": TEST_POLICY };

  it("allows when every condition is met", () => {
    const decision = evaluatePolicy(policies, "test.policy", { triage: { decision: "compromise", confidence: 0.9 } });
    expect(decision.result).toBe("allow");
    expect(decision.fail_closed).toBe(false);
  });

  it("denies when a condition is not met", () => {
    const decision = evaluatePolicy(policies, "test.policy", { triage: { decision: "benign", confidence: 0.9 } });
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(false);
  });

  it("fails closed (denies) when a referenced field is missing from context", () => {
    const decision = evaluatePolicy(policies, "test.policy", { triage: { decision: "compromise" } });
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(true);
    expect(decision.reason).toMatch(/fail-closed/);
  });

  it("fails closed when a policy_ref does not resolve", () => {
    const decision = evaluatePolicy(policies, "no.such.policy", {});
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(true);
  });

  it("fails closed when a numeric operator is compared against a non-numeric value", () => {
    const decision = evaluatePolicy(policies, "test.policy", { triage: { decision: "compromise", confidence: "high" } });
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(true);
  });
});

describe("audit + controlStatus (fake D1)", () => {
  function makeControl(windowMinutes: number): Control {
    return {
      id: "test.control",
      framework: "TEST",
      title: "Test control",
      description: "test",
      mapped_policies: ["test.policy"],
      evidence_source: { node_type: "audit", log_fields: [] },
      evaluation: "continuous",
      drift_detection: { evaluation_window_minutes: windowMinutes, on_drift: { channel: "test", severity: "high" } },
    };
  }

  it("reports a gap when no evidence has ever been written", async () => {
    const db = new FakeD1();
    const status = await controlStatus(db as unknown as D1Database, makeControl(60));
    expect(status.status).toBe("gap");
    expect(status.last_evidence_at).toBeNull();
  });

  it("reports compliant when evidence is within the evaluation window", async () => {
    const db = new FakeD1();
    const now = new Date("2026-07-11T12:00:00Z");
    await writeAudit(db as unknown as D1Database, {
      workflow_id: "wf-test",
      policy_id: "test.policy",
      policy_version: "1.0",
      result: "allow",
      log_fields: {},
    });
    db.rows[0].ts = new Date(now.getTime() - 10 * 60_000).toISOString();
    const status = await controlStatus(db as unknown as D1Database, makeControl(60), now);
    expect(status.status).toBe("compliant");
  });

  it("reports drift when the newest evidence is older than the evaluation window", async () => {
    const db = new FakeD1();
    const now = new Date("2026-07-11T12:00:00Z");
    await writeAudit(db as unknown as D1Database, {
      workflow_id: "wf-test",
      policy_id: "test.policy",
      policy_version: "1.0",
      result: "allow",
      log_fields: {},
    });
    db.rows[0].ts = new Date(now.getTime() - 120 * 60_000).toISOString();
    const status = await controlStatus(db as unknown as D1Database, makeControl(60), now);
    expect(status.status).toBe("drift");
    expect(status.drift_alert).toBeDefined();
  });


  it("listAudit applies tenant_id in SQL instead of filtering after the read", async () => {
    const db = new FakeD1();
    await writeAudit(db as unknown as D1Database, { workflow_id: "wf-a", policy_id: "p1", policy_version: "1.0", result: "allow", log_fields: {} }, "tenant-a");
    await writeAudit(db as unknown as D1Database, { workflow_id: "wf-b", policy_id: "p1", policy_version: "1.0", result: "deny", log_fields: {} }, "tenant-b");
    const records = await listAudit(db as unknown as D1Database, { policy_id: "p1", tenant_id: "tenant-a" });
    expect(records).toHaveLength(1);
    expect(records[0].tenant_id).toBe("tenant-a");
    expect(records[0].workflow_id).toBe("wf-a");
  });

  it("controlStatus only counts evidence for the requested tenant", async () => {
    const db = new FakeD1();
    const now = new Date("2026-07-11T12:00:00Z");
    await writeAudit(db as unknown as D1Database, { workflow_id: "wf-b", policy_id: "test.policy", policy_version: "1.0", result: "allow", log_fields: {} }, "tenant-b");
    db.rows[0].ts = new Date(now.getTime() - 10 * 60_000).toISOString();

    const tenantA = await controlStatus(db as unknown as D1Database, makeControl(60), now, "tenant-a");
    const tenantB = await controlStatus(db as unknown as D1Database, makeControl(60), now, "tenant-b");

    expect(tenantA.status).toBe("gap");
    expect(tenantB.status).toBe("compliant");
  });

  it("listAudit filters by workflow_id and policy_id", async () => {
    const db = new FakeD1();
    await writeAudit(db as unknown as D1Database, { workflow_id: "wf-a", policy_id: "p1", policy_version: "1.0", result: "allow", log_fields: {} });
    await writeAudit(db as unknown as D1Database, { workflow_id: "wf-b", policy_id: "p2", policy_version: "1.0", result: "deny", log_fields: {} });
    const records = await listAudit(db as unknown as D1Database, { workflow_id: "wf-a" });
    expect(records).toHaveLength(1);
    expect(records[0].policy_id).toBe("p1");
  });
});

describe("executeRun", () => {
  const policies = { "test.policy": TEST_POLICY };
  const baseEnv = (db: FakeD1): Env => ({ AUDIT_DB: db as unknown as D1Database } as Env);

  describe("Azure Foundry API contract", () => {
    const azureEnv = (db: FakeD1, endpoint: string, version?: string, model = "deployment-test"): Env => ({
      ...baseEnv(db),
      BASYRIX_LLM_PROVIDER: "azure_foundry",
      BASYRIX_LLM_MODEL: model,
      AZURE_FOUNDRY_ENDPOINT: endpoint,
      AZURE_FOUNDRY_API_KEY: "synthetic-key",
      AZURE_FOUNDRY_API_VERSION: version,
    } as Env);

    const validResponse = () => new Response(JSON.stringify({
      choices: [{ message: { content: JSON.stringify({ decision: "benign", confidence: 0.9, rationale: "synthetic test" }) } }],
    }), { status: 200 });

    it.each([
      "https://resource.services.ai.azure.com",
      "https://resource.services.ai.azure.com/models/",
      "https://resource.openai.azure.com/",
      "https://resource.openai.azure.com/openai/v1",
      "https://proxy.example/openai/v1/chat/completions",
    ])("defaults to same-origin v1, deployment name and bearer auth (%s)", async (endpoint) => {
      const db = new FakeD1();
      const fetchMock = vi.fn(async (_url: string, _init: RequestInit) => validResponse());
      vi.stubGlobal("fetch", fetchMock);
      try {
        const run = await executeRun(azureEnv(db, endpoint), policies, {}, "prompt", compileWorkflow(validDoc()), {}, {});
        expect(fetchMock).toHaveBeenCalledTimes(1);
        const [url, init] = fetchMock.mock.calls[0];
        expect(url).toBe(new URL("/openai/v1/chat/completions", endpoint).toString());
        expect(init).toMatchObject({ method: "POST", redirect: "error", headers: { Authorization: "Bearer synthetic-key" } });
        expect(init.headers).not.toHaveProperty("api-key");
        expect(JSON.parse(init.body as string)).toMatchObject({ model: "deployment-test", max_completion_tokens: 2048 });
        expect(JSON.parse(init.body as string)).not.toHaveProperty("max_tokens");
        expect(JSON.parse(init.body as string)).not.toHaveProperty("temperature");
        expect(run.nodes.act).toMatchObject({ status: "not_authorized" });
      } finally { vi.unstubAllGlobals(); }
    });

    it("keeps explicitly pinned legacy path, header and token field", async () => {
      const db = new FakeD1();
      const fetchMock = vi.fn(async (_url: string, _init: RequestInit) => validResponse());
      vi.stubGlobal("fetch", fetchMock);
      try {
        await executeRun(azureEnv(db, "https://legacy.example/models", "2024-05-01-preview"), policies, {}, "prompt", compileWorkflow(validDoc()), {}, {});
        const [url, init] = fetchMock.mock.calls[0];
        expect(url).toBe("https://legacy.example/models/chat/completions?api-version=2024-05-01-preview");
        expect(init).toMatchObject({ redirect: "error", headers: { "api-key": "synthetic-key" } });
        expect(init.headers).not.toHaveProperty("Authorization");
        expect(JSON.parse(init.body as string)).toMatchObject({ model: "deployment-test", max_tokens: 2048, temperature: 0 });
        expect(JSON.parse(init.body as string)).not.toHaveProperty("max_completion_tokens");
      } finally { vi.unstubAllGlobals(); }
    });

    it.each([
      ["http://resource.services.ai.azure.com", undefined, "deployment-test"],
      ["https://user:pass@resource.services.ai.azure.com", undefined, "deployment-test"],
      ["https://resource.services.ai.azure.com/?api-version=v1", undefined, "deployment-test"],
      ["https://resource.services.ai.azure.com/#fragment", undefined, "deployment-test"],
      ["https://resource.services.ai.azure.com/api/projects/test", undefined, "deployment-test"],
      ["https://resource.services.ai.azure.com.evil.example", undefined, "deployment-test"],
      ["https://resource.services.ai.azure.com", "2024-05-01-preview&bad=1", "deployment-test"],
      ["https://resource.services.ai.azure.com/openai/v1", "2024-05-01-preview", "deployment-test"],
      ["https://resource.services.ai.azure.com", undefined, "@cf/not-an-azure-model"],
    ])("rejects ambiguous/incompatible configuration before transmitting credentials (%s)", async (endpoint, version, model) => {
      const db = new FakeD1();
      const fetchMock = vi.fn();
      vi.stubGlobal("fetch", fetchMock);
      try {
        await expect(executeRun(azureEnv(db, endpoint, version, model), policies, {}, "prompt", compileWorkflow(validDoc()), {}, {}))
          .rejects.toThrow(/azure_foundry/);
        expect(fetchMock).not.toHaveBeenCalled();
        expect(db.rows).toHaveLength(0);
      } finally { vi.unstubAllGlobals(); }
    });

    it("does not dispatch actions when v1 returns malformed output", async () => {
      const db = new FakeD1();
      const fetchMock = vi.fn(async () => new Response(JSON.stringify({choices:[{message:{content:"not JSON"}}]})));
      vi.stubGlobal("fetch", fetchMock);
      try {
        await expect(executeRun(azureEnv(db, "https://resource.services.ai.azure.com", "v1"), policies, {}, "prompt", compileWorkflow(validDoc()), {}, {}))
          .rejects.toThrow(/fail-closed/);
        expect(db.rows).toHaveLength(0);
      } finally { vi.unstubAllGlobals(); }
    });
  });

  it("runs an allowed gate through to an executed action and an audit record", async () => {
    const db = new FakeD1();
    const workflow = compileWorkflow(validDoc());
    const run = await executeRun(
      baseEnv(db),
      policies,
      {},
      "system prompt",
      workflow,
      {},
      { triage: { decision: "compromise", confidence: 0.9, rationale: "matches known IOC" } }
    );
    expect(run.halted).toBe(false);
    expect((run.nodes.act as any).status).toBe("executed");
    expect((run.nodes.log as any).type).toBe("audit");
    expect(db.rows).toHaveLength(1);
    expect(db.rows[0].result).toBe("allow");
  });

  it("halts on gate deny and leaves the downstream action not_authorized", async () => {
    const db = new FakeD1();
    const workflow = compileWorkflow(validDoc());
    const run = await executeRun(
      baseEnv(db),
      policies,
      {},
      "system prompt",
      workflow,
      {},
      { triage: { decision: "benign", confidence: 0.9, rationale: "normal multi-device login" } }
    );
    expect(run.halted).toBe(true);
    expect((run.nodes.act as any).status).toBe("not_authorized");
    expect((run.nodes.act as any).dispatch).toBeNull();
    expect(db.rows[0].result).toBe("deny");
  });

  it.each(["legacy response", "chat completions"] as const)("calls the supported default with %s and still requires the gate", async (format) => {
    const db = new FakeD1();
    const calls: Array<{ model: string; input: unknown }> = [];
    const content = JSON.stringify({ decision: "b", confidence: 0.9, rationale: "benign test fixture" });
    const AI = { async run(model: string, input: unknown) {
      calls.push({ model, input });
      return format === "legacy response" ? { response: content } : { choices: [{ message: { role: "assistant", content } }] };
    } } as unknown as Env["AI"];
    const run = await executeRun({ ...baseEnv(db), AI }, policies, {}, "system prompt", compileWorkflow(validDoc()), {}, {});
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({
      model: "@cf/ibm-granite/granite-4.0-h-micro",
      input: { messages: [{ role: "system", content: "system prompt" }, { role: "user" }], max_tokens: 2048, temperature: 0 },
    });
    expect(run.nodes.triage).toMatchObject({
      type: "reason",
      output: { reasoner: { provider: "workers_ai", model: "@cf/ibm-granite/granite-4.0-h-micro", mode: "live" } },
    });
    expect(run.nodes.act).toMatchObject({ status: "not_authorized", dispatch: null });
    expect(db.rows[0].result).toBe("deny");
  });

  it.each([
    { response: "not JSON" },
    { choices: [{ message: { content: "not JSON" } }] },
  ])("fails closed when the supported default returns invalid structured output (%j)", async (output) => {
    const db = new FakeD1();
    const AI = { async run() { return output; } } as unknown as Env["AI"];
    await expect(executeRun({ ...baseEnv(db), AI }, policies, {}, "system prompt", compileWorkflow(validDoc()), {}, {}))
      .rejects.toThrow(/fail-closed/);
    expect(db.rows).toHaveLength(0);
  });

  it("rejects a reason output with no rationale — no silent LLM decisions", async () => {
    const db = new FakeD1();
    const workflow = compileWorkflow(validDoc());
    await expect(
      executeRun(baseEnv(db), policies, {}, "system prompt", workflow, {}, {
        triage: { decision: "compromise", confidence: 0.9, rationale: "" },
      })
    ).rejects.toThrow(/no rationale/);
  });
});

describe("executeRun — loop node", () => {
  const policies = { "test.policy": TEST_POLICY };
  const baseEnv = (db: FakeD1): Env => ({ AUDIT_DB: db as unknown as D1Database } as Env);
  const reasonOutputs = { triage: { decision: "compromise", confidence: 0.9, rationale: "matches known IOC" } };

  it("executes the loop body once per item in the resolved array", async () => {
    const db = new FakeD1();
    const workflow = compileWorkflow(loopDoc());
    const run = await executeRun(
      baseEnv(db),
      policies,
      {},
      "system prompt",
      workflow,
      { targets: ["host-a", "host-b", "host-c"] },
      reasonOutputs
    );
    expect(run.halted).toBe(false);
    const loopResult = run.nodes.isolate_each as any;
    expect(loopResult.type).toBe("loop");
    expect(loopResult.count).toBe(3);
    expect(loopResult.iterations).toHaveLength(3);
    expect(loopResult.iterations[0].item).toBe("host-a");
    expect(loopResult.iterations[0].results.isolate_action.status).toBe("executed");
    expect(loopResult.iterations[2].item).toBe("host-c");
  });

  it("does not execute the loop body at all when the resolved array is empty", async () => {
    const db = new FakeD1();
    const workflow = compileWorkflow(loopDoc());
    const run = await executeRun(baseEnv(db), policies, {}, "system prompt", workflow, { targets: [] }, reasonOutputs);
    const loopResult = run.nodes.isolate_each as any;
    expect(loopResult.count).toBe(0);
    expect(loopResult.iterations).toHaveLength(0);
  });

  it("fails closed when 'over' does not resolve to an array", async () => {
    const db = new FakeD1();
    const workflow = compileWorkflow(loopDoc());
    await expect(
      executeRun(baseEnv(db), policies, {}, "system prompt", workflow, { targets: "not-an-array" }, reasonOutputs)
    ).rejects.toThrow(/did not resolve to an array/);
  });

  it("fails closed when the resolved array exceeds max_iterations", async () => {
    const db = new FakeD1();
    const doc = loopDoc();
    (doc.workflow.nodes[2] as any).max_iterations = 2;
    const workflow = compileWorkflow(doc);
    await expect(
      executeRun(
        baseEnv(db),
        policies,
        {},
        "system prompt",
        workflow,
        { targets: ["a", "b", "c"] },
        reasonOutputs
      )
    ).rejects.toThrow(/max_iterations/);
  });

  it("leaves loop body actions not_authorized when the upstream gate denies", async () => {
    const db = new FakeD1();
    const workflow = compileWorkflow(loopDoc());
    const run = await executeRun(
      baseEnv(db),
      policies,
      {},
      "system prompt",
      workflow,
      { targets: ["host-a"] },
      { triage: { decision: "benign", confidence: 0.9, rationale: "normal multi-device login" } }
    );
    expect(run.halted).toBe(true);
    const loopResult = run.nodes.isolate_each as any;
    expect(loopResult.iterations[0].results.isolate_action.status).toBe("not_authorized");
  });
});

function conditionDoc(overrides: Partial<WorkflowDocument["workflow"]> = {}): WorkflowDocument {
  return {
    workflow: {
      id: "wf-condition-test",
      name: "Condition test workflow",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event" },
      nodes: [
        { id: "triage", type: "reason", depends_on: [], prompt: "assess", output_schema: { decision: "a|b" } },
        { id: "gate", type: "gate", depends_on: ["triage"], policy_ref: "test.policy" },
        {
          id: "check_decision",
          type: "condition",
          depends_on: ["gate"],
          field: "triage.decision",
          operator: "equals",
          value: "a",
          branches: { true: ["act_true"], false: ["act_false"] },
        },
        {
          id: "act_true",
          type: "action",
          depends_on: ["check_decision"],
          requires_gate: "gate",
          connector: { mode: "native", target: "svc", operation: "true_op" },
        },
        {
          id: "act_false",
          type: "action",
          depends_on: ["check_decision"],
          requires_gate: "gate",
          connector: { mode: "native", target: "svc", operation: "false_op" },
        },
        { id: "log", type: "audit", depends_on: ["check_decision"], log_fields: ["triage.decision"] },
      ],
      ...overrides,
    },
  } as WorkflowDocument;
}

describe("compileWorkflow — condition node", () => {
  it("compiles a well-formed condition node", () => {
    const compiled = compileWorkflow(conditionDoc());
    expect(compiled.nodes.find((n) => n.id === "check_decision")?.type).toBe("condition");
  });

  it("rejects a condition with no field", () => {
    const doc = conditionDoc();
    delete (doc.workflow.nodes[2] as any).field;
    expect(() => compileWorkflow(doc)).toThrow(/field.*required|required.*field/i);
  });

  it("rejects a condition with no operator", () => {
    const doc = conditionDoc();
    delete (doc.workflow.nodes[2] as any).operator;
    expect(() => compileWorkflow(doc)).toThrow(/operator/i);
  });

  it("rejects a condition whose branches are both empty", () => {
    const doc = conditionDoc();
    (doc.workflow.nodes[2] as any).branches = { true: [], false: [] };
    expect(() => compileWorkflow(doc)).toThrow(/branches/i);
  });

  it("rejects a condition branch referencing an unknown node id", () => {
    const doc = conditionDoc();
    (doc.workflow.nodes[2] as any).branches = { true: ["does_not_exist"], false: ["act_false"] };
    expect(() => compileWorkflow(doc)).toThrow(/does_not_exist/);
  });

  it("rejects a condition branch node that is not type reason, action, or condition", () => {
    const doc = conditionDoc();
    (doc.workflow.nodes[2] as any).branches = { true: ["gate"], false: ["act_false"] };
    expect(() => compileWorkflow(doc)).toThrow(/branch/i);
  });

  it("does not require branch body nodes to independently terminate in audit", () => {
    expect(() => compileWorkflow(conditionDoc())).not.toThrow();
  });

  it("supports a nested condition inside a branch", () => {
    const doc = conditionDoc();
    doc.workflow.nodes.push({
      id: "nested_check",
      type: "condition",
      depends_on: ["check_decision"],
      field: "triage.confidence",
      operator: "gte",
      value: 0.5,
      branches: { true: ["act_true"] },
    } as any);
    (doc.workflow.nodes[2] as any).branches = { true: ["nested_check"], false: ["act_false"] };
    expect(() => compileWorkflow(doc)).not.toThrow();
  });
});

describe("executeRun — condition node", () => {
  // A gate policy that always allows, so these tests exercise branch selection in isolation
  // from gate authorization (already covered by "executeRun — loop node").
  const ALWAYS_ALLOW_POLICY: Policy = {
    id: "test.always_allow",
    version: "1.0",
    description: "test",
    applies_to: ["secops"],
    severity: "low",
    conditions: [{ field: "triage.confidence", operator: "gte", value: 0 }],
    effect: "allow",
    owner: "test",
    review_cycle: "quarterly",
  };
  const policies = { "test.policy": ALWAYS_ALLOW_POLICY };
  const baseEnv = (db: FakeD1): Env => ({ AUDIT_DB: db as unknown as D1Database } as Env);
  const reasonOutputs = { triage: { decision: "a", confidence: 0.9, rationale: "matches known IOC" } };

  it("takes the true branch when the condition is met, skipping the false branch", async () => {
    const db = new FakeD1();
    const workflow = compileWorkflow(conditionDoc());
    const run = await executeRun(baseEnv(db), policies, {}, "system prompt", workflow, {}, reasonOutputs);
    const result = run.nodes.check_decision as any;
    expect(result.branch).toBe("true");
    expect(result.fail_closed).toBe(false);
    expect((run.nodes.act_true as any).status).toBe("executed");
    expect((run.nodes.act_false as any).status).toBe("skipped_branch");
  });

  it("takes the false branch when the condition is not met", async () => {
    const db = new FakeD1();
    const workflow = compileWorkflow(conditionDoc());
    const run = await executeRun(
      baseEnv(db),
      policies,
      {},
      "system prompt",
      workflow,
      {},
      { triage: { decision: "b", confidence: 0.9, rationale: "does not match" } }
    );
    const result = run.nodes.check_decision as any;
    expect(result.branch).toBe("false");
    expect((run.nodes.act_false as any).status).toBe("executed");
    expect((run.nodes.act_true as any).status).toBe("skipped_branch");
  });

  it("fails closed to the false branch when the field is unresolved", async () => {
    const db = new FakeD1();
    const doc = conditionDoc();
    (doc.workflow.nodes[2] as any).field = "triage.does_not_exist";
    const workflow = compileWorkflow(doc);
    const run = await executeRun(baseEnv(db), policies, {}, "system prompt", workflow, {}, reasonOutputs);
    const result = run.nodes.check_decision as any;
    expect(result.branch).toBe("false");
    expect(result.fail_closed).toBe(true);
    expect((run.nodes.act_false as any).status).toBe("executed");
  });

  it("fails closed to the false branch when the comparison is type-incompatible", async () => {
    const db = new FakeD1();
    const doc = conditionDoc();
    (doc.workflow.nodes[2] as any).operator = "gte";
    (doc.workflow.nodes[2] as any).value = 5;
    const workflow = compileWorkflow(doc);
    const run = await executeRun(baseEnv(db), policies, {}, "system prompt", workflow, {}, reasonOutputs);
    const result = run.nodes.check_decision as any;
    expect(result.branch).toBe("false");
    expect(result.fail_closed).toBe(true);
  });

  it("recursively skips a nested condition's own branch bodies when its parent branch is not taken", async () => {
    const db = new FakeD1();
    const doc = conditionDoc();
    doc.workflow.nodes = doc.workflow.nodes.filter((n) => n.id !== "act_false"); // unused in this fixture
    doc.workflow.nodes.push({
      id: "nested_check",
      type: "condition",
      depends_on: ["check_decision"],
      field: "triage.confidence",
      operator: "gte",
      value: 0.5,
      branches: { true: ["act_true"] },
    } as any);
    (doc.workflow.nodes[2] as any).branches = { true: ["act_true"], false: ["nested_check"] };
    const workflow = compileWorkflow(doc);
    // decision "a" takes the true branch, so nested_check (in the false branch) never runs
    const run = await executeRun(baseEnv(db), policies, {}, "system prompt", workflow, {}, reasonOutputs);
    expect(run.nodes.nested_check).toEqual({ type: "condition", status: "skipped_branch" });
    expect(run.nodes.act_true).toEqual(expect.objectContaining({ status: "executed" }));
  });
});
