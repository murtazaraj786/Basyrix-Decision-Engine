import { describe, expect, it } from "vitest";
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
