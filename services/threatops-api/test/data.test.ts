import { describe, expect, it } from "vitest";
import { compileWorkflow, evaluatePolicy } from "../src/engine";
import { CONTROLS, POLICIES, REASONERS, WORKFLOW_DOCUMENTS } from "../src/data";

describe("seeded content in data.ts", () => {
  it("every workflow document compiles cleanly", () => {
    for (const doc of WORKFLOW_DOCUMENTS) {
      expect(() => compileWorkflow(doc), doc.workflow.id).not.toThrow();
    }
  });

  it("every gate's policy_ref resolves to a policy in POLICIES", () => {
    for (const doc of WORKFLOW_DOCUMENTS) {
      for (const node of doc.workflow.nodes) {
        if (node.type !== "gate") continue;
        expect(POLICIES[node.policy_ref as string], `${doc.workflow.id}/${node.id}`).toBeDefined();
      }
    }
  });

  it("every policy has a reasoner config so its gate isn't relying on the generic default prompt", () => {
    for (const policyId of Object.keys(POLICIES)) {
      expect(REASONERS[policyId], policyId).toBeDefined();
    }
  });

  it("every control's mapped_policies resolve to real policies", () => {
    for (const control of Object.values(CONTROLS)) {
      for (const policyId of control.mapped_policies) {
        expect(POLICIES[policyId], `${control.id} -> ${policyId}`).toBeDefined();
      }
    }
  });

  it("each policy's allow conditions are satisfiable by its own workflow's triage output", () => {
    for (const doc of WORKFLOW_DOCUMENTS) {
      const gate = doc.workflow.nodes.find((n) => n.type === "gate");
      if (!gate) continue;
      const policy = POLICIES[gate.policy_ref as string];
      const triage = doc.workflow.nodes.find((n) => n.id === "triage");
      const options = String(triage?.output_schema?.decision ?? "").split("|");
      const decisionCondition = policy.conditions.find((c) => c.field === "triage.decision");
      const context = { triage: { decision: decisionCondition?.value ?? options[0], confidence: 0.99 } };
      const decision = evaluatePolicy(POLICIES, policy.id, context);
      expect(decision.result, `${doc.workflow.id}: ${decision.reason}`).toBe("allow");
    }
  });

  it("every policy carries at least one MITRE ATT&CK technique (AI Threat Classification / MITRE Heatmap deliverable)", () => {
    for (const policy of Object.values(POLICIES)) {
      expect(policy.mitre_attack_techniques?.length ?? 0, policy.id).toBeGreaterThan(0);
    }
  });
});
