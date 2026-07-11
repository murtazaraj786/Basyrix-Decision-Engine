import { describe, expect, it } from "vitest";
import { compileWorkflow, evaluatePolicy } from "../src/engine";
import { CONTROLS, POLICIES, WORKFLOW_DOCUMENTS } from "../src/data";

describe("FinOps FOCUS seed content", () => {
  it("ships a compilable cost-ownership workflow", () => {
    expect(WORKFLOW_DOCUMENTS).toHaveLength(1);
    const workflow = compileWorkflow(WORKFLOW_DOCUMENTS[0]);
    expect(workflow.id).toBe("wf-fin-001");
    expect(workflow.engine_origin).toBe("finops");
  });

  it("allows an ownership-remediation action for a material unowned cost row", () => {
    const decision = evaluatePolicy(POLICIES, "governance.finops.focus_cost_ownership_v1", {
      trigger: { focus: { effective_cost: 125, owner_present: false } },
    });
    expect(decision.result).toBe("allow");
    expect(decision.fail_closed).toBe(false);
  });

  it("denies the remediation action when the record already has an owner", () => {
    const decision = evaluatePolicy(POLICIES, "governance.finops.focus_cost_ownership_v1", {
      trigger: { focus: { effective_cost: 125, owner_present: true } },
    });
    expect(decision.result).toBe("deny");
  });

  it("fails closed when required normalized FOCUS fields are missing", () => {
    const decision = evaluatePolicy(POLICIES, "governance.finops.focus_cost_ownership_v1", {
      trigger: { focus: { effective_cost: 125 } },
    });
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(true);
  });

  it("maps the policy to a continuous control", () => {
    const control = CONTROLS["finops.focus.cost_ownership"];
    expect(control.mapped_policies).toEqual(["governance.finops.focus_cost_ownership_v1"]);
  });
});
