import { describe, expect, it } from "vitest";
import { evaluatePolicy, type Policy } from "../src/policy";

const AUTO_PUBLISH: Policy = {
  id: "governance.council.auto_publish_v1",
  version: "1.0",
  description: "Authorizes auto-publishing a council's synthesized answer only when the council agreed.",
  conditions: [{ field: "synthesis.consensus_score", operator: "gte", value: 0.7 }],
  effect: "allow",
  owner: "test",
  review_cycle: "quarterly",
};

describe("evaluatePolicy (ported fail-closed engine)", () => {
  const policies = { [AUTO_PUBLISH.id]: AUTO_PUBLISH };

  it("allows when the condition is met", () => {
    const decision = evaluatePolicy(policies, AUTO_PUBLISH.id, { synthesis: { consensus_score: 0.9 } });
    expect(decision.result).toBe("allow");
    expect(decision.fail_closed).toBe(false);
  });

  it("denies when the condition is not met", () => {
    const decision = evaluatePolicy(policies, AUTO_PUBLISH.id, { synthesis: { consensus_score: 0.4 } });
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(false);
  });

  it("fails closed (denies) when the field is unresolved", () => {
    const decision = evaluatePolicy(policies, AUTO_PUBLISH.id, {});
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(true);
    expect(decision.conditions[0].error).toBeDefined();
  });

  it("fails closed when the policy_ref does not resolve", () => {
    const decision = evaluatePolicy(policies, "no.such.policy", { synthesis: { consensus_score: 0.9 } });
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(true);
  });

  it("fails closed on a type-incompatible comparison", () => {
    const decision = evaluatePolicy(policies, AUTO_PUBLISH.id, { synthesis: { consensus_score: "high" } });
    expect(decision.result).toBe("deny");
    expect(decision.fail_closed).toBe(true);
  });
});
