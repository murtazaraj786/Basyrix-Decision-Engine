/**
 * Fail-closed Policy-as-Code evaluation, ported from the Fabric DSL engine's own
 * evaluatePolicy (services/*-api/src/engine.ts). Council deliberations are not Fabric
 * workflows -- there's no gate/action/audit node graph here -- but the same
 * "an unresolved condition denies, it never silently passes" invariant applies to
 * whether a synthesized answer may be auto-published.
 */
export interface PolicyCondition {
  field: string;
  operator: "equals" | "in" | "gte" | "lte" | "contains";
  value: unknown;
}

export interface Policy {
  id: string;
  version: string;
  description: string;
  conditions: PolicyCondition[];
  effect: "allow" | "deny";
  owner: string;
  review_cycle: string;
}

export interface PolicyDecision {
  result: "allow" | "deny";
  fail_closed: boolean;
  reason: string;
  policy_id: string;
  policy_version: string | null;
  conditions: Array<{
    field: string;
    operator: PolicyCondition["operator"];
    expected: unknown;
    actual: unknown;
    met?: boolean;
    error?: string;
  }>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function resolveField(field: string, context: Record<string, unknown>): { resolved: boolean; value: unknown } {
  let value: unknown = context;
  for (const part of field.split(".")) {
    if (!isRecord(value) || !(part in value)) return { resolved: false, value: undefined };
    value = value[part];
  }
  return { resolved: true, value };
}

function check(condition: PolicyCondition, value: unknown): boolean {
  switch (condition.operator) {
    case "equals":
      return value === condition.value;
    case "in":
      return Array.isArray(condition.value) && condition.value.includes(value);
    case "gte":
      if (typeof value !== "number" || typeof condition.value !== "number") throw new TypeError();
      return value >= condition.value;
    case "lte":
      if (typeof value !== "number" || typeof condition.value !== "number") throw new TypeError();
      return value <= condition.value;
    case "contains":
      if (typeof value === "string") return value.includes(String(condition.value));
      if (Array.isArray(value)) return value.includes(condition.value);
      throw new TypeError();
  }
}

export function evaluatePolicy(
  policies: Record<string, Policy>,
  policyRef: string,
  context: Record<string, unknown>
): PolicyDecision {
  const policy = policies[policyRef];
  if (!policy) {
    return {
      result: "deny",
      fail_closed: true,
      reason: `policy_ref '${policyRef}' does not resolve to a policy`,
      policy_id: policyRef,
      policy_version: null,
      conditions: [],
    };
  }

  const trace: PolicyDecision["conditions"] = [];
  let allMet = true;
  let unresolvable = false;

  for (const condition of policy.conditions) {
    const { resolved, value } = resolveField(condition.field, context);
    const entry: PolicyDecision["conditions"][number] = {
      field: condition.field,
      operator: condition.operator,
      expected: condition.value,
      actual: resolved ? value : null,
    };
    if (!resolved) {
      entry.met = false;
      entry.error = "field not present in context";
      unresolvable = true;
    } else {
      try {
        entry.met = check(condition, value);
      } catch {
        entry.met = false;
        entry.error = "value not comparable with condition";
        unresolvable = true;
      }
    }
    allMet = allMet && entry.met === true;
    trace.push(entry);
  }

  const [result, reason] = unresolvable
    ? ["deny" as const, "one or more conditions unresolvable — fail-closed"]
    : allMet
      ? [policy.effect, "all conditions met"]
      : ["deny" as const, "conditions not met"];

  return {
    result,
    fail_closed: unresolvable,
    reason,
    policy_id: policy.id,
    policy_version: policy.version,
    conditions: trace,
  };
}
