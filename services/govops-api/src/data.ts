import type { Control, Policy, ReasonerConfig, WorkflowDocument } from "./engine";

export const POLICIES: Record<string, Policy> = {
  "governance.policy_change_approval": {
    id: "governance.policy_change_approval",
    version: "1.0",
    description: "Gates changes to policies themselves — policy edits are not exempt from the fabric they govern.",
    applies_to: ["governance"],
    severity: "critical",
    conditions: [
      { field: "change_review.decision", operator: "equals", value: "approved" },
      { field: "change_review.approver_role", operator: "in", value: ["Head of GovernanceOps", "CISO"] },
    ],
    effect: "allow",
    escalation: { channel: "governance-oncall", sla_minutes: 60 },
    owner: "Head of GovernanceOps",
    review_cycle: "quarterly",
  },
};

// No controls mapped to GovOps yet -- honest empty state, not a placeholder.
export const CONTROLS: Record<string, Control> = {};

export const WORKFLOW_DOCUMENTS: WorkflowDocument[] = [
  {
    workflow: {
      id: "wf-003",
      name: "Policy-as-Code change request → review + apply",
      engine_origin: "governance",
      version: "0.1",
      trigger: { type: "ticket", source: "governance.policy_change_request", filter: { status: "submitted" } },
      nodes: [
        {
          id: "change_review",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this Policy-as-Code change request should be approved: does the stated justification match the diff, does the change widen or narrow authorization, and does the approver role fit the blast radius? Note: approver_role is supplied out-of-band via reason_outputs, not inferred -- an LLM should never assert who approved something.",
          inputs: ["trigger"],
          output_schema: { decision: "approved|rejected", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["change_review"],
          policy_ref: "governance.policy_change_approval",
          on_deny: "escalate",
          on_allow: "apply_change",
        },
        {
          id: "apply_change",
          type: "action",
          depends_on: ["policy_check"],
          connector: { mode: "native", target: "governance", operation: "apply_policy_version", credential_mode: "thin_proxy" },
          requires_gate: "policy_check",
        },
        {
          id: "notify_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "adapter",
            target: "power_automate.governance_notify_flow",
            operation: "trigger",
            credential_mode: "thin_proxy",
          },
          requires_gate: "policy_check",
        },
        {
          id: "log",
          type: "audit",
          depends_on: ["apply_change", "notify_action"],
          log_fields: ["change_review.rationale", "policy_check.result", "apply_change.status"],
        },
      ],
    },
  },
];

export const DEFAULT_SYSTEM_PROMPT =
  "You are the reasoning layer of the Basyrix Decision Engine. You assess events and produce a structured decision with a confidence score and a rationale. You do not authorize actions — a deterministic policy gate downstream decides that. Be precise, state only what the evidence supports, and never omit the rationale.";

export const REASONERS: Record<string, ReasonerConfig> = {
  "governance.policy_change_approval": {
    policy_ref: "governance.policy_change_approval",
    max_tokens: 2048,
    system_prompt:
      "You are a governance change reviewer inside the Basyrix Decision Engine, reasoning ahead of the policy-change approval gate — the meta-gate that governs edits to Policy-as-Code policies themselves. Assess whether the stated justification matches the diff, whether the change widens or narrows authorization, and whether the approver role fits the blast radius. You do not approve the change; the deterministic meta-policy gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
};
