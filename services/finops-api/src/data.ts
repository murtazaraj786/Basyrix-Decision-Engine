import type { Control, Policy, ReasonerConfig, WorkflowDocument } from "./engine";

const FOCUS_COST_OWNERSHIP_POLICY: Policy = {
  id: "governance.finops.focus_cost_ownership_v1",
  version: "1.0.0",
  description:
    "Authorize an ownership-remediation action when a normalized FOCUS cost-and-usage row has material effective cost and no recognized ownership tag.",
  applies_to: ["finops"],
  severity: "medium",
  conditions: [
    { field: "trigger.focus.effective_cost", operator: "gte", value: 25 },
    { field: "trigger.focus.owner_present", operator: "equals", value: false },
  ],
  effect: "allow",
  escalation: { channel: "finops-operations", sla_minutes: 1440 },
  owner: "FinOps",
  review_cycle: "quarterly",
};

export const POLICIES: Record<string, Policy> = {
  [FOCUS_COST_OWNERSHIP_POLICY.id]: FOCUS_COST_OWNERSHIP_POLICY,
};

const FOCUS_COST_OWNERSHIP_CONTROL: Control = {
  id: "finops.focus.cost_ownership",
  framework: "FOCUS",
  title: "Material cloud costs have accountable ownership",
  description:
    "Continuously verifies that material unowned FOCUS cost records are evaluated and routed through the governed ownership-remediation workflow.",
  mapped_policies: [FOCUS_COST_OWNERSHIP_POLICY.id],
  evidence_source: {
    node_type: "audit",
    log_fields: [
      "trigger.focus.focus_version",
      "trigger.focus.source_provider",
      "trigger.focus.resource_id",
      "trigger.focus.effective_cost",
      "trigger.focus.billing_currency",
      "trigger.focus.owner_present",
      "open_ownership_ticket.status",
    ],
  },
  evaluation: "continuous",
  drift_detection: {
    evaluation_window_minutes: 10_080,
    on_drift: { channel: "finops-operations", severity: "medium" },
  },
};

export const CONTROLS: Record<string, Control> = {
  [FOCUS_COST_OWNERSHIP_CONTROL.id]: FOCUS_COST_OWNERSHIP_CONTROL,
};

const COST_OWNERSHIP_WORKFLOW: WorkflowDocument = {
  workflow: {
    id: "wf-fin-001",
    name: "FOCUS unowned cost remediation",
    engine_origin: "finops",
    version: "1.0.0",
    trigger: { type: "webhook", source: "focus.cost_usage.normalized" },
    nodes: [
      {
        id: "assess_cost_ownership",
        type: "reason",
        depends_on: [],
        prompt:
          "Assess the operational priority of this normalized FOCUS cost record. Use only the supplied cost, resource, service, provider, tag, and ownership evidence. Recommend open_ticket when an accountable owner must be established; otherwise recommend ignore. Always explain the evidence.",
        inputs: ["trigger.focus"],
        output_schema: { decision: "open_ticket|ignore" },
      },
      {
        id: "cost_ownership_gate",
        type: "gate",
        depends_on: ["assess_cost_ownership"],
        policy_ref: FOCUS_COST_OWNERSHIP_POLICY.id,
        on_deny: "halt",
        on_allow: "open_ownership_ticket",
      },
      {
        id: "open_ownership_ticket",
        type: "action",
        depends_on: ["cost_ownership_gate"],
        requires_gate: "cost_ownership_gate",
        connector: {
          mode: "adapter",
          target: "finops-ticketing",
          operation: "create_cost_ownership_ticket",
          params: { source_schema: "FOCUS" },
        },
      },
      {
        id: "audit_cost_ownership",
        type: "audit",
        depends_on: ["open_ownership_ticket"],
        log_fields: [
          "trigger.focus.focus_version",
          "trigger.focus.source_provider",
          "trigger.focus.billing_account_id",
          "trigger.focus.sub_account_id",
          "trigger.focus.service_name",
          "trigger.focus.resource_id",
          "trigger.focus.effective_cost",
          "trigger.focus.billing_currency",
          "trigger.focus.owner_present",
          "assess_cost_ownership.decision",
          "assess_cost_ownership.confidence",
          "assess_cost_ownership.rationale",
          "cost_ownership_gate.result",
          "open_ownership_ticket.status",
        ],
      },
    ],
  },
};

export const WORKFLOW_DOCUMENTS: WorkflowDocument[] = [COST_OWNERSHIP_WORKFLOW];

export const DEFAULT_SYSTEM_PROMPT =
  "You are the FinOps reasoning layer of the Basyrix Decision Engine. You assess normalized FOCUS cost and usage evidence and produce a structured decision with a confidence score and rationale. You do not authorize actions — a deterministic policy gate downstream decides that. Never combine unlike currencies, never invent missing ownership or resource context, and never omit the rationale.";

export const REASONERS: Record<string, ReasonerConfig> = {
  [FOCUS_COST_OWNERSHIP_POLICY.id]: {
    policy_ref: FOCUS_COST_OWNERSHIP_POLICY.id,
    system_prompt: DEFAULT_SYSTEM_PROMPT,
    max_tokens: 1024,
  },
};
