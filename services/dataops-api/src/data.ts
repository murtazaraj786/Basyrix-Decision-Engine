import type { Control, Policy, ReasonerConfig, WorkflowDocument } from "./engine";

export const POLICIES: Record<string, Policy> = {
  "governance.data.residency_enforce_v1": {
    id: "governance.data.residency_enforce_v1",
    version: "1.0",
    description:
      "Authorizes workload quarantine when a residency scan finds a genuine region mismatch, not a benign replica sync.",
    applies_to: ["dataops"],
    severity: "high",
    conditions: [
      { field: "assess_severity.decision", operator: "equals", value: "violation" },
      { field: "assess_severity.confidence", operator: "gte", value: 0.7 },
    ],
    effect: "allow",
    escalation: { channel: "data-governance-oncall", sla_minutes: 30 },
    owner: "Head of Data Governance",
    review_cycle: "quarterly",
  },
};

export const CONTROLS: Record<string, Control> = {
  "gdpr.art44": {
    id: "gdpr.art44",
    framework: "GDPR",
    title: "General principle for data transfers",
    description: "Personal data must not be transferred outside approved jurisdictions without an adequate safeguard.",
    mapped_policies: ["governance.data.residency_enforce_v1"],
    evidence_source: {
      node_type: "audit",
      log_fields: ["assess_severity.rationale", "policy_check.result", "quarantine_action.status"],
    },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "data-governance-oncall", severity: "high" } },
  },
  "pra.outsourcing.3.4": {
    id: "pra.outsourcing.3.4",
    framework: "PRA_OUTSOURCING",
    title: "Data location and sub-outsourcing oversight",
    description: "Firms must know and control where regulated data physically resides, including within multi-cloud estates.",
    mapped_policies: ["governance.data.residency_enforce_v1"],
    evidence_source: { node_type: "audit", log_fields: ["assess_severity.rationale", "quarantine_action.status"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "data-governance-oncall", severity: "high" } },
  },
};

export const WORKFLOW_DOCUMENTS: WorkflowDocument[] = [
  {
    workflow: {
      id: "wf-002",
      name: "Data residency violation → quarantine workload",
      engine_origin: "dataops",
      version: "0.1",
      trigger: { type: "log_event", source: "dataops.residency_scan", filter: { finding: "workload_region_mismatch" } },
      nodes: [
        {
          id: "assess_severity",
          type: "reason",
          depends_on: [],
          prompt:
            "Determine whether this region mismatch is a residency policy violation or a benign latency-based replica sync.",
          inputs: ["trigger"],
          output_schema: { decision: "violation|benign", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["assess_severity"],
          policy_ref: "governance.data.residency_enforce_v1",
          on_deny: "escalate",
          on_allow: "quarantine_action",
        },
        {
          id: "quarantine_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: { mode: "native", target: "secops", operation: "quarantine_workload", credential_mode: "thin_proxy" },
          requires_gate: "policy_check",
        },
        {
          id: "notify_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "adapter",
            target: "n8n.dataops_notify_workflow",
            operation: "trigger",
            credential_mode: "thin_proxy",
          },
          requires_gate: "policy_check",
        },
        {
          id: "log",
          type: "audit",
          depends_on: ["quarantine_action", "notify_action"],
          log_fields: ["assess_severity.rationale", "policy_check.result", "quarantine_action.status"],
        },
      ],
    },
  },
];

export const DEFAULT_SYSTEM_PROMPT =
  "You are the reasoning layer of the Basyrix Decision Engine. You assess events and produce a structured decision with a confidence score and a rationale. You do not authorize actions — a deterministic policy gate downstream decides that. Be precise, state only what the evidence supports, and never omit the rationale.";

export const REASONERS: Record<string, ReasonerConfig> = {
  "governance.data.residency_enforce_v1": {
    policy_ref: "governance.data.residency_enforce_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a data-residency and cross-border transfer analyst inside the Basyrix Decision Engine, reasoning ahead of the residency enforcement gate. You assess region-mismatch findings from residency scans to distinguish genuine residency violations from benign latency-based replica synchronisation. Consider whether the workload is a primary or a replica, the data classification involved, and the jurisdictions on each side. You do not decide whether to quarantine; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
};
