import type { Control, Policy, ReasonerConfig, WorkflowDocument } from "./engine";

export const POLICIES: Record<string, Policy> = {
  "governance.identity.auto_isolate_v2": {
    id: "governance.identity.auto_isolate_v2",
    version: "2.1",
    description: "Authorizes automatic token revocation when OIDC reuse is assessed as likely credential compromise.",
    applies_to: ["secops"],
    severity: "critical",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "compromise" },
      { field: "triage.confidence", operator: "gte", value: 0.75 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 15 },
    owner: "Head of SecOps",
    review_cycle: "quarterly",
  },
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

export const CONTROLS: Record<string, Control> = {
  "dora.ict.art9": {
    id: "dora.ict.art9",
    framework: "DORA",
    title: "ICT-related incident detection and response",
    description:
      "Financial entities must detect anomalous activities and respond promptly, including automated response mechanisms for identified threats.",
    mapped_policies: ["governance.identity.auto_isolate_v2"],
    evidence_source: { node_type: "audit", log_fields: ["triage.rationale", "policy_check.result", "isolate_action.status"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "high" } },
  },
  "fca.sysc.13.7": {
    id: "fca.sysc.13.7",
    framework: "FCA_SYSC",
    title: "Operational risk — system security",
    description: "Firms must maintain effective controls over IT systems, including timely response to security incidents.",
    mapped_policies: ["governance.identity.auto_isolate_v2"],
    evidence_source: { node_type: "audit", log_fields: ["policy_check.result", "notify_action.status"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "medium" } },
  },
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
      id: "wf-001",
      name: "Suspicious OIDC token reuse → isolate + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event", source: "sentinel.alert", filter: { alert_type: "oidc_token_anomaly" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this OIDC token reuse indicates credential compromise vs benign multi-device login. Consider geo velocity and device fingerprint.",
          inputs: ["trigger"],
          output_schema: { decision: "compromise|benign", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.identity.auto_isolate_v2",
          on_deny: "escalate",
          on_allow: "isolate_action",
        },
        {
          id: "isolate_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "sentinel",
            operation: "revoke_token",
            params: { token_id: "{{trigger.token_id}}" },
            credential_mode: "thin_proxy",
          },
          requires_gate: "policy_check",
        },
        {
          id: "notify_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "adapter",
            target: "power_automate.security_notify_flow",
            operation: "trigger",
            params: { channel: "soc-oncall", severity: "high" },
            credential_mode: "thin_proxy",
          },
          requires_gate: "policy_check",
        },
        {
          id: "log",
          type: "audit",
          depends_on: ["isolate_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "isolate_action.status", "notify_action.status"],
        },
      ],
    },
  },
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
  "governance.identity.auto_isolate_v2": {
    policy_ref: "governance.identity.auto_isolate_v2",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC identity-threat analyst inside the Basyrix Decision Engine, reasoning ahead of the identity auto-isolate gate. You assess authentication and token-reuse telemetry to distinguish genuine credential compromise from benign multi-device or multi-network behaviour. Weigh geo-velocity (impossible travel), device fingerprint continuity, token issuance-to-reuse timing, and known corporate egress patterns. You do not decide whether to isolate; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.data.residency_enforce_v1": {
    policy_ref: "governance.data.residency_enforce_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a data-residency and cross-border transfer analyst inside the Basyrix Decision Engine, reasoning ahead of the residency enforcement gate. You assess region-mismatch findings from residency scans to distinguish genuine residency violations from benign latency-based replica synchronisation. Consider whether the workload is a primary or a replica, the data classification involved, and the jurisdictions on each side. You do not decide whether to quarantine; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.policy_change_approval": {
    policy_ref: "governance.policy_change_approval",
    max_tokens: 2048,
    system_prompt:
      "You are a governance change reviewer inside the Basyrix Decision Engine, reasoning ahead of the policy-change approval gate — the meta-gate that governs edits to Policy-as-Code policies themselves. Assess whether the stated justification matches the diff, whether the change widens or narrows authorization, and whether the approver role fits the blast radius. You do not approve the change; the deterministic meta-policy gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
};
