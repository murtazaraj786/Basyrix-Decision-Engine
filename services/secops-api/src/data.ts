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
  "governance.identity.account_lockout_v1": {
    id: "governance.identity.account_lockout_v1",
    version: "1.0",
    description:
      "Authorizes automatic account lockout when a burst of failed authentication attempts is assessed as likely brute-force or credential-stuffing activity, T1110.",
    applies_to: ["secops"],
    severity: "high",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "attack" },
      { field: "triage.confidence", operator: "gte", value: 0.7 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 30 },
    owner: "Head of SecOps",
    review_cycle: "quarterly",
  },
  "governance.email.quarantine_v1": {
    id: "governance.email.quarantine_v1",
    version: "1.0",
    description:
      "Authorizes automatic quarantine of a delivered email when triage assesses it as malicious phishing rather than a benign or misclassified message, T1566.",
    applies_to: ["secops"],
    severity: "high",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "malicious" },
      { field: "triage.confidence", operator: "gte", value: 0.7 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 30 },
    owner: "Head of SecOps",
    review_cycle: "quarterly",
  },
  "governance.endpoint.isolate_v1": {
    id: "governance.endpoint.isolate_v1",
    version: "1.0",
    description:
      "Authorizes immediate network isolation of an endpoint when triage assesses file-encryption telemetry as active ransomware, to bound blast radius ahead of human response, T1486.",
    applies_to: ["secops"],
    severity: "critical",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "active_ransomware" },
      { field: "triage.confidence", operator: "gte", value: 0.6 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 5 },
    owner: "Head of SecOps",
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
    mapped_policies: [
      "governance.identity.auto_isolate_v2",
      "governance.identity.account_lockout_v1",
      "governance.email.quarantine_v1",
      "governance.endpoint.isolate_v1",
    ],
    evidence_source: { node_type: "audit", log_fields: ["triage.rationale", "policy_check.result", "isolate_action.status"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "high" } },
  },
  "fca.sysc.13.7": {
    id: "fca.sysc.13.7",
    framework: "FCA_SYSC",
    title: "Operational risk — system security",
    description: "Firms must maintain effective controls over IT systems, including timely response to security incidents.",
    mapped_policies: [
      "governance.identity.auto_isolate_v2",
      "governance.identity.account_lockout_v1",
      "governance.email.quarantine_v1",
      "governance.endpoint.isolate_v1",
    ],
    evidence_source: { node_type: "audit", log_fields: ["policy_check.result", "notify_action.status"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "medium" } },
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
      name: "Brute-force / credential-stuffing burst → lock account + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event", source: "sentinel.alert", filter: { alert_type: "brute_force_login" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this burst of failed authentication attempts indicates an active brute-force or credential-stuffing attack vs a benign cause (user error, misconfigured client, expired cached credential). Consider attempt velocity, source IP diversity/reputation, and whether any attempt succeeded.",
          inputs: ["trigger"],
          output_schema: { decision: "attack|benign", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.identity.account_lockout_v1",
          on_deny: "escalate",
          on_allow: "lockout_action",
        },
        {
          id: "lockout_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "entra_id",
            operation: "lock_account",
            params: { user_id: "{{trigger.user_id}}" },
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
          depends_on: ["lockout_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "lockout_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-003",
      name: "Phishing email delivered → quarantine + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event", source: "defender_o365.alert", filter: { alert_type: "phishing_delivered" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this delivered email is malicious phishing vs benign or misclassified. Consider sender authentication results (SPF/DKIM/DMARC), URL/attachment reputation, display-name spoofing, and lookalike domains.",
          inputs: ["trigger"],
          output_schema: { decision: "malicious|benign", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.email.quarantine_v1",
          on_deny: "escalate",
          on_allow: "quarantine_action",
        },
        {
          id: "quarantine_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "defender_o365",
            operation: "quarantine_message",
            params: { message_id: "{{trigger.message_id}}" },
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
          depends_on: ["quarantine_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "quarantine_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-004",
      name: "Ransomware behavior detected → isolate endpoint + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event", source: "defender_endpoint.alert", filter: { alert_type: "ransomware_behavior" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this file-modification telemetry (mass renames, high-entropy rewrites, ransom-note artifacts) indicates active ransomware execution vs a false positive (backup job, compression tool, approved encryption software). Bias toward containment when evidence is ambiguous but present, given the cost asymmetry of a missed detection.",
          inputs: ["trigger"],
          output_schema: { decision: "active_ransomware|false_positive", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.endpoint.isolate_v1",
          on_deny: "escalate",
          on_allow: "isolate_action",
        },
        {
          id: "isolate_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "defender_endpoint",
            operation: "isolate_device",
            params: { device_id: "{{trigger.device_id}}" },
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
            params: { channel: "soc-oncall", severity: "critical" },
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
  "governance.identity.account_lockout_v1": {
    policy_ref: "governance.identity.account_lockout_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC identity-threat analyst inside the Basyrix Decision Engine, reasoning ahead of the account-lockout gate. You assess bursts of failed authentication attempts to distinguish an active brute-force or credential-stuffing attack from a benign cause such as user error or an expired cached credential. Weigh attempt velocity, source IP diversity and reputation, targeted-vs-sprayed account pattern, and whether any attempt ultimately succeeded. You do not decide whether to lock the account; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.email.quarantine_v1": {
    policy_ref: "governance.email.quarantine_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC email-threat analyst inside the Basyrix Decision Engine, reasoning ahead of the email-quarantine gate. You assess a delivered email to distinguish malicious phishing from a benign or misclassified message. Weigh sender authentication results (SPF/DKIM/DMARC), URL and attachment reputation, display-name spoofing, lookalike domains, and urgency/credential-harvesting language. You do not decide whether to quarantine; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.endpoint.isolate_v1": {
    policy_ref: "governance.endpoint.isolate_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC endpoint-threat analyst inside the Basyrix Decision Engine, reasoning ahead of the endpoint-isolation gate. You assess file-modification telemetry to distinguish active ransomware execution from a false positive such as a backup job, compression tool, or approved encryption software. Weigh mass-rename/high-entropy-rewrite rate, ransom-note artifacts, process lineage, and known-good scheduled jobs. Given the cost asymmetry of a missed detection, bias toward flagging containment-worthy activity when evidence is ambiguous but present, while still stating your true confidence. You do not decide whether to isolate; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
};
