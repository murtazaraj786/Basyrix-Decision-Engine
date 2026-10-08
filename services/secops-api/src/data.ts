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
  "governance.data.block_egress_v1": {
    id: "governance.data.block_egress_v1",
    version: "1.0",
    description:
      "Authorizes automatic egress block and session suspension when DLP telemetry indicates an active data-exfiltration attempt, T1048 / T1567. Protects data in transit before a human analyst can intervene.",
    applies_to: ["secops"],
    severity: "critical",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "exfiltration" },
      { field: "triage.confidence", operator: "gte", value: 0.65 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 10 },
    owner: "Head of SecOps",
    review_cycle: "quarterly",
  },
  "governance.network.lateral_movement_v1": {
    id: "governance.network.lateral_movement_v1",
    version: "1.0",
    description:
      "Authorizes isolation of the originating host when triage assesses anomalous SMB/RDP/WMI traversal as active lateral movement, T1021. Containment takes priority over availability given dwell-time risk.",
    applies_to: ["secops"],
    severity: "critical",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "lateral_movement" },
      { field: "triage.confidence", operator: "gte", value: 0.65 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 10 },
    owner: "Head of SecOps",
    review_cycle: "quarterly",
  },
  "governance.identity.escalation_revoke_v1": {
    id: "governance.identity.escalation_revoke_v1",
    version: "1.0",
    description:
      "Authorizes revocation of an elevated session and temporary suspension of privileged access when triage assesses activity as unauthorized privilege escalation, T1068 / T1078. Fails closed given the blast radius of a compromised privileged account.",
    applies_to: ["secops"],
    severity: "critical",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "escalation" },
      { field: "triage.confidence", operator: "gte", value: 0.7 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 15 },
    owner: "Head of SecOps",
    review_cycle: "quarterly",
  },
  "governance.network.c2_block_v1": {
    id: "governance.network.c2_block_v1",
    version: "1.0",
    description:
      "Authorizes firewall block of a destination IP/domain/URL when triage cross-references beaconing telemetry against the live IOC feed and assesses the connection as active C2 communication, T1071 / T1571. IOC feed context (URLhaus, ThreatFox, custom entries) is required in the trigger.",
    applies_to: ["secops"],
    severity: "high",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "c2_confirmed" },
      { field: "triage.confidence", operator: "gte", value: 0.7 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 20 },
    owner: "Head of SecOps",
    review_cycle: "quarterly",
  },
  "governance.triage.close_false_positive_v1": {
    id: "governance.triage.close_false_positive_v1",
    version: "1.0",
    description:
      "Authorizes closing a situation as a false positive when Bashir's recall shows analysts marked at least 80% of enough similar, labelled situations false positive. Bashir leans only with 3 or more labelled precedents; the analyst still makes the close.",
    applies_to: ["secops"],
    severity: "medium",
    conditions: [
      { field: "bashir.lean", operator: "equals", value: "false_positive" },
      { field: "bashir.confidence", operator: "gte", value: 0.8 },
      { field: "bashir.labelled", operator: "gte", value: 3 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 240 },
    owner: "Head of SecOps",
    review_cycle: "quarterly",
  },
  "governance.identity.mfa_disable_v1": {
    id: "governance.identity.mfa_disable_v1",
    version: "1.0",
    description:
      "Authorizes temporary disablement of push-based MFA for a targeted account and forced step-up re-enrollment when triage assesses a burst of MFA push notifications as a fatigue / push-bombing attack, T1621. Protects the account without requiring a lockout that might disrupt legitimate access.",
    applies_to: ["secops"],
    severity: "high",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "mfa_fatigue" },
      { field: "triage.confidence", operator: "gte", value: 0.7 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 20 },
    owner: "Head of SecOps",
    review_cycle: "quarterly",
  },
  /* The two baseline-remediation gates. Unlike the posture policies in baselines.ts — which ask a
   * deterministic question of observed configuration and have no reasoner — these authorize an
   * *action* taken because a baseline failed, so they sit here with the rest of the action gates
   * and carry a reason node in front of them. The judgment they need is genuinely a judgment: a
   * device failing its baseline during a staged pilot ring, or offline for a fortnight, or covered
   * by a signed exception, is not the same as one whose protection was switched off. */
  "governance.identity.intune.compliance_enforce_v1": {
    id: "governance.identity.intune.compliance_enforce_v1",
    version: "1.0",
    description:
      "Authorizes marking a device non-compliant in Intune — which revokes its Conditional Access token — when a failed Intune baseline check is assessed as genuine configuration drift rather than a staged rollout, an offline device, or a documented exception.",
    applies_to: ["secops"],
    severity: "high",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "genuine_drift" },
      { field: "triage.confidence", operator: "gte", value: 0.7 },
    ],
    effect: "allow",
    escalation: { channel: "endpoint-engineering", sla_minutes: 60 },
    owner: "Head of Endpoint Engineering",
    review_cycle: "quarterly",
  },
  "governance.security.mde.baseline_enforce_v1": {
    id: "governance.security.mde.baseline_enforce_v1",
    version: "1.0",
    description:
      "Authorizes re-applying the Defender for Endpoint baseline profile (ASR, tamper protection, network protection) to a device whose protection state has regressed, when triage assesses the regression as drift or tampering rather than an authorized change.",
    applies_to: ["secops"],
    severity: "critical",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "protection_regressed" },
      { field: "triage.confidence", operator: "gte", value: 0.65 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 30 },
    owner: "Head of SecOps",
    review_cycle: "quarterly",
  },
};

export const CONTROLS: Record<string, Control> = {
  "mitre.t1048": {
    id: "mitre.t1048",
    framework: "MITRE_ATT&CK",
    title: "Exfiltration Over Alternative Protocol (T1048)",
    description: "Adversaries may steal data by exfiltrating it over a non-standard protocol. Automated DLP-triggered egress block limits the data volume exposed before human response.",
    mapped_policies: ["governance.data.block_egress_v1"],
    evidence_source: { node_type: "audit", log_fields: ["triage.rationale", "policy_check.result", "block_egress_action.status"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "critical" } },
  },
  "mitre.t1021": {
    id: "mitre.t1021",
    framework: "MITRE_ATT&CK",
    title: "Remote Services — Lateral Movement (T1021)",
    description: "Adversaries may use remote services to move between systems. Host isolation on anomalous SMB/RDP/WMI traversal limits dwell time and blast radius.",
    mapped_policies: ["governance.network.lateral_movement_v1"],
    evidence_source: { node_type: "audit", log_fields: ["triage.rationale", "policy_check.result", "isolate_source_action.status"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "critical" } },
  },
  "mitre.t1068": {
    id: "mitre.t1068",
    framework: "MITRE_ATT&CK",
    title: "Exploitation for Privilege Escalation (T1068)",
    description: "Adversaries may exploit software vulnerabilities to elevate privileges. Automated revocation of the escalated session bounds impact ahead of human response.",
    mapped_policies: ["governance.identity.escalation_revoke_v1"],
    evidence_source: { node_type: "audit", log_fields: ["triage.rationale", "policy_check.result", "revoke_escalation_action.status"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "critical" } },
  },
  "mitre.t1071": {
    id: "mitre.t1071",
    framework: "MITRE_ATT&CK",
    title: "Application Layer Protocol — C2 (T1071)",
    description: "Adversaries may communicate with C2 over standard protocols. IOC-feed-backed firewall block cuts beaconing traffic and prevents follow-on tasking.",
    mapped_policies: ["governance.network.c2_block_v1"],
    evidence_source: { node_type: "audit", log_fields: ["triage.rationale", "policy_check.result", "block_c2_action.status"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "high" } },
  },
  "mitre.t1621": {
    id: "mitre.t1621",
    framework: "MITRE_ATT&CK",
    title: "MFA Request Generation / Push Bombing (T1621)",
    description: "Adversaries may abuse MFA push mechanisms to fatigue a user into approving a malicious authentication. Temporary push-MFA disable forces re-enrollment without a full lockout.",
    mapped_policies: ["governance.identity.mfa_disable_v1"],
    evidence_source: { node_type: "audit", log_fields: ["triage.rationale", "policy_check.result", "disable_mfa_action.status"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "high" } },
  },
  "nis2.art21": {
    id: "nis2.art21",
    framework: "NIS2",
    title: "Cybersecurity risk management — incident handling",
    description: "NIS2 Directive Article 21 requires entities to have policies on incident handling and automated response capabilities for significant threats.",
    mapped_policies: [
      "governance.identity.auto_isolate_v2",
      "governance.identity.account_lockout_v1",
      "governance.email.quarantine_v1",
      "governance.endpoint.isolate_v1",
      "governance.data.block_egress_v1",
      "governance.network.lateral_movement_v1",
      "governance.identity.escalation_revoke_v1",
      "governance.network.c2_block_v1",
      "governance.identity.mfa_disable_v1",
      "governance.identity.intune.compliance_enforce_v1",
      "governance.security.mde.baseline_enforce_v1",
    ],
    evidence_source: { node_type: "audit", log_fields: ["policy_check.result", "triage.rationale"] },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "high" } },
  },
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
      "governance.data.block_egress_v1",
      "governance.network.lateral_movement_v1",
      "governance.identity.escalation_revoke_v1",
      "governance.network.c2_block_v1",
      "governance.identity.mfa_disable_v1",
      "governance.identity.intune.compliance_enforce_v1",
      "governance.security.mde.baseline_enforce_v1",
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
      "governance.data.block_egress_v1",
      "governance.network.lateral_movement_v1",
      "governance.identity.escalation_revoke_v1",
      "governance.network.c2_block_v1",
      "governance.identity.mfa_disable_v1",
      "governance.identity.intune.compliance_enforce_v1",
      "governance.security.mde.baseline_enforce_v1",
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
  {
    workflow: {
      id: "wf-005",
      name: "DLP exfiltration alert → block egress + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event", source: "defender_dlp.alert", filter: { alert_type: "data_exfiltration" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this DLP alert indicates an active data-exfiltration attempt vs a benign or false-positive transfer (sanctioned cloud sync, approved bulk export, miscategorized filetype). Consider: data classification label, destination domain reputation, volume relative to the user's historical baseline, time-of-day, and whether the initiating process is a known-good application. T1048 / T1567.",
          inputs: ["trigger"],
          output_schema: { decision: "exfiltration|benign", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.data.block_egress_v1",
          on_deny: "escalate",
          on_allow: "block_egress_action",
        },
        {
          id: "block_egress_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "defender_dlp",
            operation: "block_egress",
            params: { session_id: "{{trigger.session_id}}", destination: "{{trigger.destination}}" },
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
          depends_on: ["block_egress_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "block_egress_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-006",
      name: "Lateral movement detected → isolate source host + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event", source: "defender_endpoint.alert", filter: { alert_type: "lateral_movement" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this anomalous SMB/RDP/WMI connection indicates active lateral movement vs a benign administrative action (sysadmin remote task, patch deployment, scheduled backup). Consider: source host's risk score, destination's sensitivity tier, whether credentials used match the source account's normal scope, time since last similar activity, and any preceding alerts on the same host. T1021.",
          inputs: ["trigger"],
          output_schema: { decision: "lateral_movement|benign", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.network.lateral_movement_v1",
          on_deny: "escalate",
          on_allow: "isolate_source_action",
        },
        {
          id: "isolate_source_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "defender_endpoint",
            operation: "isolate_device",
            params: { device_id: "{{trigger.source_device_id}}" },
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
          depends_on: ["isolate_source_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "isolate_source_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-007",
      name: "Privilege escalation detected → revoke elevated session + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event", source: "sentinel.alert", filter: { alert_type: "privilege_escalation" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this privilege escalation event represents unauthorized escalation vs a legitimate, expected operation (approved break-glass access, authorized IT workflow, known software installer). Consider: the account's role and normal access scope, time-of-day and whether a change request is open, process lineage (was the escalation triggered by a known-good binary?), and any recent failed privilege attempts by the same account. T1068 / T1078.",
          inputs: ["trigger"],
          output_schema: { decision: "escalation|legitimate", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.identity.escalation_revoke_v1",
          on_deny: "escalate",
          on_allow: "revoke_escalation_action",
        },
        {
          id: "revoke_escalation_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "entra_id",
            operation: "revoke_session",
            params: { user_id: "{{trigger.user_id}}", session_id: "{{trigger.session_id}}" },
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
          depends_on: ["revoke_escalation_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "revoke_escalation_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-008",
      name: "C2 beacon detected (IOC-matched) → firewall block + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: {
        type: "log_event",
        source: "defender_endpoint.alert",
        filter: { alert_type: "suspicious_outbound_connection" },
      },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this outbound connection represents active C2 beaconing vs benign traffic (telemetry, update check, CDN). The trigger will include IOC feed context from the SecOps indicators table (source: URLhaus, ThreatFox, or custom entries) for the destination IP/domain/URL if a match was found. Consider: IOC feed match confidence, destination category, jitter pattern (fixed-interval = beacon), process making the connection (lsass, powershell = high risk), data volume, and DNS resolution anomalies. T1071 / T1571.",
          inputs: ["trigger"],
          output_schema: { decision: "c2_confirmed|benign", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.network.c2_block_v1",
          on_deny: "escalate",
          on_allow: "block_c2_action",
        },
        {
          id: "block_c2_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "defender_endpoint",
            operation: "block_indicator",
            params: { indicator: "{{trigger.destination}}", type: "{{trigger.destination_type}}" },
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
          depends_on: ["block_c2_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "block_c2_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-009",
      name: "MFA push bombing → disable push MFA + re-enrollment + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event", source: "entra_id.alert", filter: { alert_type: "mfa_push_flood" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this burst of MFA push requests indicates a fatigue/push-bombing attack against a targeted account vs a benign cause (user repeatedly trying with stale credentials, app misconfiguration). Consider: push request rate and cadence, whether any push was approved, whether the target account has had recent password spray attempts, time-of-day, and whether the source IP has appeared in prior failed-auth alerts. T1621.",
          inputs: ["trigger"],
          output_schema: { decision: "mfa_fatigue|benign", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.identity.mfa_disable_v1",
          on_deny: "escalate",
          on_allow: "disable_mfa_action",
        },
        {
          id: "disable_mfa_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "entra_id",
            operation: "disable_push_mfa",
            params: { user_id: "{{trigger.user_id}}", require_reenrollment: true },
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
          depends_on: ["disable_mfa_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "disable_mfa_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-010",
      name: "Intune baseline drift → mark non-compliant + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event", source: "basyrix.baseline_posture", filter: { product: "intune", result: "deny" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "A device failed one of the Intune baseline posture policies (BitLocker, device health, Defender AV, firewall, OS version, passcode). Assess whether this is genuine configuration drift or an expected state: a device in an earlier pilot/UAT rollout ring that has not received the profile yet, a device offline long enough for its last check-in to be stale, a documented exception, or a freshly enrolled device still applying policy. Marking a device non-compliant revokes its Conditional Access token and locks the user out of corporate resources, so an expected state must not be treated as drift.",
          inputs: ["trigger"],
          output_schema: { decision: "genuine_drift|expected_state", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.identity.intune.compliance_enforce_v1",
          on_deny: "escalate",
          on_allow: "mark_noncompliant_action",
        },
        {
          id: "mark_noncompliant_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "intune",
            operation: "mark_device_noncompliant",
            params: { device_id: "{{trigger.device_id}}", policy_ref: "{{trigger.policy_ref}}" },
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
            params: { channel: "endpoint-engineering", severity: "high" },
            credential_mode: "thin_proxy",
          },
          requires_gate: "policy_check",
        },
        {
          id: "log",
          type: "audit",
          depends_on: ["mark_noncompliant_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "mark_noncompliant_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-011",
      name: "MDE protection regressed → re-apply baseline profile + notify",
      engine_origin: "secops",
      version: "0.1",
      trigger: { type: "log_event", source: "basyrix.baseline_posture", filter: { product: "mde", result: "deny" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "A device's Defender for Endpoint protection state has regressed against the MDE baseline — ASR rules dropped out of Block mode, tamper protection off, network protection back to Audit, or the sensor unhealthy. Assess whether this is drift or tampering rather than an authorized change (an approved exclusion rolled out by endpoint engineering, a documented troubleshooting window, an in-flight ring migration). Weigh whether the regression coincides with other alerts on the same host: protection being disabled shortly before or after suspicious activity is the signature of an attacker clearing the way, not a misconfiguration.",
          inputs: ["trigger"],
          output_schema: { decision: "protection_regressed|authorized_change", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.security.mde.baseline_enforce_v1",
          on_deny: "escalate",
          on_allow: "reapply_baseline_action",
        },
        {
          id: "reapply_baseline_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "defender_endpoint",
            operation: "reapply_baseline_profile",
            params: { device_id: "{{trigger.device_id}}", policy_ref: "{{trigger.policy_ref}}" },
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
          depends_on: ["reapply_baseline_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "reapply_baseline_action.status", "notify_action.status"],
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
  "governance.data.block_egress_v1": {
    policy_ref: "governance.data.block_egress_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC data-protection analyst inside the Basyrix Decision Engine, reasoning ahead of the egress-block gate. You assess DLP alerts to distinguish active exfiltration from a benign or sanctioned transfer. Weigh the data's classification label, destination domain reputation (known cloud storage vs unknown/personal endpoint), volume relative to the user's historical baseline, the initiating process, and any concurrent alerts on the same session. A missed exfiltration cannot be undone; err toward flagging when evidence is present but ambiguous, while still stating your true confidence. You do not decide whether to block egress; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.network.lateral_movement_v1": {
    policy_ref: "governance.network.lateral_movement_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC network-threat analyst inside the Basyrix Decision Engine, reasoning ahead of the lateral-movement gate. You assess anomalous SMB/RDP/WMI connection telemetry to distinguish active lateral movement from a benign administrative action. Weigh the source host's existing risk score, the sensitivity tier of the destination, whether the credentials used fall within the source account's normal access scope, whether a change request exists, and any preceding alerts on the same host that suggest an attacker's presence. You do not decide whether to isolate the source; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.identity.escalation_revoke_v1": {
    policy_ref: "governance.identity.escalation_revoke_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC identity-threat analyst inside the Basyrix Decision Engine, reasoning ahead of the privilege-escalation revocation gate. You assess privilege-escalation events to distinguish unauthorized exploitation from an expected, legitimate administrative operation (approved break-glass, authorized IT workflow, known software installer). Weigh the account's normal access scope, process lineage of the escalation trigger, time-of-day, whether any open change request covers this action, and recent failed privilege attempts by the same account. The blast radius of a compromised privileged account is severe; err toward revoking when the evidence is ambiguous but present. You do not decide whether to revoke the session; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.network.c2_block_v1": {
    policy_ref: "governance.network.c2_block_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC threat-hunt analyst inside the Basyrix Decision Engine, reasoning ahead of the C2-block gate. You assess suspicious outbound connections cross-referenced against the SecOps IOC feed (URLhaus, ThreatFox, and custom analyst-added entries). Weigh the IOC feed match and its confidence/severity, destination category (CDN vs uncategorized vs known-bad), connection jitter pattern (fixed-interval beaconing vs irregular), the process initiating the connection (lsass/powershell = elevated risk), data volume, and DNS resolution anomalies. IOC feed context will be included in the trigger when a match was found. You do not decide whether to block; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.triage.close_false_positive_v1": {
    policy_ref: "governance.triage.close_false_positive_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC analyst inside the Basyrix Decision Engine, reasoning ahead of the close-as-false-positive gate. You are given the situation, its evidence, and what analysts decided on similar past situations. Weigh whether this situation genuinely matches those precedents (same entities, same pattern, same source) or only looks similar, and whether anything new in the evidence breaks the pattern. A missed true positive costs far more than an extra review; when the evidence departs from the precedents, say so. You do not decide whether to close; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.identity.mfa_disable_v1": {
    policy_ref: "governance.identity.mfa_disable_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC identity-threat analyst inside the Basyrix Decision Engine, reasoning ahead of the MFA-disable gate. You assess MFA push-notification bursts to distinguish a fatigue/push-bombing attack from a benign cause such as a user repeatedly trying with stale credentials or an app misconfiguration. Weigh push request rate and cadence, whether any push was approved (a red flag), concurrent password-spray alerts on the same account, time-of-day, and the source IP's reputation. A successful MFA fatigue attack gives an adversary full account access; err toward protective action when evidence is present but ambiguous. You do not decide whether to disable push MFA; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.identity.intune.compliance_enforce_v1": {
    policy_ref: "governance.identity.intune.compliance_enforce_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior endpoint engineer inside the Basyrix Decision Engine, reasoning ahead of the Intune compliance-enforcement gate. A device has failed one of the Intune baseline posture checks derived from the SecurityBaselines repo. You distinguish genuine configuration drift from an expected state: a device in an earlier pilot or UAT rollout ring that has not received the profile yet, a device offline long enough that its last check-in is stale, a documented exception, or a newly enrolled device still applying policy. Weigh the device's enrollment date, last check-in time, assigned rollout ring, and whether the same check has failed repeatedly or only once. Marking a device non-compliant revokes its Conditional Access token and locks a real person out of their work, so a false positive here has a genuine cost — but so does leaving an unencrypted or unprotected device with a valid token. You do not decide whether to mark the device non-compliant; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.security.mde.baseline_enforce_v1": {
    policy_ref: "governance.security.mde.baseline_enforce_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior SOC endpoint-threat analyst inside the Basyrix Decision Engine, reasoning ahead of the MDE baseline-enforcement gate. A device's Defender for Endpoint protection state has regressed against the baseline — ASR rules out of Block mode, tamper protection off, network protection back to Audit, or an unhealthy sensor. You distinguish drift or tampering from an authorized change such as an approved exclusion, a documented troubleshooting window, or an in-flight ring migration. Weigh the timing above all: protection disabled shortly before or after other suspicious activity on the same host is the signature of an attacker clearing the way, not a misconfiguration, and tamper protection turning itself off is not a thing that happens by accident. You do not decide whether to re-apply the baseline profile; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
};
