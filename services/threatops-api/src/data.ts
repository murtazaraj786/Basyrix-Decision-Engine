import type { Control, Policy, ReasonerConfig, WorkflowDocument } from "./engine";

export const POLICIES: Record<string, Policy> = {
  "governance.threatops.credential_exposure_response_v1": {
    id: "governance.threatops.credential_exposure_response_v1",
    version: "1.0",
    description:
      "Authorizes a forced credential reset + session revocation when a dark-web or breach-repository finding is assessed as a confirmed, still-valid exposure of a monitored employee credential.",
    applies_to: ["threatops"],
    severity: "critical",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "confirmed_exposure" },
      { field: "triage.confidence", operator: "gte", value: 0.7 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 30 },
    owner: "Head of ThreatOps",
    review_cycle: "quarterly",
    mitre_attack_techniques: ["T1589.001", "T1078"],
  },
  "governance.threatops.ransomware_listing_response_v1": {
    id: "governance.threatops.ransomware_listing_response_v1",
    version: "1.0",
    description:
      "Authorizes incident creation + SOC/executive notification when a ransomware group's victim listing is assessed as a confirmed match to a monitored company, ahead of the group's negotiation deadline.",
    applies_to: ["threatops"],
    severity: "emergency",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "confirmed_victim" },
      { field: "triage.confidence", operator: "gte", value: 0.65 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 15 },
    owner: "Head of ThreatOps",
    review_cycle: "quarterly",
    mitre_attack_techniques: ["T1486"],
  },
  "governance.threatops.iab_listing_response_v1": {
    id: "governance.threatops.iab_listing_response_v1",
    version: "1.0",
    description:
      "Authorizes revocation of the exposed access path when an Initial Access Broker marketplace listing is assessed as a credible, specific match to a monitored remote-access asset (VPN, RDP, Citrix, cloud tenant).",
    applies_to: ["threatops"],
    severity: "critical",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "credible_listing" },
      { field: "triage.confidence", operator: "gte", value: 0.6 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 30 },
    owner: "Head of ThreatOps",
    review_cycle: "quarterly",
    mitre_attack_techniques: ["T1133"],
  },
  "governance.threatops.cloud_credential_leak_response_v1": {
    id: "governance.threatops.cloud_credential_leak_response_v1",
    version: "1.0",
    description:
      "Authorizes immediate revocation of a leaked cloud credential (AWS key, Azure client secret, GCP service account, GitHub PAT, etc.) when it is assessed as live and matching a monitored cloud asset, ahead of automated abuse.",
    applies_to: ["threatops"],
    severity: "emergency",
    conditions: [
      { field: "triage.decision", operator: "equals", value: "valid_cloud_credential" },
      { field: "triage.confidence", operator: "gte", value: 0.75 },
    ],
    effect: "allow",
    escalation: { channel: "soc-oncall", sla_minutes: 10 },
    owner: "Head of ThreatOps",
    review_cycle: "quarterly",
    mitre_attack_techniques: ["T1552.001", "T1078.004"],
  },
};

export const CONTROLS: Record<string, Control> = {
  "soc2.cc7.2": {
    id: "soc2.cc7.2",
    framework: "SOC2",
    title: "CC7.2 — Detection of security events",
    description:
      "The entity monitors system components and the operation of controls to detect anomalies indicative of security events, including compromised credentials and external threat activity.",
    mapped_policies: [
      "governance.threatops.credential_exposure_response_v1",
      "governance.threatops.ransomware_listing_response_v1",
      "governance.threatops.iab_listing_response_v1",
      "governance.threatops.cloud_credential_leak_response_v1",
    ],
    evidence_source: {
      node_type: "audit",
      log_fields: ["triage.rationale", "policy_check.result", "notify_action.status"],
    },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "high" } },
  },
  "iso27001.a5.7": {
    id: "iso27001.a5.7",
    framework: "ISO27001",
    title: "A.5.7 — Threat intelligence",
    description:
      "Information relating to information security threats is collected and analysed to produce threat intelligence, which informs and prioritises the organisation's response.",
    mapped_policies: [
      "governance.threatops.credential_exposure_response_v1",
      "governance.threatops.ransomware_listing_response_v1",
      "governance.threatops.iab_listing_response_v1",
      "governance.threatops.cloud_credential_leak_response_v1",
    ],
    evidence_source: {
      node_type: "audit",
      log_fields: ["triage.rationale", "policy_check.result"],
    },
    evaluation: "continuous",
    drift_detection: { evaluation_window_minutes: 1440, on_drift: { channel: "soc-oncall", severity: "medium" } },
  },
};

export const WORKFLOW_DOCUMENTS: WorkflowDocument[] = [
  {
    workflow: {
      id: "wf-001",
      name: "Leaked employee credential exposure → force reset + notify",
      engine_origin: "threatops",
      version: "0.1",
      trigger: { type: "log_event", source: "threatops.finding", filter: { category: "credential_leak" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this leaked email/credential pair represents a confirmed, still-valid exposure of a monitored employee account, vs a stale credential (already rotated), a decoy/honeypot entry, or a mismatched lookalike email. Consider the source's freshness, the credential format, and whether the matched asset is an active employee identity.",
          inputs: ["trigger"],
          output_schema: { decision: "confirmed_exposure|stale_or_invalid", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.threatops.credential_exposure_response_v1",
          on_deny: "escalate",
          on_allow: "reset_action",
        },
        {
          id: "reset_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "entra_id",
            operation: "force_credential_reset",
            params: { user_email: "{{trigger.employee_email}}" },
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
          depends_on: ["reset_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "reset_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-002",
      name: "Ransomware group victim listing → confirm → incident + notify",
      engine_origin: "threatops",
      version: "0.1",
      trigger: { type: "log_event", source: "threatops.finding", filter: { category: "ransomware_listing" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this ransomware group leak-site posting genuinely names the monitored company as a victim, vs a name collision with an unrelated company, an unconfirmed rumor, or a copycat/hoax claim. Consider the group's track record for false claims, whether proof files or negotiation status corroborate the listing, and the specificity of identifying details.",
          inputs: ["trigger"],
          output_schema: { decision: "confirmed_victim|unconfirmed", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.threatops.ransomware_listing_response_v1",
          on_deny: "escalate",
          on_allow: "incident_action",
        },
        {
          id: "incident_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "itsm",
            operation: "create_incident",
            params: { severity: "critical", source: "threatops.ransomware_monitor" },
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
            params: { channel: "soc-oncall", severity: "emergency" },
            credential_mode: "thin_proxy",
          },
          requires_gate: "policy_check",
        },
        {
          id: "log",
          type: "audit",
          depends_on: ["incident_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "incident_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-003",
      name: "Initial Access Broker listing → assess → revoke exposed access + notify",
      engine_origin: "threatops",
      version: "0.1",
      trigger: { type: "log_event", source: "threatops.finding", filter: { category: "iab_listing" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this marketplace listing selling remote access (VPN, RDP, Citrix, SSH, VMware, cloud console) is a credible, specific match to a monitored asset, vs a vague or unverifiable claim, an already-patched/rotated access path, or a listing for an unrelated organization. Consider the seller's reputation, the specificity of identifying details (hostnames, product versions, account counts), and asking price consistency with genuine access.",
          inputs: ["trigger"],
          output_schema: { decision: "credible_listing|not_credible", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.threatops.iab_listing_response_v1",
          on_deny: "escalate",
          on_allow: "revoke_action",
        },
        {
          id: "revoke_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "identity_provider",
            operation: "revoke_access",
            params: { asset_id: "{{trigger.matched_asset_id}}" },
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
          depends_on: ["revoke_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "revoke_action.status", "notify_action.status"],
        },
      ],
    },
  },
  {
    workflow: {
      id: "wf-004",
      name: "Leaked cloud credential → validate → revoke + notify",
      engine_origin: "threatops",
      version: "0.1",
      trigger: { type: "log_event", source: "threatops.finding", filter: { category: "cloud_credential_leak" } },
      nodes: [
        {
          id: "triage",
          type: "reason",
          depends_on: [],
          prompt:
            "Assess whether this exposed cloud credential (AWS access key, Azure client secret, GCP service account key, Kubernetes secret, Terraform variable, Vault token, GitHub/GitLab token, JWT, etc.) is live and matches a monitored cloud tenant/account/org, vs an expired credential, a documentation example, or a test/sandbox key with no production access. Consider the key format's account/tenant identifiers against the monitored asset inventory and the repository or paste site's context.",
          inputs: ["trigger"],
          output_schema: { decision: "valid_cloud_credential|invalid_or_expired", confidence: "float" },
          rationale_required: true,
        },
        {
          id: "policy_check",
          type: "gate",
          depends_on: ["triage"],
          policy_ref: "governance.threatops.cloud_credential_leak_response_v1",
          on_deny: "escalate",
          on_allow: "revoke_action",
        },
        {
          id: "revoke_action",
          type: "action",
          depends_on: ["policy_check"],
          connector: {
            mode: "native",
            target: "cloud_iam",
            operation: "revoke_credential",
            params: { credential_id: "{{trigger.credential_id}}" },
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
            params: { channel: "soc-oncall", severity: "emergency" },
            credential_mode: "thin_proxy",
          },
          requires_gate: "policy_check",
        },
        {
          id: "log",
          type: "audit",
          depends_on: ["revoke_action", "notify_action"],
          log_fields: ["triage.rationale", "policy_check.result", "revoke_action.status", "notify_action.status"],
        },
      ],
    },
  },
];

export const DEFAULT_SYSTEM_PROMPT =
  "You are the reasoning layer of the Basyrix Decision Engine. You assess events and produce a structured decision with a confidence score and a rationale. You do not authorize actions — a deterministic policy gate downstream decides that. Be precise, state only what the evidence supports, and never omit the rationale.";

export const REASONERS: Record<string, ReasonerConfig> = {
  "governance.threatops.credential_exposure_response_v1": {
    policy_ref: "governance.threatops.credential_exposure_response_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior threat intelligence analyst inside the Basyrix Decision Engine, reasoning ahead of the credential-exposure response gate. You assess dark-web, breach-repository, and stealer-log findings to distinguish a confirmed, still-valid exposure of a monitored employee credential from a stale, already-rotated, or mismatched entry. Weigh the source's collection date, credential format and completeness (password vs hash vs cookie/session token), and whether the account is confirmed active in the monitored asset inventory. You do not decide whether to force a reset; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.threatops.ransomware_listing_response_v1": {
    policy_ref: "governance.threatops.ransomware_listing_response_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior ransomware threat intelligence analyst inside the Basyrix Decision Engine, reasoning ahead of the ransomware-listing response gate. You assess leak-site victim postings to distinguish a confirmed match to a monitored company from a name collision, unconfirmed rumor, or copycat/hoax claim. Weigh the threat actor's historical claim accuracy, corroborating proof files or negotiation-status detail, and the specificity of identifying information in the posting. You do not decide whether to open an incident; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.threatops.iab_listing_response_v1": {
    policy_ref: "governance.threatops.iab_listing_response_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior threat intelligence analyst inside the Basyrix Decision Engine specializing in initial-access-broker marketplaces, reasoning ahead of the IAB-listing response gate. You assess listings selling remote access (VPN, RDP, Citrix, SSH, VMware, Palo Alto, Cisco, Azure, AWS, Okta, Entra ID, Duo) to distinguish a credible, specific match to a monitored asset from a vague, unverifiable, or already-remediated claim. Weigh the seller's marketplace reputation and history, specificity of technical detail, and consistency of the asking price with genuine access of that kind. You do not decide whether to revoke access; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
  "governance.threatops.cloud_credential_leak_response_v1": {
    policy_ref: "governance.threatops.cloud_credential_leak_response_v1",
    max_tokens: 2048,
    system_prompt:
      "You are a senior cloud security threat intelligence analyst inside the Basyrix Decision Engine, reasoning ahead of the cloud-credential-leak response gate. You assess exposed cloud credentials (AWS keys, Azure client secrets, GCP service accounts, Kubernetes secrets, Terraform variables, Vault tokens, Docker registry credentials, GitHub/GitLab tokens, JWTs) found in public repositories or paste sites to distinguish a live credential matching a monitored cloud tenant from an expired, example, or sandboxed key. Weigh the credential format's embedded account/tenant identifiers against the monitored asset inventory, repository context (production code vs documentation/example), and commit recency. You do not decide whether to revoke the credential; a deterministic Policy-as-Code gate downstream authorizes that. Give your honest assessment with calibrated confidence and an evidence-based rationale.",
  },
};
