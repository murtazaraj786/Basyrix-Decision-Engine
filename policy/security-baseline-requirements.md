# Security Baseline Requirements

**Status: PARTIALLY BUILT — catalog and posture layer live in `services/secops-api/`**

This document tracks the required Basyrix Policy-as-Code baselines for the full Microsoft security stack. Each baseline will be expressed as a `policy/` entry following `policy-as-code.md` schema and mapped to compliance controls per `compliance-as-code.md`.

All baselines follow the fail-closed default: unresolvable policy → deny.

## What exists now

The baseline content itself was built out in a separate repo,
[SecurityBaselines](https://github.com/murtazaraj786/SecurityBaselines) — Intune,
Defender for Endpoint, Defender for Office 365, Defender for Cloud Apps and Purview,
one folder per product. Basyrix consumes it rather than duplicating it:

- **Catalog** — `scripts/build-baselines.mjs` extracts all 183 baseline files into
  `services/secops-api/src/baselines.generated.ts` with a sha256 and source path per file
  and the source repo's commit in the header. Committed, not read at runtime: the two
  repos deploy independently and a Worker has no filesystem.
- **Posture policies** — 24 hand-authored fail-closed policies in
  `services/secops-api/src/baselines.ts`, covering the P0/P1 items below that
  SecurityBaselines actually ships content for. 106 of the 183 catalog items are claimed
  by one; the other 77 are reported as `unmapped`, not as covered.
- **Remediation gates** — `wf-010` (Intune drift → mark non-compliant) and `wf-011`
  (MDE protection regressed → re-apply baseline), each with a reason node in front of the
  gate, because "genuine drift vs staged rollout" is a judgment and not a config check.
- **Surfaces** — a Baselines tab in `app/monitor.html` (secops) and in `app/fabric.html`
  (deceng), both reaching `secops-api` through their frontend Worker's `SECOPS_API` binding.

Two deliberate omissions, both stated rather than quietly skipped:

1. **CIS control numbers are not asserted.** The framework mappings are NIST SP 800-53 R5,
   ISO/IEC 27001:2022 Annex A, DORA and NIS2. Section 3.3 below asks for CIS Azure
   Foundations; a CIS control number cited without the benchmark to hand is a citation
   that looks authoritative and isn't, so those stay open.
2. **Defender for Cloud (section 3) has no baseline.** SecurityBaselines has no MDC
   content, so asserting an MDC posture policy here would gate on a baseline that doesn't
   exist. An empty product is more honest than an empty policy.

Evidence today is **caller-supplied attestation, not observation** — `POST /baselines/evaluate`
takes the observed configuration in the request body, which is why it records the exact
context it was given alongside the verdict. The connector that replaces attestation with
observation is specified at the end of this document.

---

## Priority order

| Priority | Product | Baseline scope | Estimated effort |
|---|---|---|---|
| P0 | Microsoft Intune | Device compliance + config profiles | High |
| P0 | Microsoft Defender for Endpoint | ASR rules + EDR alerts | High |
| P1 | Microsoft Defender for Cloud | Recommendations + regulatory compliance | High |
| P1 | Microsoft Defender for Office 365 | Email security policies | Medium |
| P1 | Microsoft Defender for Cloud Apps | App governance + session policies | Medium |
| P2 | Microsoft Purview | Information protection + DLP | High |

---

## 1. Microsoft Intune

**Policy ref prefix:** `governance.identity.intune.*`

### 1.1 Windows Compliance Policies
- [ ] `intune.windows.compliance.bitlocker` — BitLocker encryption required
- [ ] `intune.windows.compliance.secure_boot` — Secure Boot enabled
- [ ] `intune.windows.compliance.code_integrity` — Code Integrity enabled
- [ ] `intune.windows.compliance.defender_enabled` — Microsoft Defender AV active and up to date
- [ ] `intune.windows.compliance.firewall_enabled` — Windows Firewall all profiles on
- [ ] `intune.windows.compliance.os_min_version` — Minimum OS version enforced
- [ ] `intune.windows.compliance.password_required` — Password complexity + expiry
- [ ] `intune.windows.compliance.encryption_at_rest` — Storage encryption at rest
- [ ] `intune.windows.compliance.jailbreak_detection` — Device health attestation clean

### 1.2 macOS Compliance Policies
- [ ] `intune.macos.compliance.filevault` — FileVault encryption required
- [ ] `intune.macos.compliance.gatekeeper` — Gatekeeper enabled
- [ ] `intune.macos.compliance.system_integrity_protection` — SIP enabled
- [ ] `intune.macos.compliance.os_min_version` — Minimum macOS version
- [ ] `intune.macos.compliance.firewall_enabled` — macOS firewall on
- [ ] `intune.macos.compliance.password_required` — Password required

### 1.3 iOS / Android BYOD
- [ ] `intune.ios.compliance.jailbreak_not_detected`
- [ ] `intune.ios.compliance.os_min_version`
- [ ] `intune.ios.compliance.pin_required`
- [ ] `intune.android.compliance.root_not_detected`
- [ ] `intune.android.compliance.google_play_protect`
- [ ] `intune.android.compliance.encryption_required`

### 1.4 Configuration Profiles
- [ ] `intune.config.windows.update_rings` — Windows Update ring assignments
- [ ] `intune.config.windows.defender_policy` — Defender AV policy baseline
- [ ] `intune.config.windows.edge_security` — Edge security baseline
- [ ] `intune.config.macos.software_updates` — macOS auto-update
- [ ] `intune.config.shared.wifi_profiles` — Corporate Wi-Fi profiles
- [ ] `intune.config.shared.vpn_profiles` — VPN configuration

### 1.5 App Protection Policies
- [ ] `intune.app_protection.ios.managed_apps` — MAM without enrollment
- [ ] `intune.app_protection.android.managed_apps`
- [ ] `intune.app_protection.office365.cut_copy_paste` — O365 data transfer restrictions
- [ ] `intune.app_protection.require_pin_for_access`

### 1.6 Conditional Access Integration
- [ ] `intune.ca.require_compliant_device` — Gate: device must pass compliance before token
- [ ] `intune.ca.require_hybrid_joined` — Hybrid Azure AD join requirement
- [ ] `intune.ca.mfa_required` — MFA for all cloud apps

---

## 2. Microsoft Defender for Endpoint (MDE / DFE)

**Policy ref prefix:** `governance.security.mde.*`

### 2.1 Attack Surface Reduction (ASR) Rules
- [ ] `mde.asr.block_office_macro_code` — Block Office applications from creating executable content
- [ ] `mde.asr.block_credential_stealing` — Block credential stealing from LSASS
- [ ] `mde.asr.block_script_obfuscation` — Block execution of potentially obfuscated scripts
- [ ] `mde.asr.block_untrusted_usb` — Block untrusted and unsigned processes from USB
- [ ] `mde.asr.block_office_child_processes` — Block Office apps from creating child processes
- [ ] `mde.asr.block_email_executable` — Block executable content from email client
- [ ] `mde.asr.block_wmi_persistence` — Block persistence through WMI event subscription
- [ ] `mde.asr.block_psexec_wmi_child` — Block process creation from PSExec and WMI

### 2.2 Tamper Protection
- [ ] `mde.tamper_protection.enabled` — Tamper protection on for all onboarded devices

### 2.3 Network Protection
- [ ] `mde.network_protection.mode` — Block mode (not Audit)
- [ ] `mde.network_protection.web_content_filtering` — Configured by category

### 2.4 Endpoint Detection & Response
- [ ] `mde.edr.onboarding_status` — All devices onboarded
- [ ] `mde.edr.alert_severity_routing` — Critical/High alerts trigger Basyrix gate
- [ ] `mde.edr.automated_investigation` — Auto-remediation enabled
- [ ] `mde.edr.live_response_enabled` — Live Response available for IR

### 2.5 Vulnerability Management
- [ ] `mde.tvm.critical_cve_remediation_sla` — Critical CVEs patched within 72h
- [ ] `mde.tvm.high_cve_remediation_sla` — High CVEs patched within 7d
- [ ] `mde.tvm.exposure_score_threshold` — Exposure score below defined threshold

### 2.6 Alert → Basyrix Gate Mapping
- [ ] `mde.alert_gate.ransomware_detected` — Auto-isolate device via Torq
- [ ] `mde.alert_gate.credential_theft` — Force password reset + MFA re-enroll
- [ ] `mde.alert_gate.lateral_movement` — Segment network via Basyrix workflow

---

## 3. Microsoft Defender for Cloud (MDC)

**Policy ref prefix:** `governance.cloud.mdc.*`

### 3.1 Security Recommendations
- [ ] `mdc.recommendations.secure_score_threshold` — Minimum secure score (e.g. ≥80%)
- [ ] `mdc.recommendations.critical_unhealthy` — Zero critical unhealthy resources
- [ ] `mdc.recommendations.mfa_on_subscriptions` — MFA enabled on all subscription owners
- [ ] `mdc.recommendations.storage_https_only` — All storage accounts HTTPS only
- [ ] `mdc.recommendations.sql_tde_enabled` — TDE on all SQL databases
- [ ] `mdc.recommendations.key_vault_soft_delete` — Key Vault soft-delete enabled
- [ ] `mdc.recommendations.no_public_ip_management` — Management ports not exposed
- [ ] `mdc.recommendations.disk_encryption` — All OS/data disks encrypted
- [ ] `mdc.recommendations.vulnerability_assessment_installed` — VA solution on all VMs

### 3.2 Defender Plans
- [ ] `mdc.plans.defender_for_servers` — P2 enabled on all production subscriptions
- [ ] `mdc.plans.defender_for_sql` — Enabled on all Azure SQL instances
- [ ] `mdc.plans.defender_for_storage` — Enabled on all storage accounts
- [ ] `mdc.plans.defender_for_containers` — Enabled for AKS / ACR
- [ ] `mdc.plans.defender_for_keyvault` — Enabled for Key Vault

### 3.3 Regulatory Compliance
- [ ] `mdc.compliance.cis_benchmark` — CIS Azure Foundations Benchmark
- [ ] `mdc.compliance.nist_sp_800_53` — NIST SP 800-53 R5
- [ ] `mdc.compliance.iso_27001` — ISO 27001:2022
- [ ] `mdc.compliance.pci_dss` — PCI DSS v4.0 (if in scope)
- [ ] `mdc.compliance.gdpr` — GDPR controls
- [ ] `mdc.compliance.dora` — DORA (Digital Operational Resilience Act)
- [ ] `mdc.compliance.fca_sysc` — FCA SYSC controls

### 3.4 Workflow Automation → Basyrix
- [ ] `mdc.automation.high_severity_alert` — MDC high severity alert triggers Basyrix gate
- [ ] `mdc.automation.recommendation_created` — New critical recommendation triggers ticket
- [ ] `mdc.automation.compliance_drift` — Compliance control fails → drift alert

---

## 4. Microsoft Defender for Office 365 (MDO / DF365)

**Policy ref prefix:** `governance.security.mdo.*`

### 4.1 Anti-Phishing Policies
- [ ] `mdo.antiphish.impersonation_protection` — User and domain impersonation protection on
- [ ] `mdo.antiphish.spoof_intelligence` — Spoof intelligence enabled
- [ ] `mdo.antiphish.first_contact_safety_tips` — Safety tips for first contact
- [ ] `mdo.antiphish.action_on_impersonation` — Move to junk / quarantine

### 4.2 Safe Links
- [ ] `mdo.safe_links.office_apps` — Safe Links for Office apps enabled
- [ ] `mdo.safe_links.real_time_scan` — Real-time scanning of links
- [ ] `mdo.safe_links.track_clicks` — URL click tracking enabled
- [ ] `mdo.safe_links.block_urls` — Tenant block URL list maintained

### 4.3 Safe Attachments
- [ ] `mdo.safe_attachments.dynamic_delivery` — Dynamic Delivery enabled
- [ ] `mdo.safe_attachments.sharepoint_onedrive_teams` — Enabled for SharePoint/OneDrive/Teams
- [ ] `mdo.safe_attachments.malware_action` — Block and replace

### 4.4 Anti-Malware
- [ ] `mdo.antimalware.common_attachment_filter` — Common attachment type filter enabled
- [ ] `mdo.antimalware.zap` — Zero-hour auto purge enabled for malware and phish

### 4.5 Email Authentication (DNS)
- [ ] `mdo.dmarc.policy` — DMARC p=reject or p=quarantine on all sending domains
- [ ] `mdo.dkim.enabled` — DKIM signing enabled on all sending domains
- [ ] `mdo.spf.configured` — SPF record present and not overflowing ≥10 lookups

### 4.6 Alert → Basyrix Gate
- [ ] `mdo.alert_gate.high_confidence_phish` — Purge + block sender
- [ ] `mdo.alert_gate.malware_campaign` — Notify SOC + run MDO investigation

---

## 5. Microsoft Defender for Cloud Apps (MDCA / DFCA)

**Policy ref prefix:** `governance.security.mdca.*`

### 5.1 App Discovery / Shadow IT
- [ ] `mdca.discovery.risky_app_score_threshold` — Block apps scoring ≤ 5/10
- [ ] `mdca.discovery.unsanctioned_apps` — Alert on unsanctioned app usage
- [ ] `mdca.discovery.data_upload_anomaly` — Alert on anomalous data upload volume

### 5.2 Session Policies (Conditional Access App Control)
- [ ] `mdca.session.block_download_unmanaged` — Block download to unmanaged devices
- [ ] `mdca.session.block_upload_sensitive` — Block upload of sensitive files
- [ ] `mdca.session.monitor_admin_activities` — Monitor admin activity in cloud apps

### 5.3 Access Policies
- [ ] `mdca.access.block_legacy_auth` — Block legacy authentication protocols
- [ ] `mdca.access.block_unmanaged_device_sensitive` — Block unmanaged devices from sensitive apps

### 5.4 Activity Policies
- [ ] `mdca.activity.mass_download` — Alert on mass download (>100 files / 10 min)
- [ ] `mdca.activity.impossible_travel` — Alert on impossible travel login
- [ ] `mdca.activity.admin_activity_from_anon_ip` — Alert on admin activity from anonymous IP
- [ ] `mdca.activity.ransomware_activity` — Alert on ransomware-like file activity patterns
- [ ] `mdca.activity.privileged_role_change` — Alert on privileged role assignment

### 5.5 File Policies
- [ ] `mdca.file.public_sharing_sensitive` — Alert on sensitive files shared publicly
- [ ] `mdca.file.external_sharing_pii` — Alert on PII shared externally
- [ ] `mdca.file.dlp_violation` — Alert on DLP policy match in cloud storage

### 5.6 OAuth App Governance
- [ ] `mdca.oauth.high_privilege_new_app` — Alert on new app requesting high-privilege consent
- [ ] `mdca.oauth.publisher_unverified` — Alert on OAuth consent by unverified publisher
- [ ] `mdca.oauth.unused_high_privilege` — Alert on unused high-privilege OAuth app

---

## 6. Microsoft Purview

**Policy ref prefix:** `governance.data.purview.*`

### 6.1 Information Protection Labels
- [ ] `purview.labels.schema_defined` — Label schema: Public / Internal / Confidential / Highly Confidential
- [ ] `purview.labels.mandatory_labelling` — Users must label all documents and emails
- [ ] `purview.labels.auto_labelling_sensitive_types` — Auto-label Credit Card, NI Number, Passport, Health data
- [ ] `purview.labels.encryption_on_confidential` — Confidential+ labels apply Rights Management encryption
- [ ] `purview.labels.visual_marking` — Headers / footers / watermarks on Confidential+

### 6.2 Data Loss Prevention (DLP)
- [ ] `purview.dlp.block_pii_external_email` — Block PII in email to external recipients
- [ ] `purview.dlp.block_credit_card_upload` — Block credit card numbers uploading to cloud
- [ ] `purview.dlp.notify_on_sensitive_share` — Notify user + manager on sensitive data share
- [ ] `purview.dlp.block_unclassified_external_share` — Block unclassified files shared externally
- [ ] `purview.dlp.endpoint_dlp_enabled` — Endpoint DLP enforced on all managed devices
- [ ] `purview.dlp.teams_dlp` — DLP policy applied to Microsoft Teams messages

### 6.3 Retention Policies
- [ ] `purview.retention.email_7_years` — Email retained for 7 years (regulatory)
- [ ] `purview.retention.teams_chat_3_years` — Teams chat retained 3 years
- [ ] `purview.retention.sharepoint_5_years` — SharePoint documents retained 5 years
- [ ] `purview.retention.delete_after_period` — Records deleted after retention period

### 6.4 Communication Compliance
- [ ] `purview.comms_compliance.financial_supervision` — Policy for FCA/regulated comms monitoring
- [ ] `purview.comms_compliance.conflict_of_interest` — Detect conflict-of-interest language
- [ ] `purview.comms_compliance.harassment` — Workplace harassment detection policy

### 6.5 Insider Risk Management
- [ ] `purview.insider_risk.data_theft_departing` — Data theft by departing employee
- [ ] `purview.insider_risk.data_leaks_general` — General data leaks policy
- [ ] `purview.insider_risk.risky_browser_usage` — Risky browser activity
- [ ] `purview.insider_risk.policy_violations` — Security policy violation sequences

### 6.6 Audit
- [ ] `purview.audit.premium_enabled` — Audit (Premium) enabled for all users
- [ ] `purview.audit.log_retention_1_year` — Audit log retained ≥1 year (Premium default)
- [ ] `purview.audit.critical_events_monitored` — MailItemsAccessed, Send, SearchQueryInitiated tracked

---

## Basyrix Policy-as-Code schema template

Each baseline item above will produce a Policy-as-Code entry. Template:

```yaml
# Example: policy/baselines/intune-windows-compliance.yaml
policy_id: intune.windows.compliance.bitlocker
version: "1.0"
description: "BitLocker encryption must be enabled on all Windows devices"
fail_closed: true
conditions:
  - source: governance.identity.intune
    check: device.encryption.bitlocker_enabled == true
    context: "{{device.id}}"
fail_action: deny
remediation:
  automation: true
  workflow_ref: intune-enforce-bitlocker-v1
compliance_controls:
  - framework: CIS_Azure_Foundations
    control: "2.1"
  - framework: NIST_SP_800_53
    control: SC-28
  - framework: ISO_27001_2022
    control: A.8.24
evaluation_window_hours: 24
drift_threshold_hours: 48
```

---

## Cross-product automation flows

These hyper-automation workflows connect the security products to the Decision Engine gate:

- [ ] `flow.identity_risk` — Entra ID risk event → MDCA anomaly → Gate → Intune conditional access block
- [ ] `flow.device_compromise` — MDE alert → Gate → Intune compliance mark non-compliant → MDCA block download
- [ ] `flow.email_attack` — MDO phish detected → Gate → Purview DLP quarantine → SOC notify
- [ ] `flow.data_exfiltration` — Purview insider risk signal → MDCA session block → Gate → HR notification
- [ ] `flow.cloud_misconfiguration` — MDC critical recommendation → Gate → Auto-remediate or ticket
- [ ] `flow.oauth_abuse` — MDCA OAuth alert → Gate → Revoke consent → Notify admin

---

## Microsoft Graph / Entra connector — TO BUILD

The gap between what exists and what this document describes is a connector. Everything
above is currently evaluated against configuration a caller hands to
`POST /baselines/evaluate`; nothing reads a real tenant, and nothing deploys a baseline
into one. The connector closes both directions.

**Read path — replace attestation with observation.** Pull the live state each posture
policy's `evidence_fields` name (device compliance and configuration from Intune, ASR and
tamper-protection state and sensor health from Defender, DLP/label/retention/audit
configuration from Purview) and evaluate against it on a schedule, so posture is
observed rather than asserted. `unproven` then means "not yet collected", which is a fault
in the connector rather than a gap in the process.

**Write path — deploy the baselines.** The catalog already carries what each baseline file
is and where it lives; the connector applies it — Intune profiles and compliance policies
via Graph, MDO and Purview via their PowerShell baselines, MDCA by manifest where no
policy-CRUD API exists. Every deployment goes through the gate first: applying a baseline
is an action, so it compiles to a workflow with a gate node like any other, and lands in
the audit trail with who authorized it.

**Tenancy — two paths, not one.**

- *Multi-tenant (MSP / managed estate):* Microsoft 365 Lighthouse with GDAP for delegated
  access, plus Graph B2B and Entra B2B for cross-tenant identity. Every read and every
  deployment carries the customer tenant it acted on, and the existing per-tenant audit
  scoping is what keeps one customer's posture out of another's view.
- *Single tenant:* a Graph app registration in the tenant itself, with Entra External ID
  for identities outside the home directory. Same connector, narrower consent.

**Ownership across the surfaces.**

- **secops** executes: scheduled collection, deployment runs, and the drift workflows
  (`wf-010`, `wf-011`) that fire when observed posture regresses.
- **Hyper-Automation** (`app/automation.html`) is the other execution path — a deployment
  composed as a workflow in the designer, compiled and run against the same engine.
- **Council** (`services/council-api`) proposes: given a gap in coverage — one of the 77
  unmapped catalog items, a new Microsoft recommendation, a regulator's new control — the
  council drafts a candidate posture policy rather than leaving it to be hand-written.
  A drafted policy is a *proposal*, never a live gate: it is authored, not authorized.
- **deceng** governs: a Council-drafted or human-drafted baseline policy enters through the
  same `governance.policy_change_approval` meta-gate that governs every other policy
  change, carries a version and a review cycle, and is rolled back the same way. Policy
  changes are not exempt from the fabric they govern — least of all ones a model wrote.

Open questions worth settling before building: how a GDAP relationship's expiry is
surfaced (an expired delegation should read as a collection fault, not as compliance);
whether deployment credentials sit behind the existing thin-proxy connector mode or need
their own; and what the blast-radius limit is on an automated multi-tenant deployment —
a baseline pushed to every customer at once is exactly the shape of change that wants a
staged ring, the same way the Intune baselines themselves do.
