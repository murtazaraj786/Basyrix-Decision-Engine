/**
 * The Microsoft security baselines layer.
 *
 * Two halves, deliberately kept apart:
 *
 *   baselines.generated.ts  — facts extracted from the SecurityBaselines repo by
 *                             scripts/build-baselines.mjs: what each baseline file is, what it
 *                             configures, its sha256 and path. Regenerated, never hand-edited.
 *   this file               — the judgments: which posture policies Basyrix will actually gate on,
 *                             how severe a failure is, which compliance control each one services,
 *                             and which catalog items count as evidence for it.
 *
 * Splitting them is the point. A regeneration after an upstream baseline change can add, remove or
 * re-describe catalog items, but it cannot quietly downgrade a severity or drop a control mapping
 * somebody signed off on — those only move by editing this file, under review.
 *
 * Posture policies are not the same thing as the action-authorization policies in data.ts. Those
 * gate an action ("may the engine isolate this device?") and are preceded by an LLM reason node,
 * so every one of them has a matching reasoner. A posture policy asks a deterministic question of
 * observed configuration ("is BitLocker on?") and has no reasoner by design — there is nothing to
 * assess, only something to check. They live in their own map for that reason, and are served
 * through /baselines rather than /policies.
 *
 * The fail-closed rule carries over unchanged: evaluatePolicy denies when a condition field is
 * absent from the supplied context, so an un-reported device is non-compliant, not compliant.
 */

import type { Control, Policy } from "./engine";
import { GENERATED_AT_SOURCE_COMMIT, GENERATED_BASELINE_ITEMS } from "./baselines.generated";

export const BASELINE_PRODUCTS = ["intune", "mde", "mdo", "mdca", "purview"] as const;
export type BaselineProduct = (typeof BASELINE_PRODUCTS)[number];

export const BASELINE_PRODUCT_LABELS: Record<BaselineProduct, string> = {
  intune: "Microsoft Intune",
  mde: "Defender for Endpoint",
  mdo: "Defender for Office 365",
  mdca: "Defender for Cloud Apps",
  purview: "Microsoft Purview",
};

/** One baseline file from the SecurityBaselines repo, as extracted. Shape is produced by
 * scripts/build-baselines.mjs — change both together. */
export interface GeneratedBaselineItem {
  id: string;
  product: BaselineProduct;
  /** windows | macos | windows365 | byod for Intune-delivered items; null for tenant-wide ones. */
  platform: string | null;
  category: string;
  area: string | null;
  name: string;
  description: string;
  /** Intune assignment scope: a drifted device-scoped setting is remediated against a machine,
   * a user-scoped one against a person. */
  scope: "device" | "user" | null;
  baseline_version: string | null;
  enforcement: string;
  graph_type?: string | null;
  settings_count?: number | null;
  recommended_value?: string | null;
  /** MDCA's own severity label, kept distinct from the Basyrix severity below: one is the
   * vendor's, the other is what this platform will page someone about. */
  vendor_severity?: string | null;
  deployment_status?: string | null;
  /** SecurityBaselines' own confidence tag, e.g. "microsoft-documented" vs
   * "org-specific-no-baseline-value". Carried through so a documented-only capability is never
   * presented as a settled recommendation. */
  confidence?: string | null;
  tiers?: string[] | null;
  cmdlets?: string[];
  sources: string[];
  source: { path: string; bytes: number; sha256: string };
}

/** A catalog item joined to the curated judgments about it. */
export interface BaselineItem extends GeneratedBaselineItem {
  /** Posture policies this item is evidence for. Empty means no Basyrix policy gates it yet —
   * reported as `unmapped`, never silently treated as covered. */
  policy_refs: string[];
  /** null when unmapped: an unassessed item has no severity, rather than a default one. */
  severity: Policy["severity"] | null;
  controls: string[];
}

export interface BaselinePolicyMeta {
  policy_ref: string;
  product: BaselineProduct;
  /** Platforms the policy applies to. Empty means tenant-wide / not platform-specific. */
  platforms: string[];
  /** What must hold for the estate to be compliant, in one line. */
  requirement: string;
  /** Context fields a caller must supply to POST /baselines/evaluate. Anything missing fails closed. */
  evidence_fields: string[];
  remediation: { workflow_ref: string | null; description: string };
  compliance_controls: Array<{ framework: string; control: string }>;
  evaluation_window_hours: number;
  /** Matches catalog item ids/names that implement this policy. */
  backed_by: RegExp;
}

/* -------------------------------------------------------------------------------------------
 * Posture policies
 *
 * Scope note: these are the P0/P1 items from policy/security-baseline-requirements.md that the
 * SecurityBaselines repo actually ships content for. Defender for Cloud (MDC) is absent from
 * both, so no MDC policy is asserted here — an empty product is more honest than a policy with
 * no baseline behind it.
 * ----------------------------------------------------------------------------------------- */

const INTUNE_OWNER = "Head of Endpoint Engineering";
const SECOPS_OWNER = "Head of SecOps";
const DATA_OWNER = "Head of Data Governance";

function posturePolicy(
  id: string,
  severity: Policy["severity"],
  description: string,
  conditions: Policy["conditions"],
  owner: string,
  slaMinutes: number
): Policy {
  return {
    id,
    version: "1.0",
    description,
    applies_to: ["secops"],
    severity,
    conditions,
    effect: "allow",
    escalation: { channel: severity === "critical" ? "soc-oncall" : "endpoint-engineering", sla_minutes: slaMinutes },
    owner,
    review_cycle: "quarterly",
  };
}

export const BASELINE_POLICIES: Record<string, Policy> = {
  "governance.identity.intune.bitlocker_v1": posturePolicy(
    "governance.identity.intune.bitlocker_v1",
    "critical",
    "Windows devices must report BitLocker encryption active on the OS volume, per the Intune encryption baseline. An unreported device is treated as unencrypted.",
    [
      { field: "device.encryption.bitlocker_os_drive", operator: "equals", value: true },
      { field: "device.compliance.state", operator: "equals", value: "compliant" },
    ],
    INTUNE_OWNER,
    60
  ),
  "governance.identity.intune.secure_boot_v1": posturePolicy(
    "governance.identity.intune.secure_boot_v1",
    "high",
    "Windows devices must attest Secure Boot and Code Integrity as enabled, the device-health signals the Intune compliance baseline requires before a device is trusted.",
    [
      { field: "device.health.secure_boot_enabled", operator: "equals", value: true },
      { field: "device.health.code_integrity_enabled", operator: "equals", value: true },
    ],
    INTUNE_OWNER,
    120
  ),
  "governance.identity.intune.defender_av_v1": posturePolicy(
    "governance.identity.intune.defender_av_v1",
    "critical",
    "Defender Antivirus must be running with real-time protection on and signatures no more than 24 hours old, matching the Intune Defender Antivirus baseline and its pilot/UAT/production update rings.",
    [
      { field: "device.defender.realtime_protection", operator: "equals", value: true },
      { field: "device.defender.signature_age_hours", operator: "lte", value: 24 },
    ],
    INTUNE_OWNER,
    60
  ),
  "governance.identity.intune.firewall_v1": posturePolicy(
    "governance.identity.intune.firewall_v1",
    "high",
    "Windows Firewall must be enabled across the domain, private and public profiles, per the Intune firewall configuration baseline.",
    [{ field: "device.firewall.all_profiles_enabled", operator: "equals", value: true }],
    INTUNE_OWNER,
    120
  ),
  "governance.identity.intune.os_version_v1": posturePolicy(
    "governance.identity.intune.os_version_v1",
    "medium",
    "Devices must meet the minimum OS version the Intune compliance baseline sets, and be assigned to an update ring so the floor keeps moving.",
    [
      { field: "device.os.meets_minimum_version", operator: "equals", value: true },
      { field: "device.updates.ring_assigned", operator: "equals", value: true },
    ],
    INTUNE_OWNER,
    1440
  ),
  "governance.identity.intune.passcode_v1": posturePolicy(
    "governance.identity.intune.passcode_v1",
    "medium",
    "Devices must require a passcode meeting the Intune password compliance baseline's complexity and length floor.",
    [
      { field: "device.passcode.required", operator: "equals", value: true },
      { field: "device.passcode.min_length", operator: "gte", value: 8 },
    ],
    INTUNE_OWNER,
    1440
  ),
  "governance.identity.intune.macos_filevault_v1": posturePolicy(
    "governance.identity.intune.macos_filevault_v1",
    "critical",
    "macOS devices must report FileVault active, with Gatekeeper and System Integrity Protection on, per the Intune macOS baseline.",
    [
      { field: "device.encryption.filevault_enabled", operator: "equals", value: true },
      { field: "device.health.system_integrity_protection", operator: "equals", value: true },
    ],
    INTUNE_OWNER,
    60
  ),
  "governance.identity.intune.app_protection_v1": posturePolicy(
    "governance.identity.intune.app_protection_v1",
    "high",
    "Unenrolled BYOD devices must carry an app protection policy that requires a PIN and blocks managed-app data transfer to unmanaged apps, per the Intune BYOD baseline.",
    [
      { field: "app_protection.pin_required", operator: "equals", value: true },
      { field: "app_protection.block_unmanaged_data_transfer", operator: "equals", value: true },
    ],
    INTUNE_OWNER,
    1440
  ),

  "governance.security.mde.asr_v1": posturePolicy(
    "governance.security.mde.asr_v1",
    "critical",
    "All 18 Attack Surface Reduction rules in the MDE baseline must be configured, with at least the 3 Microsoft names for immediate Block during a pilot actually in Block rather than Audit. Audit-only ASR observes an attack; it does not stop one.",
    [
      { field: "endpoint.asr.rules_configured", operator: "gte", value: 18 },
      { field: "endpoint.asr.rules_in_block_mode", operator: "gte", value: 3 },
    ],
    SECOPS_OWNER,
    60
  ),
  "governance.security.mde.tamper_protection_v1": posturePolicy(
    "governance.security.mde.tamper_protection_v1",
    "critical",
    "Tamper protection must be on for every onboarded endpoint. Without it, an attacker with local privilege disables Defender before anything else in this baseline gets a chance to fire.",
    [{ field: "endpoint.defender.tamper_protection", operator: "equals", value: true }],
    SECOPS_OWNER,
    30
  ),
  "governance.security.mde.network_protection_v1": posturePolicy(
    "governance.security.mde.network_protection_v1",
    "high",
    "Network protection must run in Block mode, not Audit, so malicious-domain connections are severed rather than logged.",
    [{ field: "endpoint.network_protection.mode", operator: "equals", value: "block" }],
    SECOPS_OWNER,
    120
  ),
  "governance.security.mde.onboarding_v1": posturePolicy(
    "governance.security.mde.onboarding_v1",
    "high",
    "Devices in scope must be onboarded to MDE with a healthy sensor. An unonboarded device is invisible to every detection this platform depends on.",
    [
      { field: "endpoint.mde.onboarded", operator: "equals", value: true },
      { field: "endpoint.mde.sensor_health", operator: "equals", value: "healthy" },
    ],
    SECOPS_OWNER,
    120
  ),
  "governance.security.mde.air_automation_v1": posturePolicy(
    "governance.security.mde.air_automation_v1",
    "medium",
    "Automated investigation and remediation should run at full automation, the level Microsoft recommends and the MDE portal manifest records as microsoft-documented.",
    [{ field: "tenant.mde.automation_level", operator: "equals", value: "full" }],
    SECOPS_OWNER,
    1440
  ),

  "governance.security.mdo.antiphish_v1": posturePolicy(
    "governance.security.mdo.antiphish_v1",
    "high",
    "Impersonation protection and spoof intelligence must be on. Microsoft's own documentation is explicit that impersonation protection is NOT configured by the default anti-phishing policy — it does nothing until a preset or custom policy turns it on.",
    [
      { field: "tenant.mdo.antiphish.impersonation_protection", operator: "equals", value: true },
      { field: "tenant.mdo.antiphish.spoof_intelligence", operator: "equals", value: true },
    ],
    SECOPS_OWNER,
    240
  ),
  "governance.security.mdo.safe_links_attachments_v1": posturePolicy(
    "governance.security.mdo.safe_links_attachments_v1",
    "high",
    "Safe Links must be enabled for Office apps with real-time scanning, and Safe Attachments must block rather than monitor, per the MDO Standard/Strict baseline scripts.",
    [
      { field: "tenant.mdo.safe_links.enabled", operator: "equals", value: true },
      { field: "tenant.mdo.safe_attachments.action", operator: "equals", value: "Block" },
    ],
    SECOPS_OWNER,
    240
  ),
  "governance.security.mdo.preset_tier_v1": posturePolicy(
    "governance.security.mdo.preset_tier_v1",
    "medium",
    "The tenant must sit on a named MDO protection tier (Standard or Strict) rather than an undocumented mix, so what is enforced is knowable from the tier alone.",
    [{ field: "tenant.mdo.preset_policy_tier", operator: "in", value: ["Standard", "Strict"] }],
    SECOPS_OWNER,
    1440
  ),

  "governance.security.mdca.session_control_v1": posturePolicy(
    "governance.security.mdca.session_control_v1",
    "high",
    "Conditional Access App Control session policies must block download of sensitive files to unmanaged devices, the MDCA session baseline's central control.",
    [
      { field: "tenant.mdca.session.block_download_unmanaged", operator: "equals", value: true },
      { field: "tenant.mdca.session.policies_active", operator: "gte", value: 1 },
    ],
    SECOPS_OWNER,
    240
  ),
  "governance.security.mdca.oauth_governance_v1": posturePolicy(
    "governance.security.mdca.oauth_governance_v1",
    "medium",
    "OAuth app governance must alert on high-privilege consent and unverified publishers — the consent-grant path that bypasses every device control in this baseline.",
    [{ field: "tenant.mdca.oauth.high_privilege_alerting", operator: "equals", value: true }],
    SECOPS_OWNER,
    1440
  ),
  "governance.security.mdca.anomaly_detection_v1": posturePolicy(
    "governance.security.mdca.anomaly_detection_v1",
    "medium",
    "MDCA's built-in anomaly detection policies must be left enabled. They are on by default, which makes a disabled one a deliberate act worth surfacing.",
    [{ field: "tenant.mdca.anomaly_policies_enabled", operator: "gte", value: 10 }],
    SECOPS_OWNER,
    1440
  ),

  "governance.data.purview.sensitivity_labels_v1": posturePolicy(
    "governance.data.purview.sensitivity_labels_v1",
    "high",
    "The Purview sensitivity label taxonomy must be published and applied to a label policy — labels that exist but are unpublished protect nothing.",
    [
      { field: "tenant.purview.labels.published", operator: "gte", value: 5 },
      { field: "tenant.purview.labels.policy_active", operator: "equals", value: true },
    ],
    DATA_OWNER,
    1440
  ),
  "governance.data.purview.dlp_v1": posturePolicy(
    "governance.data.purview.dlp_v1",
    "critical",
    "The Office 365 and endpoint-device DLP baseline policies must be active and enforcing, not left in simulation mode.",
    [
      { field: "tenant.purview.dlp.o365_policy_active", operator: "equals", value: true },
      { field: "tenant.purview.dlp.endpoint_policy_active", operator: "equals", value: true },
      { field: "tenant.purview.dlp.mode", operator: "equals", value: "enforce" },
    ],
    DATA_OWNER,
    240
  ),
  "governance.data.purview.retention_v1": posturePolicy(
    "governance.data.purview.retention_v1",
    "medium",
    "Retention labels and org-wide retention policies from the Purview baseline must be published, so records survive deletion and expire on schedule.",
    [
      { field: "tenant.purview.retention.labels_published", operator: "gte", value: 4 },
      { field: "tenant.purview.retention.policies_active", operator: "gte", value: 1 },
    ],
    DATA_OWNER,
    1440
  ),
  "governance.data.purview.audit_v1": posturePolicy(
    "governance.data.purview.audit_v1",
    "high",
    "The unified audit log must be on with at least a one-year retention policy. Every compliance control in this platform reads from an audit trail; if the tenant stops recording, the controls go to drift and stay there.",
    [
      { field: "tenant.purview.audit.unified_log_enabled", operator: "equals", value: true },
      { field: "tenant.purview.audit.retention_days", operator: "gte", value: 365 },
    ],
    DATA_OWNER,
    240
  ),
};

/* -------------------------------------------------------------------------------------------
 * Control mappings
 *
 * NIST SP 800-53 R5, ISO/IEC 27001:2022 Annex A, DORA and NIS2 only. CIS benchmark numbers are
 * deliberately not asserted: the requirements doc asks for CIS mappings, but pinning a baseline
 * to a specific CIS control number without the benchmark in front of you produces a citation
 * that looks authoritative and isn't. Left as an open item in the README instead.
 * ----------------------------------------------------------------------------------------- */

export const BASELINE_POLICY_META: Record<string, BaselinePolicyMeta> = {
  "governance.identity.intune.bitlocker_v1": {
    policy_ref: "governance.identity.intune.bitlocker_v1",
    product: "intune",
    platforms: ["windows", "windows365"],
    requirement: "BitLocker active on the OS volume for every enrolled Windows device.",
    evidence_fields: ["device.encryption.bitlocker_os_drive", "device.compliance.state"],
    remediation: { workflow_ref: "wf-010", description: "Mark non-compliant in Intune, which revokes the Conditional Access token until the device re-encrypts." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SC-28" },
      { framework: "ISO_27001_2022", control: "A.8.24" },
      { framework: "DORA", control: "Art. 9" },
    ],
    evaluation_window_hours: 24,
    backed_by: /bitlocker|encryption|personal-data-encryption/i,
  },
  "governance.identity.intune.secure_boot_v1": {
    policy_ref: "governance.identity.intune.secure_boot_v1",
    product: "intune",
    platforms: ["windows", "windows365"],
    requirement: "Secure Boot and Code Integrity attested healthy before a device is trusted.",
    evidence_fields: ["device.health.secure_boot_enabled", "device.health.code_integrity_enabled"],
    remediation: { workflow_ref: "wf-010", description: "Mark non-compliant and raise to endpoint engineering — device health attestation failures are rarely self-healing." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SI-7" },
      { framework: "ISO_27001_2022", control: "A.8.1" },
    ],
    evaluation_window_hours: 24,
    backed_by: /device-health|device-guard|credential-guard|hvci|security-hardening/i,
  },
  "governance.identity.intune.defender_av_v1": {
    policy_ref: "governance.identity.intune.defender_av_v1",
    product: "intune",
    platforms: ["windows", "windows365"],
    requirement: "Defender AV real-time protection on, signatures under 24 hours old.",
    evidence_fields: ["device.defender.realtime_protection", "device.defender.signature_age_hours"],
    remediation: { workflow_ref: "wf-010", description: "Mark non-compliant and re-apply the Defender Antivirus profile for the device's update ring." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SI-3" },
      { framework: "ISO_27001_2022", control: "A.8.7" },
      { framework: "NIS2", control: "Art. 21" },
    ],
    evaluation_window_hours: 24,
    backed_by: /defender-antivirus|defender-for-endpoint|security-experience/i,
  },
  "governance.identity.intune.firewall_v1": {
    policy_ref: "governance.identity.intune.firewall_v1",
    product: "intune",
    platforms: ["windows", "windows365", "macos"],
    requirement: "Host firewall enabled on all profiles.",
    evidence_fields: ["device.firewall.all_profiles_enabled"],
    remediation: { workflow_ref: "wf-010", description: "Mark non-compliant and re-apply the firewall configuration profile." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SC-7" },
      { framework: "ISO_27001_2022", control: "A.8.20" },
    ],
    evaluation_window_hours: 24,
    backed_by: /firewall/i,
  },
  "governance.identity.intune.os_version_v1": {
    policy_ref: "governance.identity.intune.os_version_v1",
    product: "intune",
    platforms: ["windows", "macos", "windows365"],
    requirement: "Minimum OS version met and an update ring assigned.",
    evidence_fields: ["device.os.meets_minimum_version", "device.updates.ring_assigned"],
    remediation: { workflow_ref: "wf-010", description: "Mark non-compliant; assignment to a WUfB ring is the durable fix, not a one-off patch." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SI-2" },
      { framework: "ISO_27001_2022", control: "A.8.8" },
    ],
    evaluation_window_hours: 168,
    backed_by: /wufb|update|driver|software-update/i,
  },
  "governance.identity.intune.passcode_v1": {
    policy_ref: "governance.identity.intune.passcode_v1",
    product: "intune",
    platforms: ["windows", "macos", "windows365", "byod"],
    requirement: "Passcode required, minimum length 8.",
    evidence_fields: ["device.passcode.required", "device.passcode.min_length"],
    remediation: { workflow_ref: "wf-010", description: "Mark non-compliant until the passcode policy applies." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "IA-5" },
      { framework: "ISO_27001_2022", control: "A.5.17" },
    ],
    evaluation_window_hours: 168,
    backed_by: /password|passcode|credential-management|passwordless|windows-hello/i,
  },
  "governance.identity.intune.macos_filevault_v1": {
    policy_ref: "governance.identity.intune.macos_filevault_v1",
    product: "intune",
    platforms: ["macos"],
    requirement: "FileVault on, System Integrity Protection enabled.",
    evidence_fields: ["device.encryption.filevault_enabled", "device.health.system_integrity_protection"],
    remediation: { workflow_ref: "wf-010", description: "Mark non-compliant; FileVault enablement needs the user at the keyboard, so this escalates rather than self-remediates." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SC-28" },
      { framework: "ISO_27001_2022", control: "A.8.24" },
    ],
    evaluation_window_hours: 24,
    backed_by: /filevault|macos.*(encryption|security)|gatekeeper/i,
  },
  "governance.identity.intune.app_protection_v1": {
    policy_ref: "governance.identity.intune.app_protection_v1",
    product: "intune",
    platforms: ["byod"],
    requirement: "App protection policy with PIN and blocked data transfer on unenrolled devices.",
    evidence_fields: ["app_protection.pin_required", "app_protection.block_unmanaged_data_transfer"],
    remediation: { workflow_ref: null, description: "No automated remediation: MAM applies at app launch, so the fix is assignment, not a device action." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "AC-19" },
      { framework: "ISO_27001_2022", control: "A.8.1" },
    ],
    evaluation_window_hours: 168,
    backed_by: /app-protection|byod|mam/i,
  },

  "governance.security.mde.asr_v1": {
    policy_ref: "governance.security.mde.asr_v1",
    product: "mde",
    platforms: ["windows"],
    requirement: "18 ASR rules configured, at least 3 enforcing Block.",
    evidence_fields: ["endpoint.asr.rules_configured", "endpoint.asr.rules_in_block_mode"],
    remediation: { workflow_ref: "wf-011", description: "Re-apply the ASR profile for the device's ring and confirm the Block-mode rules took." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "CM-7" },
      { framework: "ISO_27001_2022", control: "A.8.7" },
      { framework: "NIS2", control: "Art. 21" },
    ],
    evaluation_window_hours: 24,
    backed_by: /attack-surface-reduction|asr|controlled-folder/i,
  },
  "governance.security.mde.tamper_protection_v1": {
    policy_ref: "governance.security.mde.tamper_protection_v1",
    product: "mde",
    platforms: ["windows"],
    requirement: "Tamper protection on for every onboarded endpoint.",
    evidence_fields: ["endpoint.defender.tamper_protection"],
    remediation: { workflow_ref: "wf-011", description: "Re-apply the tamper protection profile and treat a repeat failure as suspected tampering, not misconfiguration." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SI-7" },
      { framework: "ISO_27001_2022", control: "A.8.7" },
    ],
    evaluation_window_hours: 24,
    backed_by: /tamper/i,
  },
  "governance.security.mde.network_protection_v1": {
    policy_ref: "governance.security.mde.network_protection_v1",
    product: "mde",
    platforms: ["windows"],
    requirement: "Network protection in Block mode.",
    evidence_fields: ["endpoint.network_protection.mode"],
    remediation: { workflow_ref: "wf-011", description: "Re-apply the MDE core protection profile." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SC-7" },
      { framework: "ISO_27001_2022", control: "A.8.20" },
    ],
    evaluation_window_hours: 24,
    backed_by: /network-protection|web-content|core-protection/i,
  },
  "governance.security.mde.onboarding_v1": {
    policy_ref: "governance.security.mde.onboarding_v1",
    product: "mde",
    platforms: ["windows"],
    requirement: "Device onboarded to MDE with a healthy sensor.",
    evidence_fields: ["endpoint.mde.onboarded", "endpoint.mde.sensor_health"],
    remediation: { workflow_ref: "wf-011", description: "Re-run onboarding; a silent sensor is an unmonitored device, not a healthy one." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SI-4" },
      { framework: "ISO_27001_2022", control: "A.8.16" },
      { framework: "DORA", control: "Art. 10" },
    ],
    evaluation_window_hours: 24,
    backed_by: /onboard|sensor|edr/i,
  },
  "governance.security.mde.air_automation_v1": {
    policy_ref: "governance.security.mde.air_automation_v1",
    product: "mde",
    platforms: [],
    requirement: "AIR automation level set to full.",
    evidence_fields: ["tenant.mde.automation_level"],
    remediation: { workflow_ref: null, description: "Portal-configured: set in Defender > Settings > Endpoints, no Intune profile to re-apply." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "IR-4" },
      { framework: "NIS2", control: "Art. 21" },
    ],
    evaluation_window_hours: 168,
    backed_by: /automation-level|air|automated-investigation/i,
  },

  "governance.security.mdo.antiphish_v1": {
    policy_ref: "governance.security.mdo.antiphish_v1",
    product: "mdo",
    platforms: [],
    requirement: "Impersonation protection and spoof intelligence enabled.",
    evidence_fields: ["tenant.mdo.antiphish.impersonation_protection", "tenant.mdo.antiphish.spoof_intelligence"],
    remediation: { workflow_ref: null, description: "Re-run the AntiPhishing.ps1 baseline script at the tenant's tier; it is idempotent and -WhatIf capable." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SI-8" },
      { framework: "ISO_27001_2022", control: "A.8.7" },
    ],
    evaluation_window_hours: 168,
    backed_by: /antiphish|anti-phishing|spoof/i,
  },
  "governance.security.mdo.safe_links_attachments_v1": {
    policy_ref: "governance.security.mdo.safe_links_attachments_v1",
    product: "mdo",
    platforms: [],
    requirement: "Safe Links enabled, Safe Attachments set to Block.",
    evidence_fields: ["tenant.mdo.safe_links.enabled", "tenant.mdo.safe_attachments.action"],
    remediation: { workflow_ref: null, description: "Re-run SafeLinks.ps1 and SafeAttachments.ps1 at the tenant's tier." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SI-3" },
      { framework: "ISO_27001_2022", control: "A.8.7" },
    ],
    evaluation_window_hours: 168,
    backed_by: /safe-links|safe-attachments|antimalware/i,
  },
  "governance.security.mdo.preset_tier_v1": {
    policy_ref: "governance.security.mdo.preset_tier_v1",
    product: "mdo",
    platforms: [],
    requirement: "Tenant on the Standard or Strict protection tier.",
    evidence_fields: ["tenant.mdo.preset_policy_tier"],
    remediation: { workflow_ref: null, description: "Apply PresetSecurityPolicies.ps1 rather than hand-editing individual policies." },
    compliance_controls: [{ framework: "ISO_27001_2022", control: "A.5.37" }],
    evaluation_window_hours: 720,
    backed_by: /preset|global-settings|antispam/i,
  },

  "governance.security.mdca.session_control_v1": {
    policy_ref: "governance.security.mdca.session_control_v1",
    product: "mdca",
    platforms: [],
    requirement: "Session policies blocking download to unmanaged devices are live.",
    evidence_fields: ["tenant.mdca.session.block_download_unmanaged", "tenant.mdca.session.policies_active"],
    remediation: { workflow_ref: null, description: "Recreate from the MDCA session-policy manifest; MDCA has no policy-CRUD API, so this is a portal action." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "AC-4" },
      { framework: "ISO_27001_2022", control: "A.8.12" },
    ],
    evaluation_window_hours: 168,
    backed_by: /session/i,
  },
  "governance.security.mdca.oauth_governance_v1": {
    policy_ref: "governance.security.mdca.oauth_governance_v1",
    product: "mdca",
    platforms: [],
    requirement: "OAuth app governance alerting on high-privilege and unverified-publisher consent.",
    evidence_fields: ["tenant.mdca.oauth.high_privilege_alerting"],
    remediation: { workflow_ref: null, description: "Recreate from the MDCA OAuth app policy manifest." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "AC-6" },
      { framework: "ISO_27001_2022", control: "A.5.15" },
    ],
    evaluation_window_hours: 168,
    backed_by: /oauth/i,
  },
  "governance.security.mdca.anomaly_detection_v1": {
    policy_ref: "governance.security.mdca.anomaly_detection_v1",
    product: "mdca",
    platforms: [],
    requirement: "Built-in anomaly detection policies left enabled.",
    evidence_fields: ["tenant.mdca.anomaly_policies_enabled"],
    remediation: { workflow_ref: null, description: "Re-enable in the MDCA portal; a disabled built-in policy is a deliberate act and should be explained in the audit trail." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SI-4" },
      { framework: "ISO_27001_2022", control: "A.8.16" },
    ],
    evaluation_window_hours: 168,
    backed_by: /anomaly|activity|discovery|file-polic/i,
  },

  "governance.data.purview.sensitivity_labels_v1": {
    policy_ref: "governance.data.purview.sensitivity_labels_v1",
    product: "purview",
    platforms: [],
    requirement: "Sensitivity label taxonomy published and attached to a live label policy.",
    evidence_fields: ["tenant.purview.labels.published", "tenant.purview.labels.policy_active"],
    remediation: { workflow_ref: null, description: "Re-run the sensitivity label and label policy scripts; both are idempotent." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "RA-2" },
      { framework: "ISO_27001_2022", control: "A.5.12" },
    ],
    evaluation_window_hours: 720,
    backed_by: /sensitivity|label/i,
  },
  "governance.data.purview.dlp_v1": {
    policy_ref: "governance.data.purview.dlp_v1",
    product: "purview",
    platforms: [],
    requirement: "O365 and endpoint DLP baseline policies active and enforcing.",
    evidence_fields: ["tenant.purview.dlp.o365_policy_active", "tenant.purview.dlp.endpoint_policy_active", "tenant.purview.dlp.mode"],
    remediation: { workflow_ref: null, description: "Re-run the DLP baseline scripts; check for simulation mode, which reports matches without stopping them." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "AC-4" },
      { framework: "ISO_27001_2022", control: "A.8.12" },
      { framework: "DORA", control: "Art. 9" },
    ],
    evaluation_window_hours: 24,
    backed_by: /dlp/i,
  },
  "governance.data.purview.retention_v1": {
    policy_ref: "governance.data.purview.retention_v1",
    product: "purview",
    platforms: [],
    requirement: "Retention labels and org-wide retention policies published.",
    evidence_fields: ["tenant.purview.retention.labels_published", "tenant.purview.retention.policies_active"],
    remediation: { workflow_ref: null, description: "Re-run the retention label and policy scripts." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "SI-12" },
      { framework: "ISO_27001_2022", control: "A.5.33" },
    ],
    evaluation_window_hours: 720,
    backed_by: /retention/i,
  },
  "governance.data.purview.audit_v1": {
    policy_ref: "governance.data.purview.audit_v1",
    product: "purview",
    platforms: [],
    requirement: "Unified audit log on, retention at least 365 days.",
    evidence_fields: ["tenant.purview.audit.unified_log_enabled", "tenant.purview.audit.retention_days"],
    remediation: { workflow_ref: null, description: "Re-run the audit enablement and retention scripts." },
    compliance_controls: [
      { framework: "NIST_SP_800_53_R5", control: "AU-11" },
      { framework: "ISO_27001_2022", control: "A.8.15" },
      { framework: "DORA", control: "Art. 10" },
    ],
    evaluation_window_hours: 168,
    backed_by: /audit/i,
  },
};

/* -------------------------------------------------------------------------------------------
 * Catalog join
 * ----------------------------------------------------------------------------------------- */

/** Text a backed_by matcher is tested against: the id carries the platform and category, the
 * name and area carry what an operator would actually search for. */
function matchTarget(item: GeneratedBaselineItem): string {
  return [item.id, item.name, item.area ?? "", item.category].join(" ").toLowerCase();
}

const SEVERITY_ORDER: Array<Policy["severity"]> = ["low", "medium", "high", "critical"];

function highestSeverity(policyRefs: string[]): Policy["severity"] | null {
  let best: Policy["severity"] | null = null;
  for (const ref of policyRefs) {
    const severity = BASELINE_POLICIES[ref]?.severity;
    if (!severity) continue;
    if (best === null || SEVERITY_ORDER.indexOf(severity) > SEVERITY_ORDER.indexOf(best)) best = severity;
  }
  return best;
}

function enrich(item: GeneratedBaselineItem): BaselineItem {
  const policyRefs = Object.values(BASELINE_POLICY_META)
    .filter((meta) => {
      if (meta.product !== item.product) return false;
      // A platform-scoped policy must not claim a macOS profile as evidence for a Windows rule.
      if (meta.platforms.length > 0 && item.platform !== null && !meta.platforms.includes(item.platform)) return false;
      return meta.backed_by.test(matchTarget(item));
    })
    .map((meta) => meta.policy_ref);

  return {
    ...item,
    policy_refs: policyRefs,
    severity: highestSeverity(policyRefs),
    controls: [
      ...new Set(
        policyRefs.flatMap((ref) =>
          (BASELINE_POLICY_META[ref]?.compliance_controls ?? []).map((control) => `${control.framework}:${control.control}`)
        )
      ),
    ],
  };
}

export const BASELINE_CATALOG: BaselineItem[] = GENERATED_BASELINE_ITEMS.map(enrich);

export const BASELINE_SOURCE = {
  repo: "murtazaraj786/SecurityBaselines",
  commit: GENERATED_AT_SOURCE_COMMIT,
  item_count: BASELINE_CATALOG.length,
};

export interface BaselineQuery {
  product?: string | null;
  platform?: string | null;
  policy_ref?: string | null;
  /** Free-text over name, description, area and category. */
  q?: string | null;
  /** "true" narrows to items no posture policy claims yet. */
  unmapped?: boolean;
}

export function queryCatalog(query: BaselineQuery): BaselineItem[] {
  const needle = query.q?.trim().toLowerCase();
  return BASELINE_CATALOG.filter((item) => {
    if (query.product && item.product !== query.product) return false;
    if (query.platform && item.platform !== query.platform) return false;
    if (query.policy_ref && !item.policy_refs.includes(query.policy_ref)) return false;
    if (query.unmapped && item.policy_refs.length > 0) return false;
    if (needle && ![item.name, item.description, item.area ?? "", item.category].join(" ").toLowerCase().includes(needle)) return false;
    return true;
  });
}

export interface BaselineSummary {
  source: typeof BASELINE_SOURCE;
  total: number;
  mapped: number;
  unmapped: number;
  policies: number;
  by_product: Array<{
    product: BaselineProduct;
    label: string;
    items: number;
    mapped: number;
    policies: number;
    platforms: string[];
  }>;
  frameworks: Array<{ framework: string; controls: number; policies: number }>;
}

export function summarize(): BaselineSummary {
  const byProduct = BASELINE_PRODUCTS.map((product) => {
    const items = BASELINE_CATALOG.filter((item) => item.product === product);
    return {
      product,
      label: BASELINE_PRODUCT_LABELS[product],
      items: items.length,
      mapped: items.filter((item) => item.policy_refs.length > 0).length,
      policies: Object.values(BASELINE_POLICY_META).filter((meta) => meta.product === product).length,
      platforms: [...new Set(items.map((item) => item.platform).filter((platform): platform is string => platform !== null))].sort(),
    };
  });

  const frameworks = new Map<string, { controls: Set<string>; policies: Set<string> }>();
  for (const meta of Object.values(BASELINE_POLICY_META)) {
    for (const control of meta.compliance_controls) {
      const entry = frameworks.get(control.framework) ?? { controls: new Set<string>(), policies: new Set<string>() };
      entry.controls.add(control.control);
      entry.policies.add(meta.policy_ref);
      frameworks.set(control.framework, entry);
    }
  }

  return {
    source: BASELINE_SOURCE,
    total: BASELINE_CATALOG.length,
    mapped: BASELINE_CATALOG.filter((item) => item.policy_refs.length > 0).length,
    unmapped: BASELINE_CATALOG.filter((item) => item.policy_refs.length === 0).length,
    policies: Object.keys(BASELINE_POLICIES).length,
    by_product: byProduct,
    frameworks: [...frameworks.entries()]
      .map(([framework, entry]) => ({ framework, controls: entry.controls.size, policies: entry.policies.size }))
      .sort((a, b) => a.framework.localeCompare(b.framework)),
  };
}

/* -------------------------------------------------------------------------------------------
 * Posture
 * ----------------------------------------------------------------------------------------- */

/**
 * `unproven` is the starting state and the important one: a baseline nobody has evaluated is not
 * passing, and this platform's whole compliance stance is that silence is not evidence. `drift`
 * means it passed once and then stopped reporting inside its window — also not passing.
 */
export type BaselineStatus = "compliant" | "violation" | "drift" | "unproven";

export interface BaselinePostureEntry {
  policy_ref: string;
  product: BaselineProduct;
  severity: Policy["severity"];
  requirement: string;
  description: string;
  status: BaselineStatus;
  last_evaluated_at: string | null;
  last_result: string | null;
  evaluation_window_hours: number;
  evidence_fields: string[];
  compliance_controls: BaselinePolicyMeta["compliance_controls"];
  remediation: BaselinePolicyMeta["remediation"];
  backed_by_count: number;
}

export interface BaselinePosture {
  summary: Record<BaselineStatus, number> & { total: number };
  by_product: Array<{ product: BaselineProduct; label: string } & Record<BaselineStatus, number>>;
  policies: BaselinePostureEntry[];
}

export function baselineStatus(
  latest: { result: string; timestamp: string } | undefined,
  windowHours: number,
  now: Date
): BaselineStatus {
  if (!latest) return "unproven";
  if (now.getTime() - Date.parse(latest.timestamp) > windowHours * 3_600_000) return "drift";
  return latest.result === "allow" ? "compliant" : "violation";
}

export function buildPosture(latestByPolicy: Map<string, { result: string; timestamp: string }>, now = new Date()): BaselinePosture {
  const entries: BaselinePostureEntry[] = Object.values(BASELINE_POLICY_META).map((meta) => {
    const policy = BASELINE_POLICIES[meta.policy_ref];
    const latest = latestByPolicy.get(meta.policy_ref);
    return {
      policy_ref: meta.policy_ref,
      product: meta.product,
      severity: policy.severity,
      requirement: meta.requirement,
      description: policy.description,
      status: baselineStatus(latest, meta.evaluation_window_hours, now),
      last_evaluated_at: latest?.timestamp ?? null,
      last_result: latest?.result ?? null,
      evaluation_window_hours: meta.evaluation_window_hours,
      evidence_fields: meta.evidence_fields,
      compliance_controls: meta.compliance_controls,
      remediation: meta.remediation,
      backed_by_count: BASELINE_CATALOG.filter((item) => item.policy_refs.includes(meta.policy_ref)).length,
    };
  });

  const tally = (subset: BaselinePostureEntry[]) => ({
    compliant: subset.filter((entry) => entry.status === "compliant").length,
    violation: subset.filter((entry) => entry.status === "violation").length,
    drift: subset.filter((entry) => entry.status === "drift").length,
    unproven: subset.filter((entry) => entry.status === "unproven").length,
  });

  return {
    summary: { ...tally(entries), total: entries.length },
    by_product: BASELINE_PRODUCTS.map((product) => ({
      product,
      label: BASELINE_PRODUCT_LABELS[product],
      ...tally(entries.filter((entry) => entry.product === product)),
    })),
    policies: entries.sort((a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity) || a.policy_ref.localeCompare(b.policy_ref)),
  };
}

/** Compliance controls assembled from the baseline layer, in the same shape the engine's
 * drift-aware controlStatus() already understands, so baseline evidence ages exactly like
 * every other control's rather than getting its own bespoke notion of freshness. */
export const BASELINE_CONTROLS: Record<string, Control> = (() => {
  const controls: Record<string, Control> = {};
  for (const meta of Object.values(BASELINE_POLICY_META)) {
    for (const mapping of meta.compliance_controls) {
      const id = `${mapping.framework}.${mapping.control}`.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
      const existing = controls[id];
      if (existing) {
        existing.mapped_policies.push(meta.policy_ref);
        continue;
      }
      controls[id] = {
        id,
        framework: mapping.framework,
        title: `${mapping.framework} ${mapping.control} — Microsoft security baseline posture`,
        description: `Serviced by the Basyrix baseline posture policies derived from the SecurityBaselines repo. Evidence is a posture evaluation written to the audit trail; no evaluation inside the window is reported as drift, not as compliance.`,
        mapped_policies: [meta.policy_ref],
        evidence_source: { node_type: "audit", log_fields: ["baseline.policy_ref", "baseline.result", "baseline.context"] },
        evaluation: "continuous",
        drift_detection: {
          evaluation_window_minutes: meta.evaluation_window_hours * 60,
          on_drift: { channel: "soc-oncall", severity: BASELINE_POLICIES[meta.policy_ref].severity },
        },
      };
    }
  }
  return controls;
})();
