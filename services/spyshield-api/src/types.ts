import type { Category } from "./feed-catalog";
import type { IocType } from "./stix";

export type Platform = "ios" | "android";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";
export type Verdict = "compromised" | "suspicious" | "at_risk" | "clean";
export type Plan = "free" | "pro" | "enterprise";

export interface PackageInfo {
  id: string;
  label?: string;
  installer?: string | null;
  system?: boolean;
  enabled?: boolean;
  /** Shown in the launcher. Spyware typically hides its icon after setup. */
  launcher?: boolean;
  cert_sha1?: string[];
  cert_sha256?: string[];
  apk_sha256?: string;
  permissions?: string[];
  first_install?: string;
}

export interface Posture {
  rooted?: boolean;
  bootloader_unlocked?: boolean;
  selinux?: string;
  adb_enabled?: boolean;
  developer_options?: boolean;
  unknown_sources?: boolean;
  play_protect?: boolean | null;
  lockdown_mode?: boolean | null;
}

/**
 * What a device sends. Only indicator-relevant fields -- never message contents, photos, contacts
 * or raw logs. The web scanner and the Android app extract these on the device; the server never
 * sees the sysdiagnose / bugreport itself.
 */
export interface Artifacts {
  processes?: { name: string; path?: string }[];
  /** iOS shutdown.log "remaining client pid: N (path)" entries -- processes that delayed a reboot. */
  shutdown_delays?: { path: string; pid?: number; count?: number }[];
  crashes?: { process: string; exception?: string; ts?: string }[];
  file_paths?: string[];
  file_names?: string[];
  file_hashes?: string[];
  domains?: string[];
  urls?: string[];
  emails?: string[];
  ips?: string[];
  profiles?: string[];
  packages?: PackageInfo[];
  accessibility_services?: string[];
  device_admins?: string[];
  notification_listeners?: string[];
  android_properties?: string[];
  posture?: Posture;
}

export interface Device {
  model?: string;
  manufacturer?: string;
  os_version?: string;
  build?: string;
  security_patch?: string;
  label?: string;
}

export interface ScanSubmission {
  platform: Platform;
  source: "sysdiagnose" | "bugreport" | "android_app" | "link" | "manual";
  device?: Device;
  artifacts: Artifacts;
}

export interface Evidence {
  type: IocType | "heuristic" | "posture" | "version";
  value: string;
}

export interface Finding {
  id: string;
  kind: "ioc" | "heuristic" | "exposure" | "hygiene";
  severity: Severity;
  confidence: Confidence;
  title: string;
  detail: string;
  feed?: string;
  family?: string;
  operator?: string;
  category?: Category | "unknown";
  evidence: Evidence[];
  remediation: string[];
  references?: string[];
  /** Set by entitlements.ts when the viewer's plan doesn't include this finding's detail. The
   * finding still counts toward the verdict -- a free user is never told "clean" over a hit. */
  locked?: boolean;
}

export interface DetectionResult {
  verdict: Verdict;
  score: number;
  findings: Finding[];
  summary: string;
  feeds_version: string;
  indicators_checked: number;
}
