/**
 * Turns what a person reports from their own phone (check_device_findings) into the ScanSubmission
 * spyshield-api's detection engine evaluates, as a `manual` scan. Field names and shapes mirror
 * services/spyshield-api/src/types.ts; spyshield-api re-validates and caps everything itself
 * (validate.ts), so this only maps vocabulary -- it is not a trust boundary.
 *
 * The one judgement here is apps the user can't identify by package name. Android's capability
 * heuristic (accessibility + device admin + notification access + hidden icon + sideloaded) keys
 * on the package id, so an app reported by name only gets a stable synthetic id ("reported:<name>")
 * used consistently across every list it appears in. It can't match a published indicator -- those
 * are package ids -- but the heuristic still works, which is the part that catches unknown spyware.
 */
import type { Platform } from "./hunt";

export const PERMISSIONS: Record<string, string[]> = {
  sms: ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS"],
  call_log: ["android.permission.READ_CALL_LOG"],
  microphone: ["android.permission.RECORD_AUDIO"],
  camera: ["android.permission.CAMERA"],
  location: ["android.permission.ACCESS_FINE_LOCATION"],
  location_always: ["android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION"],
  contacts: ["android.permission.READ_CONTACTS"],
  phone: ["android.permission.READ_PHONE_STATE"],
  display_over_apps: ["android.permission.SYSTEM_ALERT_WINDOW"],
  usage_access: ["android.permission.PACKAGE_USAGE_STATS"],
  all_files: ["android.permission.MANAGE_EXTERNAL_STORAGE"],
  install_apps: ["android.permission.REQUEST_INSTALL_PACKAGES"],
};

export interface ReportedApp {
  name: string;
  package_id?: string;
  from_store?: boolean;
  icon_visible?: boolean;
  has_accessibility?: boolean;
  is_device_admin?: boolean;
  reads_notifications?: boolean;
  permissions?: string[];
}

export interface DeviceFindings {
  platform: Platform;
  device?: { model?: string; os_version?: string; security_patch?: string };
  apps?: ReportedApp[];
  profiles?: string[];
  domains?: string[];
  urls?: string[];
  emails?: string[];
  ips?: string[];
  file_names?: string[];
  file_hashes?: string[];
  posture?: {
    rooted?: boolean;
    unknown_sources?: boolean;
    play_protect?: boolean;
    developer_options?: boolean;
    adb_enabled?: boolean;
    lockdown_mode?: boolean;
  };
}

const PACKAGE_ID = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/;

function appId(app: ReportedApp): string {
  const id = app.package_id?.trim();
  if (id && PACKAGE_ID.test(id)) return id;
  return `reported:${app.name.trim().toLowerCase().replace(/\s+/g, " ").slice(0, 100)}`;
}

const cleanList = (values: string[] | undefined) => (values ?? []).map((v) => String(v).trim()).filter(Boolean);

export function toSubmission(f: DeviceFindings) {
  const apps = (f.apps ?? []).filter((a) => a && typeof a.name === "string" && a.name.trim());
  const packages = apps.map((a) => ({
    id: appId(a),
    label: a.name.trim().slice(0, 128),
    // Unknown origin is left as "not from a store": the heuristic still needs real capability
    // signals (accessibility, admin, hidden icon...) to score, so this alone never flags an app.
    installer: a.from_store === true ? "com.android.vending" : null,
    ...(a.icon_visible === undefined ? {} : { launcher: a.icon_visible }),
    permissions: [...new Set((a.permissions ?? []).flatMap((p) => PERMISSIONS[p] ?? []))],
  }));
  const withFlag = (flag: keyof ReportedApp) => apps.filter((a) => a[flag] === true).map(appId);

  const artifacts: Record<string, unknown> = {
    packages,
    accessibility_services: withFlag("has_accessibility"),
    device_admins: withFlag("is_device_admin"),
    notification_listeners: withFlag("reads_notifications"),
    profiles: cleanList(f.profiles),
    domains: cleanList(f.domains),
    urls: cleanList(f.urls),
    emails: cleanList(f.emails),
    ips: cleanList(f.ips),
    file_names: cleanList(f.file_names),
    file_hashes: cleanList(f.file_hashes).map((h) => h.toLowerCase()),
  };
  for (const [k, v] of Object.entries(artifacts)) if (Array.isArray(v) && v.length === 0) delete artifacts[k];
  if (f.posture && Object.values(f.posture).some((v) => typeof v === "boolean")) artifacts.posture = f.posture;

  return { platform: f.platform, source: "manual" as const, device: f.device ?? {}, artifacts };
}

/** True when the report contains nothing the engine can evaluate -- the model should ask more. */
export function isEmptyReport(submission: ReturnType<typeof toSubmission>): boolean {
  return Object.keys(submission.artifacts).length === 0 && !submission.device.os_version;
}
