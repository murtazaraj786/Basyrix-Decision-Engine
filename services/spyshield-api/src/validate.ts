/**
 * Untrusted input -> ScanSubmission. Anything not explicitly listed is dropped, every string is
 * length-capped and every list is count-capped, so a hostile client can neither bloat storage nor
 * smuggle extra data (contacts, messages) into a scan record.
 */
import type { Artifacts, Device, PackageInfo, Posture, ScanSubmission } from "./types";

const MAX_STR = 512;
const MAX_LIST = 5000;
const MAX_PACKAGES = 3000;

const str = (v: unknown, max = MAX_STR): string | undefined => (typeof v === "string" && v.length ? v.slice(0, max) : undefined);
const bool = (v: unknown): boolean | undefined => (typeof v === "boolean" ? v : undefined);
const strList = (v: unknown, max = MAX_LIST): string[] | undefined =>
  Array.isArray(v) ? v.map((x) => str(x)).filter((x): x is string => Boolean(x)).slice(0, max) : undefined;
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});

function list<T>(v: unknown, map: (o: Record<string, unknown>) => T | undefined, max = MAX_LIST): T[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const out: T[] = [];
  for (const item of v) {
    if (out.length >= max) break;
    const mapped = map(obj(item));
    if (mapped !== undefined) out.push(mapped);
  }
  return out;
}

function pkg(o: Record<string, unknown>): PackageInfo | undefined {
  const id = str(o.id, 256);
  if (!id) return undefined;
  return {
    id,
    label: str(o.label, 128),
    installer: o.installer === null ? null : str(o.installer, 256),
    system: bool(o.system),
    enabled: bool(o.enabled),
    launcher: bool(o.launcher),
    cert_sha1: strList(o.cert_sha1, 8),
    cert_sha256: strList(o.cert_sha256, 8),
    apk_sha256: str(o.apk_sha256, 64),
    permissions: strList(o.permissions, 200),
    first_install: str(o.first_install, 40),
  };
}

function posture(o: Record<string, unknown>): Posture {
  return {
    rooted: bool(o.rooted),
    bootloader_unlocked: bool(o.bootloader_unlocked),
    selinux: str(o.selinux, 32),
    adb_enabled: bool(o.adb_enabled),
    developer_options: bool(o.developer_options),
    unknown_sources: bool(o.unknown_sources),
    play_protect: o.play_protect === null ? null : bool(o.play_protect),
    lockdown_mode: o.lockdown_mode === null ? null : bool(o.lockdown_mode),
  };
}

export function parseSubmission(body: unknown): ScanSubmission | string {
  const b = obj(body);
  if (b.platform !== "ios" && b.platform !== "android") return "platform must be 'ios' or 'android'";
  const sources = ["sysdiagnose", "bugreport", "android_app", "link", "manual"] as const;
  const source = sources.find((s) => s === b.source) ?? "manual";
  const d = obj(b.device);
  const device: Device = {
    model: str(d.model, 128),
    manufacturer: str(d.manufacturer, 128),
    os_version: str(d.os_version, 32),
    build: str(d.build, 64),
    security_patch: str(d.security_patch, 16),
    label: str(d.label, 128),
  };
  const a = obj(b.artifacts);
  const artifacts: Artifacts = {
    processes: list(a.processes, (o) => {
      const name = str(o.name, 256);
      return name ? { name, path: str(o.path) } : undefined;
    }),
    shutdown_delays: list(a.shutdown_delays, (o) => {
      const path = str(o.path);
      return path ? { path, pid: typeof o.pid === "number" ? o.pid : undefined, count: typeof o.count === "number" ? o.count : undefined } : undefined;
    }),
    crashes: list(a.crashes, (o) => {
      const process = str(o.process, 256);
      return process ? { process, exception: str(o.exception, 128), ts: str(o.ts, 40) } : undefined;
    }),
    file_paths: strList(a.file_paths),
    file_names: strList(a.file_names),
    file_hashes: strList(a.file_hashes),
    domains: strList(a.domains),
    urls: strList(a.urls, 200),
    emails: strList(a.emails, 200),
    ips: strList(a.ips),
    profiles: strList(a.profiles, 200),
    packages: list(a.packages, pkg, MAX_PACKAGES),
    accessibility_services: strList(a.accessibility_services, 200),
    device_admins: strList(a.device_admins, 200),
    notification_listeners: strList(a.notification_listeners, 200),
    android_properties: strList(a.android_properties, 2000),
    posture: a.posture ? posture(obj(a.posture)) : undefined,
  };
  // Strip empty keys so stored artifacts stay small.
  for (const k of Object.keys(artifacts) as (keyof Artifacts)[]) if (artifacts[k] === undefined) delete artifacts[k];
  for (const k of Object.keys(device) as (keyof Device)[]) if (device[k] === undefined) delete device[k];
  return { platform: b.platform, source, device, artifacts };
}
