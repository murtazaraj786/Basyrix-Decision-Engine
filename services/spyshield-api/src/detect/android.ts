/**
 * Android detection for spyware nobody has published indicators for yet, plus device hygiene.
 *
 * The capability profile is what every Android implant needs regardless of who wrote it: to read
 * the screen it needs an accessibility service; to resist removal, device admin; to read messages
 * from other apps, a notification listener; and it hides its launcher icon so the owner forgets
 * it. A sideloaded app combining several of these is the signature of stalkerware and mercenary
 * implants alike (Predator's Android loader, Hermit, NoviSpy all fit it).
 */
import type { Artifacts, Device, Finding, PackageInfo } from "../types";
import { remediationFor } from "./remediation";

const TRUSTED_INSTALLERS = new Set([
  "com.android.vending",
  "com.google.android.feedback",
  "com.amazon.venezia",
  "com.sec.android.app.samsungapps",
  "com.huawei.appmarket",
  "com.xiaomi.market",
  "com.xiaomi.mipicks",
  "com.oppo.market",
  "com.heytap.market",
  "com.bbk.appstore",
  "com.vivo.appstore",
  "com.oneplus.backuprestore",
  "com.google.android.apps.work.clouddpc",
]);

const PERMISSION_WEIGHTS: Record<string, number> = {
  "android.permission.READ_SMS": 1,
  "android.permission.RECEIVE_SMS": 1,
  "android.permission.READ_CALL_LOG": 1,
  "android.permission.RECORD_AUDIO": 1,
  "android.permission.CAMERA": 1,
  "android.permission.ACCESS_FINE_LOCATION": 0.5,
  "android.permission.ACCESS_BACKGROUND_LOCATION": 1,
  "android.permission.READ_CONTACTS": 0.5,
  "android.permission.SYSTEM_ALERT_WINDOW": 0.5,
  "android.permission.REQUEST_INSTALL_PACKAGES": 0.5,
  "android.permission.READ_PHONE_STATE": 0.5,
  "android.permission.PACKAGE_USAGE_STATS": 1,
  "android.permission.MANAGE_EXTERNAL_STORAGE": 0.5,
};

const DISGUISE_LABEL = /\b(system|service|update|updater|security|wi-?fi|sync|google|android|settings|battery|device|framework|core)\b/i;
const SYSTEM_NAMESPACE = /^(com\.android\.|com\.google\.android\.|android\.|com\.samsung\.android\.)/;

function componentPackage(component: string): string {
  return component.split("/")[0];
}

export function isSideloaded(p: PackageInfo): boolean {
  return !p.system && !TRUSTED_INSTALLERS.has(p.installer ?? "");
}

export function androidHeuristics(a: Artifacts, device: Device | undefined): Finding[] {
  const findings: Finding[] = [];
  const access = new Set((a.accessibility_services ?? []).map(componentPackage));
  const admins = new Set((a.device_admins ?? []).map(componentPackage));
  const listeners = new Set((a.notification_listeners ?? []).map(componentPackage));

  // 1. Spyware capability profile on a sideloaded app.
  for (const p of a.packages ?? []) {
    if (!isSideloaded(p)) continue;
    const reasons: string[] = [];
    let score = 0;
    if (access.has(p.id)) (score += 3), reasons.push("can read your screen (accessibility service)");
    if (admins.has(p.id)) (score += 3), reasons.push("resists removal (device admin)");
    if (listeners.has(p.id)) (score += 2), reasons.push("reads notifications from other apps");
    if (p.launcher === false) (score += 2), reasons.push("has no launcher icon");
    let permScore = 0;
    for (const perm of p.permissions ?? []) permScore += PERMISSION_WEIGHTS[perm] ?? 0;
    if (permScore >= 3) reasons.push("holds SMS/call-log/microphone/camera/location permissions");
    score += Math.min(permScore, 4);
    if (p.label && DISGUISE_LABEL.test(p.label)) (score += 1), reasons.push(`is named like a system component ("${p.label}")`);
    if (SYSTEM_NAMESPACE.test(p.id)) (score += 2), reasons.push("uses a system-like package namespace without system app status");

    if (score >= 4) {
      const activeControl = access.has(p.id) || admins.has(p.id);
      const passiveSourceOnly = !activeControl && !listeners.has(p.id) && permScore < 3 && score < 7;
      // Notification access, a plugin without a launcher and sensitive permissions describe
      // capabilities, not observed exploitation. Do not trust app labels, installer names or
      // reported signing digests as publisher authentication. Keep all evidence for review.
      const high = score >= 7 && (activeControl || (!listeners.has(p.id) && permScore >= 3));
      const review = !activeControl;
      findings.push({
        id: passiveSourceOnly ? `android.hygiene.unverified_install.${p.id}` : review ? `android.hygiene.capability_review.${p.id}` : `android.spyware_profile.${p.id}`,
        kind: review ? "hygiene" : "heuristic",
        severity: high ? "high" : passiveSourceOnly ? "low" : "medium",
        confidence: activeControl && high ? "medium" : "low",
        title: passiveSourceOnly ? `Review app installation source: ${p.label ?? p.id}` : review ? `Review sensitive app access: ${p.label ?? p.id}` : `Review potentially intrusive app access: ${p.label ?? p.id}`,
        detail: `Reported installation source: ${p.installer || "unknown"}. This source is not on the recognized store list; that is not proof of malware or of the publisher’s identity. The app ${reasons.join(", ")}. ${passiveSourceOnly ? "Legitimate companion plugins may have these characteristics. Review the source and publisher without assuming infection." : review ? "Companion apps may legitimately require notification access and sensitive permissions. These reported capabilities do not establish actual monitoring or infection; verify the app and whether you expect each permission." : "Accessibility or device administration can expose private information or give an app elevated control. Review promptly if unexpected; this heuristic alone does not establish infection."}`,
        category: "unknown",
        evidence: [{ type: "app_id", value: p.id }, ...reasons.map((r) => ({ type: "heuristic" as const, value: r }))],
        remediation: passiveSourceOnly ? ["Check the app’s identity and installation source in Android Settings; a companion app may legitimately install its own plugins. Do not uninstall on provenance alone."] : [
          "Verify the app and its publisher through the official app store or device manufacturer. A familiar name or installer is not proof of authenticity.",
          "Review the app’s permissions and special access in Android Settings. If you recognize the app and need its features, keep the expected access; otherwise revoke unexpected access when safe.",
          ...(review ? [] : ["If unexpected accessibility or device administration is enabled, seek trusted security advice promptly. If abuse or coercion is possible, make a safety plan before changing access."]),
        ],
      });
    }
  }

  // 2. Implants staged where only a shell or an exploit can write.
  const staged = [
    ...(a.processes ?? []).filter((p) => p.path?.startsWith("/data/local/tmp/")).map((p) => `${p.name} @ ${p.path}`),
    ...(a.file_paths ?? []).filter((f) => f.startsWith("/data/local/tmp/")),
  ];
  if (staged.length) {
    findings.push({
      id: "android.staged_binary",
      kind: "heuristic",
      severity: "high",
      confidence: "medium",
      title: "Program running from a temporary exploit staging folder",
      detail: "/data/local/tmp is where exploit chains (including Pegasus for Android and Predator's loader) drop their payloads. Ordinary apps cannot run from there.",
      category: "unknown",
      evidence: staged.slice(0, 25).map((value) => ({ type: "heuristic", value })),
      remediation: remediationFor("unknown", "android"),
    });
  }

  // 3. Hygiene -- not compromise, but what makes compromise easier.
  const posture = a.posture ?? {};
  const hygiene = (id: string, severity: Finding["severity"], title: string, detail: string, fix: string) =>
    findings.push({ id: `android.hygiene.${id}`, kind: "hygiene", severity, confidence: "high", title, detail, evidence: [{ type: "posture", value: id }], remediation: [fix] });
  if (posture.rooted) hygiene("rooted", "high", "Phone is rooted", "Root access removes Android's app isolation -- any app granted root can read everything.", "Unroot the phone, or reflash stock firmware if you didn't root it yourself.");
  if (posture.selinux && posture.selinux.toLowerCase() === "permissive") hygiene("selinux", "high", "SELinux is disabled", "Android's core security policy is in permissive mode, which exploits rely on.", "Reflash stock firmware.");
  if (posture.bootloader_unlocked) hygiene("bootloader", "medium", "Bootloader is unlocked", "Someone with brief physical access could install modified software.", "Relock the bootloader if you didn't unlock it intentionally.");
  if (posture.play_protect === false) hygiene("play_protect", "medium", "Google Play Protect is off", "Play Protect scans apps for known malware.", "Turn it on: Play Store > profile > Play Protect.");
  if (posture.unknown_sources) hygiene("unknown_sources", "low", "Apps can be installed from outside the store", "Sideloading is how most stalkerware gets installed.", "Revoke 'Install unknown apps' for every app in Settings > Apps > Special app access.");
  if (posture.adb_enabled) hygiene("adb", "low", "USB debugging is on", "Anyone with the phone and a cable can install apps silently.", "Turn off USB debugging in Developer options.");

  // 4. Patch age.
  const patch = device?.security_patch ? Date.parse(device.security_patch) : NaN;
  if (!Number.isNaN(patch)) {
    const days = Math.floor((Date.now() - patch) / 86_400_000);
    if (days > 90) {
      findings.push({
        id: "android.exposure.patch_age",
        kind: "exposure",
        severity: days > 365 ? "high" : "medium",
        confidence: "high",
        title: `Security patch is ${days > 365 ? "over a year" : `${Math.floor(days / 30)} months`} old`,
        detail: `This phone's last security patch is from ${device!.security_patch}. Mercenary spyware is routinely delivered through Android and Chrome flaws that have since been patched.`,
        evidence: [{ type: "version", value: `security_patch ${device!.security_patch}` }],
        remediation: ["Install all pending system updates. If the phone no longer receives updates, consider replacing it -- especially if you may be a target."],
      });
    }
  }

  return findings;
}
