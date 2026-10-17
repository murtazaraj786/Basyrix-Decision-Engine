/**
 * iOS detection for implants nobody has published indicators for yet.
 *
 * These encode how mercenary implants have *behaved*, not what they were called, so they keep
 * working when a vendor renames its processes or rotates its infrastructure:
 *
 * - Persistence outside the OS image. Everything Apple ships runs from the sealed system volume,
 *   a cryptex, or an App Store bundle. Kaspersky's analysis of shutdown.log (2024) found Pegasus,
 *   Reign and Predator processes running from /private/var/db/ and /private/var/tmp/, and stalling
 *   reboot while they did -- which is why shutdown.log is such a good place to look.
 * - Daemon mimicry. Implants name themselves like Apple daemons ("roleaccountd", "com.apple.*")
 *   but cannot live where Apple's daemons live.
 * - Exploit residue. Zero-click chains (FORCEDENTRY, BLASTPASS) were found because they crashed
 *   the processes that parse attacker-controlled content -- the iMessage transcoder, BlastDoor,
 *   image decoders. One crash means nothing; a cluster in those processes is worth a look.
 */
import type { Artifacts, Finding } from "../types";
import { remediationFor } from "./remediation";

const SYSTEM_PREFIXES = [
  "/System/",
  "/usr/",
  "/sbin/",
  "/bin/",
  "/Applications/",
  "/Developer/",
  "/AppleInternal/",
  "/Library/Apple/",
  "/private/preboot/",
  "/private/var/containers/Bundle/Application/",
  "/var/containers/Bundle/Application/",
  "/private/var/staged_system_apps/",
  "/var/staged_system_apps/",
];

/** Where implants have actually been found persisting (Kaspersky, Amnesty, Citizen Lab). */
const HOT_PREFIXES = ["/private/var/db/", "/private/var/tmp/", "/private/var/root/", "/var/db/", "/var/tmp/", "/var/root/"];

function isSystemPath(path: string): boolean {
  return SYSTEM_PREFIXES.some((p) => path.startsWith(p));
}

function isHotPath(path: string): boolean {
  return HOT_PREFIXES.some((p) => path.startsWith(p));
}

function looksLikeAppleDaemon(name: string): boolean {
  return name.startsWith("com.apple.") || /^[a-z]{3,}d$/.test(name);
}

const EXPLOIT_SURFACE = new Set([
  "IMTranscoderAgent",
  "MessagesBlastDoorService",
  "BlastDoor",
  "imagent",
  "IMDPersistenceAgent",
  "identityservicesd",
  "mediaserverd",
  "mediaparserd",
  "ImageIOXPCService",
  "CommCenter",
  // The 2025 ImageIO DNG chain arrived through WhatsApp; the payload parsed inside its process.
  "WhatsApp",
  // In-app ads and websites render here, including WKWebView inside apps. AdFection (2026) used
  // targeted ads as the zero-click delivery path, so this stays on the list, counted in numbers.
  "com.apple.WebKit.WebContent",
]);
/** WebContent and WhatsApp crash for ordinary reasons constantly; they only count in numbers. */
const NOISY = new Set(["com.apple.WebKit.WebContent", "WhatsApp"]);
const MEMORY_EXCEPTIONS = /EXC_BAD_ACCESS|KERN_INVALID_ADDRESS|KERN_PROTECTION_FAILURE|EXC_GUARD|SIGSEGV|SIGBUS/;

export function iosHeuristics(a: Artifacts): Finding[] {
  const findings: Finding[] = [];

  // 1. Processes that delayed shutdown from outside the OS image.
  const delays = (a.shutdown_delays ?? []).filter((d) => d.path && !isSystemPath(d.path));
  if (delays.length) {
    const hot = delays.filter((d) => isHotPath(d.path));
    findings.push({
      id: "ios.persistence.shutdown",
      kind: "heuristic",
      severity: hot.length ? "high" : "medium",
      confidence: hot.length ? "medium" : "low",
      title: hot.length ? "Hidden process stalled your last restart" : "Unusual process stalled your last restart",
      detail:
        `${delays.length} process${delays.length === 1 ? "" : "es"} running from outside iOS's sealed system and app locations kept the phone from shutting down cleanly. ` +
        (hot.length
          ? "Some ran from system folders where Pegasus, Predator and Reign were found hiding -- the shutdown.log method Kaspersky published in 2024."
          : "This is how unknown implants have been spotted before, though some jailbreak and enterprise tools do it too."),
      category: "unknown",
      evidence: delays.slice(0, 25).map((d) => ({ type: "heuristic", value: `shutdown delay: ${d.path}${d.count && d.count > 1 ? ` (x${d.count})` : ""}` })),
      remediation: remediationFor("unknown", "ios"),
      references: ["https://securelist.com/shutdown-log-lightweight-ios-malware-detection-method/111734/"],
    });
  }

  // 2. Running processes from outside the OS image.
  const strays = (a.processes ?? []).filter((p) => p.path && p.path.startsWith("/") && !isSystemPath(p.path));
  if (strays.length) {
    const hot = strays.filter((p) => isHotPath(p.path!));
    findings.push({
      id: "ios.persistence.process",
      kind: "heuristic",
      severity: hot.length ? "high" : "medium",
      confidence: hot.length ? "medium" : "low",
      title: hot.length ? "Process running from a known implant hiding place" : "Process running from an unusual location",
      detail: `${strays.length} running process${strays.length === 1 ? "" : "es"} came from outside iOS's system volume and App Store bundles.`,
      category: "unknown",
      evidence: strays.slice(0, 25).map((p) => ({ type: "heuristic", value: `${p.name} @ ${p.path}` })),
      remediation: remediationFor("unknown", "ios"),
    });
  }

  // 3. Apple-daemon look-alikes living outside Apple's locations.
  const mimics = [...strays, ...delays.map((d) => ({ name: d.path.split("/").filter(Boolean).pop() ?? "", path: d.path }))].filter(
    (p) => p.name && looksLikeAppleDaemon(p.name)
  );
  if (mimics.length) {
    findings.push({
      id: "ios.mimicry",
      kind: "heuristic",
      severity: "high",
      confidence: "medium",
      title: "Process disguised as an Apple system service",
      detail:
        "A process is named like an Apple daemon but does not live where Apple's daemons live. Mercenary implants have used exactly this disguise (e.g. Pegasus's \"roleaccountd\").",
      category: "unknown",
      evidence: dedupeValues(mimics.map((p) => `${p.name} @ ${p.path}`)).slice(0, 25).map((value) => ({ type: "heuristic", value })),
      remediation: remediationFor("unknown", "ios"),
    });
  }

  // 4. Crash clusters in the zero-click attack surface.
  const surface = (a.crashes ?? []).filter((c) => EXPLOIT_SURFACE.has(c.process));
  const meaningful = surface.filter((c) => !NOISY.has(c.process));
  const noisy = surface.length - meaningful.length;
  const memory = meaningful.filter((c) => c.exception && MEMORY_EXCEPTIONS.test(c.exception));
  if (meaningful.length >= 2 || noisy >= 5 || memory.length >= 1) {
    const strong = memory.length >= 2 || meaningful.length >= 4;
    findings.push({
      id: "ios.exploit_residue",
      kind: "heuristic",
      severity: strong ? "high" : "medium",
      confidence: "low",
      title: "Crash pattern consistent with a zero-click exploit attempt",
      detail:
        "Apps that process incoming messages, images and web content crashed in a pattern similar to what FORCEDENTRY and BLASTPASS left behind. Crashes happen for ordinary reasons too, so this is a lead for a specialist, not a diagnosis.",
      category: "unknown",
      evidence: surface.slice(0, 25).map((c) => ({ type: "heuristic", value: `${c.process}${c.exception ? ` (${c.exception})` : ""}${c.ts ? ` at ${c.ts}` : ""}` })),
      remediation: remediationFor("unknown", "ios"),
      references: ["https://citizenlab.ca/2023/09/blastpass-nso-group-iphone-zero-click-zero-day-exploit-captured-in-the-wild/"],
    });
  }

  return findings;
}

function dedupeValues(xs: string[]): string[] {
  return [...new Set(xs)];
}
