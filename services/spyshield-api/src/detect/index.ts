import type { IocIndex } from "../iocs";
import type { DetectionResult, Finding, ScanSubmission, Severity, Verdict } from "../types";
import { androidHeuristics } from "./android";
import { iosExposure } from "./exposure";
import { iosHeuristics } from "./ios";
import { matchIocs } from "./ioc";
import { linkHeuristics } from "./links";

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const SEVERITY_SCORE: Record<Severity, number> = { critical: 100, high: 40, medium: 15, low: 5, info: 0 };

/** Runs every detector. Always the full result -- plan gating happens afterwards, on output, in
 * entitlements.ts, so a free account and a paid one get the same verdict for the same phone.
 * `extra` carries findings from async detectors (the malware table, see malware.ts). */
export function detect(sub: ScanSubmission, index: IocIndex, extra: Finding[] = []): DetectionResult {
  const a = sub.artifacts;
  const findings: Finding[] = [...matchIocs(index, a, sub.platform), ...extra];
  if (sub.platform === "ios") findings.push(...iosHeuristics(a), ...iosExposure(sub.device));
  else findings.push(...androidHeuristics(a, sub.device));
  if (a.urls?.length) {
    // A link that already matched a published indicator doesn't also need a "looks odd" warning.
    const matched = new Set(findings.filter((f) => f.kind === "ioc").flatMap((f) => f.evidence.map((e) => e.value)));
    findings.push(...linkHeuristics(a.urls).filter((f) => !f.evidence.some((e) => matched.has(e.value))));
  }

  findings.sort((x, y) => SEVERITY_ORDER.indexOf(x.severity) - SEVERITY_ORDER.indexOf(y.severity));
  const verdict = verdictOf(findings);
  return {
    verdict,
    score: Math.min(100, findings.reduce((s, f) => s + SEVERITY_SCORE[f.severity], 0)),
    findings,
    summary: summaryOf(verdict, findings),
    feeds_version: index.version,
    indicators_checked: index.total,
  };
}

export function verdictOf(findings: Finding[]): Verdict {
  const iocs = findings.filter((f) => f.kind === "ioc");
  if (iocs.some((f) => f.category !== "monitoring" && f.confidence === "high" && (f.severity === "critical" || f.severity === "high"))) return "compromised";
  if (iocs.length || findings.some((f) => f.kind === "heuristic" && f.severity !== "low" && f.severity !== "info")) return "suspicious";
  if (findings.some((f) => (f.kind === "exposure" || f.kind === "hygiene" || f.kind === "heuristic") && f.severity !== "info")) return "at_risk";
  return "clean";
}

function summaryOf(verdict: Verdict, findings: Finding[]): string {
  switch (verdict) {
    case "compromised":
      return isMalwareOnly(findings)
        ? "Something on this device matches known malware. Follow the steps below before doing anything else."
        : "This device matches published indicators of a known spyware infection. Follow the steps below before doing anything else.";
    case "suspicious":
      return "Basyrix Shield found signs that need a closer look. They aren't proof of infection on their own.";
    case "at_risk":
      return `No known spyware or malware found, but ${findings.length} weakness${findings.length === 1 ? "" : "es"} could make an attack easier.`;
    default:
      return "No known spyware, malware or suspicious activity found in what this scan could see.";
  }
}

/** True when every serious known-threat hit is commodity malware rather than spyware. */
export function isMalwareOnly(findings: Finding[]): boolean {
  const serious = findings.filter((f) => f.kind === "ioc" && (f.severity === "critical" || f.severity === "high"));
  return serious.length > 0 && serious.every((f) => f.category === "commodity");
}
