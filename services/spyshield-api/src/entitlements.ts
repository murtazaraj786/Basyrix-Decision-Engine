/**
 * Plans: what each tier *sees*. Never what each tier is *protected by*.
 *
 * Every scan runs every detector for every account. Plan gating is applied afterwards, to the
 * output only, and it hides *detail* -- never the verdict. A free user whose phone matches
 * Predator is told their phone is compromised and is given the safety steps and the free helpline;
 * what Pro adds is which family, the evidence, and the full remediation. Telling someone "clean"
 * because they hadn't paid, when we had in fact matched a mercenary implant, could get them hurt.
 *
 *   free        The basic plan: what `shield_atlas` customers and consumer `spyshield` accounts get.
 *               Pegasus in full + iOS persistence checks (the Pegasus method) + device exposure &
 *               hygiene + link checks. Other families and unknown-exploit heuristics: detected,
 *               flagged, detail locked. Last 3 scans kept visible.
 *   pro         Every family, every heuristic, anti-malware detail (known malware apps, links and
 *               infrastructure from abuse.ch -- see malware.ts), full history, retro-hunt detail.
 *   enterprise  Pro + enrolled fleet devices, SecOps forwarding, webhooks, God's Eye view.
 */
import { hasBusinessAccess } from "../../shared/auth/permissions";
import { FREE_FEED_IDS } from "./feed-catalog";
import { HELPLINE } from "./detect/remediation";
import type { DetectionResult, Finding, Plan } from "./types";

export function planFor(roles: string[]): Plan {
  // Business access is one shared definition (BUSINESS_ROLES in services/shared/auth/permissions.ts).
  // `shield_atlas` is not in it, so a new signup can scan and read reports but never reaches fleet
  // enrollment, SecOps forwarding, webhooks or God's Eye.
  if (hasBusinessAccess(roles)) return "enterprise";
  if (roles.includes("spyshield_pro")) return "pro";
  return "free";
}

export const ENTITLEMENTS = {
  free: { all_families: false, unknown_heuristics: false, anti_malware: false, history_limit: 3, retrohunt_detail: false, fleet: false, secops: false, godseye: false },
  pro: { all_families: true, unknown_heuristics: true, anti_malware: true, history_limit: null, retrohunt_detail: true, fleet: false, secops: false, godseye: false },
  enterprise: { all_families: true, unknown_heuristics: true, anti_malware: true, history_limit: null, retrohunt_detail: true, fleet: true, secops: true, godseye: true },
} as const satisfies Record<Plan, Record<string, unknown>>;

// Permission/administrator reviews are not a paid spyware diagnosis; show the actual evidence
// and safe access-review steps rather than the generic locked spyware/removal message.
const FREE_HEURISTIC_PREFIXES = ["ios.persistence.", "link.shape.", "android.spyware_profile."];

function freeCanSee(f: Finding): boolean {
  if (f.kind === "exposure" || f.kind === "hygiene") return true;
  if (f.kind === "ioc") return (FREE_FEED_IDS as readonly string[]).includes(f.feed ?? "");
  return FREE_HEURISTIC_PREFIXES.some((p) => f.id.startsWith(p));
}

function lockedTitle(f: Finding): string {
  switch (f.category) {
    case "mercenary":
      return "Mercenary spyware indicators found";
    case "state":
    case "apt":
      return "Nation-state spyware indicators found";
    case "stalkerware":
      return "Stalkerware found";
    case "monitoring":
      return "Monitoring app found";
    case "forensic":
      return "Forensic extraction traces found";
    case "commodity":
      return "Malware found";
    case "adtech":
      return "Contact with a spyware ad-targeting network";
    default:
      return f.kind === "heuristic" ? "Suspicious activity found" : "Spyware indicators found";
  }
}

function lock(f: Finding): Finding {
  const urgent = f.severity === "critical" || f.severity === "high";
  if (f.category === "commodity") {
    // Known malware: which app to remove and how is safety guidance, so it stays visible. Pro adds
    // the malware family, the matched indicators and their sources.
    return {
      id: f.id,
      kind: f.kind,
      severity: f.severity,
      confidence: f.confidence,
      category: f.category,
      locked: true,
      title: lockedTitle(f),
      detail: "Basyrix Shield found known malware. The steps below are what to do now; which malware family it is and the exact evidence are in Basyrix Shield Pro.",
      evidence: f.evidence.filter((e) => e.type === "app_id"),
      remediation: f.remediation,
    };
  }
  return {
    id: f.id,
    kind: f.kind,
    severity: f.severity,
    confidence: f.confidence,
    category: f.category,
    locked: true,
    title: lockedTitle(f),
    detail: "Basyrix Shield found this on your device. Which spyware it is, the exact evidence and the full recovery steps are in Basyrix Shield Pro.",
    evidence: [],
    // Safety guidance is never paywalled.
    remediation: urgent
      ? [
          "Do not factory-reset the phone yet -- that destroys the evidence needed to confirm the infection.",
          `Free, confidential help for journalists, activists and civil society: ${HELPLINE}`,
          "Until it is checked, move sensitive conversations to a different device.",
        ]
      : ["Upgrade to see what was found and how to remove it."],
  };
}

export function applyPlan(result: DetectionResult, plan: Plan): DetectionResult & { plan: Plan; locked_count: number } {
  if (plan !== "free") return { ...result, plan, locked_count: 0 };
  let locked = 0;
  const findings = result.findings.map((f) => {
    if (freeCanSee(f)) return f;
    locked++;
    return lock(f);
  });
  return { ...result, findings, plan, locked_count: locked };
}
