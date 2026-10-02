/**
 * Suspicious-link heuristics, for links that match no published indicator. Pegasus, Predator and
 * Hermit infections often began with a one-time link in an SMS or WhatsApp message; their domains
 * are only published after an investigation, so the shape of a link is the early warning.
 */
import type { Finding } from "../types";
import { hostOf, isIPv4 } from "./ioc";

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "t.ly", "s.id", "tiny.cc",
]);

export function linkHeuristics(urls: string[]): Finding[] {
  const findings: Finding[] = [];
  for (const url of urls.slice(0, 50)) {
    const host = hostOf(url);
    if (!host) continue;
    const reasons: string[] = [];
    let severity: Finding["severity"] = "low";
    if (isIPv4(host)) (reasons.push("points at a raw IP address instead of a name"), (severity = "medium"));
    if (host.split(".").some((l) => l.startsWith("xn--"))) (reasons.push("uses look-alike international characters (punycode)"), (severity = "medium"));
    if (/^[a-z][a-z0-9+.-]*:\/\/[^/]*@/i.test(url)) (reasons.push("hides its real destination after an @"), (severity = "medium"));
    if (SHORTENERS.has(host)) reasons.push("is a shortened link that hides where it goes");
    if (host.split(".").length >= 5) reasons.push("has an unusually deep chain of subdomains");
    if (!reasons.length) continue;
    findings.push({
      id: `link.shape.${host}`,
      kind: "heuristic",
      severity,
      confidence: "low",
      title: `Suspicious link: ${host}`,
      detail: `This link ${reasons.join(", ")}. It isn't on any spyware list, but these are tricks used to deliver one-click spyware.`,
      category: "unknown",
      evidence: [{ type: "url", value: url }],
      remediation: ["Don't open it on your phone. If it arrived unexpectedly, especially with urgent wording, keep the message and ask a specialist."],
    });
  }
  return findings;
}
