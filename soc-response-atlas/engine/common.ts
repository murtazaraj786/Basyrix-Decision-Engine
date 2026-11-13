// Helpers shared by every SIEM backend.

/** Duration string (15m, 1h, 2d) to minutes. */
export const mins = (d: string) => Number(d.slice(0, -1)) * { m: 1, h: 60, d: 1440 }[d.slice(-1) as "m" | "h" | "d"];
/** Minutes to the shortest m/h/d duration string. */
export const span = (m: number) => (m % 1440 === 0 ? `${m / 1440}d` : m % 60 === 0 ? `${m / 60}h` : `${m}m`);

/** Ingestion-lag cushion for match rules: each run looks back run_every + this, and a
 *  per-SIEM index-time filter (where the SIEM has one) stops the overlap re-alerting. */
export const INGEST_ALLOWANCE_MIN = 15;

/** ATT&CK Enterprise tactic IDs, from MITRE's STIX bundle (public/api/matrix-enterprise.json). */
export const TACTIC_ID: Record<string, string> = {
  Reconnaissance: "TA0043", "Resource Development": "TA0042", "Initial Access": "TA0001", Execution: "TA0002",
  Persistence: "TA0003", "Privilege Escalation": "TA0004", Stealth: "TA0005", "Defense Impairment": "TA0112",
  "Credential Access": "TA0006", Discovery: "TA0007", "Lateral Movement": "TA0008", Collection: "TA0009",
  "Command and Control": "TA0011", Exfiltration: "TA0010", Impact: "TA0040",
};
export const tacticSlug = (t: string) => t.toLowerCase().replace(/[\s&]+/g, "-");

/** Escapes a literal for use inside a regular expression. */
export const reEscape = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

/** Severity scale per SIEM, from the spec's four levels. */
export const SEVERITY = {
  informational: { splunk: 2, elastic: "low", risk: 21, sigma: "informational" },
  low: { splunk: 3, elastic: "low", risk: 21, sigma: "low" },
  medium: { splunk: 4, elastic: "medium", risk: 47, sigma: "medium" },
  high: { splunk: 5, elastic: "high", risk: 73, sigma: "high" },
} as const;

/** Description shared by every backend: the spec's own words, the ATT&CK link back to Atlas and the FP notes. */
export function ruleDescription(spec: { description: string; technique_id: string; false_positives: string[] }, pack: { name: string; false_positive_considerations: string[] }, atlasBase: string, max = 4900): string {
  return [
    spec.description.trim(),
    `ATT&CK: ${spec.technique_id} ${pack.name}. Atlas guidance: ${atlasBase}/attack/${spec.technique_id}`,
    spec.false_positives.length ? `Expected false positives: ${spec.false_positives.join("; ")}` : "",
    pack.false_positive_considerations.length ? `Atlas FP notes: ${pack.false_positive_considerations.slice(0, 3).join("; ")}` : "",
  ].filter(Boolean).join("\n\n").slice(0, max);
}
