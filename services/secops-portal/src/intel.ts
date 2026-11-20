/**
 * Threat-intel recall for a situation's entities: does any IP, domain, URL or hash it names appear
 * in the indicator feeds (URLhaus, ThreatFox, MISP, analyst-added)?
 *
 * Pure. `entityQuery` turns one entity into an index-friendly WHERE fragment (ranges on `value`,
 * no LIKE, so the idx_indicators_value index is used), and `matchesEntity` is the same rule in
 * JavaScript, used by the tests' fake D1 and as a final filter on what the query returns.
 *
 * How feed values relate to entities:
 *   ip      ThreatFox stores C2s as "1.2.3.4:443" (ip:port); MISP and analysts store bare IPs.
 *   domain  ThreatFox stores domains; URLhaus stores full URLs, so a domain also matches any URL
 *           whose host is exactly that domain.
 *   url     exact.
 *   hash    exact, lower-case.
 */
import type { SituationEntity } from "./situations";

export const INTEL_KINDS = new Set(["ip", "domain", "url", "hash"]);

export interface IntelEntityQuery {
  sql: string;
  binds: string[];
}

export function entityQuery(entity: SituationEntity): IntelEntityQuery | null {
  const v = entity.kind === "url" ? entity.value.trim() : entity.value.trim().toLowerCase();
  if (!v || !INTEL_KINDS.has(entity.kind)) return null;
  switch (entity.kind) {
    case "ip":
      // "1.2.3.4" exactly, or "1.2.3.4:<port>": ':' is followed by ';' in byte order.
      return { sql: "(value = ? OR (value >= ? AND value < ?))", binds: [v, `${v}:`, `${v};`] };
    case "domain": {
      const parts: string[] = ["value = ?"];
      const binds: string[] = [v];
      for (const scheme of ["http://", "https://"]) {
        // The bare URL, or any path under it: '/' is followed by '0' in byte order.
        parts.push("value = ?", "(value >= ? AND value < ?)");
        binds.push(`${scheme}${v}`, `${scheme}${v}/`, `${scheme}${v}0`);
      }
      return { sql: `(${parts.join(" OR ")})`, binds };
    }
    case "url":
    case "hash":
      return { sql: "value = ?", binds: [v] };
    default:
      return null;
  }
}

export function matchesEntity(entity: SituationEntity, indicatorValue: string): boolean {
  const q = entityQuery(entity);
  if (!q) return false;
  const value = indicatorValue;
  const v = q.binds[0];
  switch (entity.kind) {
    case "ip":
      return value === v || value.startsWith(`${v}:`);
    case "domain":
      return value === v || ["http://", "https://"].some((s) => value === `${s}${v}` || value.startsWith(`${s}${v}/`));
    default:
      return value === v;
  }
}

/** Whether a feed family name is command-and-control or malware delivery, which is what makes a
 * blocking response the right proposal rather than just a note. */
export function isActionableFamily(family: string | null | undefined, indicatorType: string): boolean {
  if (indicatorType === "ip:port") return true; // ThreatFox ip:port entries are C2 by construction
  return /cobalt|strike|c2|rat\b|remcos|asyncrat|purerat|sliver|havoc|brute ratel|loader|stealer|vidar|clickfix|clearfake|malware_download/i.test(family ?? "");
}

function ipToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    const v = Number(p);
    if (!Number.isInteger(v) || v < 0 || v > 255 || p === "") return null;
    n = n * 256 + v;
  }
  return n;
}

/** Whether an IPv4 address falls inside an IPv4 CIDR block. */
export function ipInCidr(ip: string, cidr: string): boolean {
  const [base, bitsText] = cidr.split("/");
  const bits = Number(bitsText);
  const a = ipToInt(ip);
  const b = ipToInt(base);
  if (a === null || b === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const size = 2 ** (32 - bits);
  return Math.floor(a / size) === Math.floor(b / size);
}
