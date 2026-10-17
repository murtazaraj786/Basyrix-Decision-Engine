/**
 * Known-threat detection: every artifact the device reported, checked against every published
 * indicator. One finding per (feed, family) with all matching evidence attached, so a device with
 * forty Pegasus domains shows one Pegasus finding, not forty.
 */
import type { IocHit, IocIndex } from "../iocs";
import type { Artifacts, Confidence, Finding, Platform, Severity } from "../types";
import { remediationFor } from "./remediation";

/**
 * Indicator types that, on their own, can collide with something legitimate. A process name is
 * the clearest case: Operation Triangulation's IOC list includes `BackupAgent`, which is also the
 * name of a real Apple binary. A hit on one of these alone is reported as high/medium rather than
 * critical/high, and escalates when it co-occurs with a stronger indicator from the same family.
 */
const WEAK_TYPES = new Set(["process", "file_name", "email"]);

export function matchIocs(index: IocIndex, a: Artifacts, platform: Platform): Finding[] {
  const hits: IocHit[] = [];
  const each = <T>(xs: T[] | undefined, fn: (x: T) => void) => xs?.forEach(fn);

  each(a.domains, (d) => hits.push(...index.lookupDomain(d)));
  each(a.urls, (u) => {
    hits.push(...index.lookup("url", u));
    const host = hostOf(u);
    if (host) hits.push(...(isIPv4(host) ? index.lookup("ipv4", host) : index.lookupDomain(host)));
  });
  each(a.ips, (ip) => hits.push(...index.lookup("ipv4", ip)));
  each(a.emails, (e) => hits.push(...index.lookup("email", e)));
  each(a.processes, (p) => {
    hits.push(...index.lookup("process", p.name));
    if (p.path) hits.push(...index.lookupPath(p.path));
  });
  each(a.shutdown_delays, (s) => {
    hits.push(...index.lookupPath(s.path));
    const base = s.path.split("/").filter(Boolean).pop();
    if (base) hits.push(...index.lookup("process", base));
  });
  each(a.crashes, (c) => hits.push(...index.lookup("process", c.process)));
  each(a.file_paths, (p) => hits.push(...index.lookupPath(p)));
  each(a.file_names, (n) => hits.push(...index.lookup("file_name", n)));
  each(a.file_hashes, (h) => hits.push(...index.lookup("sha256", h)));
  each(a.profiles, (p) => hits.push(...index.lookup("profile_id", p)));
  each(a.android_properties, (p) => hits.push(...index.lookup("android_property", p)));
  each(a.packages, (pkg) => {
    hits.push(...index.lookup("app_id", pkg.id));
    each(pkg.cert_sha1, (c) => hits.push(...index.lookup("cert_sha1", c)));
    each(pkg.cert_sha256, (c) => hits.push(...index.lookup("cert_sha256", c)));
    if (pkg.apk_sha256) hits.push(...index.lookup("sha256", pkg.apk_sha256));
  });

  const groups = new Map<string, IocHit[]>();
  for (const h of hits) {
    const key = `${h.feed.id}\u0000${h.family}\u0000${h.watchware ? "w" : ""}`;
    const list = groups.get(key);
    if (list) list.push(h);
    else groups.set(key, [h]);
  }

  const findings: Finding[] = [];
  for (const group of groups.values()) {
    const { feed, family, watchware } = group[0];
    const evidence = dedupe(group.map((h) => ({ type: h.type, value: h.value })));
    const strong = evidence.some((e) => !WEAK_TYPES.has(e.type));
    const category = watchware ? "monitoring" : feed.category;
    const { severity, confidence } = rate(category, strong);
    // MVT feeds each describe one campaign but name its malware object inconsistently
    // ("KingSpawn", "OperationTriangulation"); the catalog's name is the clean one. Only the
    // stalkerware feed genuinely carries many families, so only there is the STIX name used.
    const familyLabel = feed.id === "stalkerware" ? family : feed.name;
    findings.push({
      id: `ioc.${feed.id}.${slug(family)}`,
      kind: "ioc",
      severity,
      confidence,
      title: titleFor(category, familyLabel),
      detail: detailFor(category, familyLabel, feed.operator, evidence.length, strong),
      feed: feed.id,
      family: familyLabel,
      ...(feed.operator ? { operator: feed.operator } : {}),
      category,
      evidence,
      remediation: remediationFor(category, platform, watchware),
      references: feed.references,
    });
  }
  return findings;
}

function rate(category: string, strong: boolean): { severity: Severity; confidence: Confidence } {
  switch (category) {
    case "mercenary":
    case "state":
    case "apt":
    case "surveillanceware":
      return strong ? { severity: "critical", confidence: "high" } : { severity: "high", confidence: "medium" };
    case "forensic":
    case "stalkerware":
    case "commodity":
      return { severity: "high", confidence: strong ? "high" : "medium" };
    case "adtech":
      // Reaching a targeting ad server is something millions of uninfected phones did. It makes a
      // scan "suspicious" (worth a closer look), never "compromised".
      return { severity: "medium", confidence: "low" };
    default: // monitoring / watchware
      return { severity: "medium", confidence: strong ? "high" : "medium" };
  }
}

function titleFor(category: string, family: string): string {
  switch (category) {
    case "mercenary":
      return `${family} mercenary spyware indicators found`;
    case "state":
      return `${family} state surveillance indicators found`;
    case "apt":
      return `${family} nation-state exploit indicators found`;
    case "forensic":
      return `Traces of ${family} found`;
    case "stalkerware":
      return `Stalkerware found: ${family}`;
    case "monitoring":
      return `Monitoring app found: ${family}`;
    case "commodity":
      return `${family} malware found`;
    case "adtech":
      return `Contact with a spyware ad-targeting network (${family})`;
    default:
      return `${family} surveillanceware indicators found`;
  }
}

function detailFor(category: string, family: string, operator: string | undefined, n: number, strong: boolean): string {
  const who = operator ? ` (${operator})` : "";
  const what = `${n} artifact${n === 1 ? "" : "s"} on this device match${n === 1 ? "es" : ""} indicators published by the researchers who investigated ${family}${who}.`;
  const caveat = strong ? "" : " These are name-only matches, which can occasionally collide with legitimate software, so treat this as a strong lead rather than proof.";
  if (category === "monitoring") return `${what} This is a known monitoring/parental-control app.${caveat}`;
  if (category === "adtech")
    return `${what} This network served ads that screened phones and delivered zero-click spyware (Candiru) to the ones it picked. It also showed ordinary ads to millions of phones, so this means your phone saw one of its ads, not that it was infected. Check the other findings: spyware servers or exploit crashes alongside this are what would point to an infection.`;
  return `${what}${caveat}`;
}

export function hostOf(url: string): string | null {
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : `http://${url}`);
    return u.hostname.replace(/^\[|\]$/g, "") || null;
  } catch {
    return null;
  }
}

export function isIPv4(host: string): boolean {
  return /^(\d{1,3})(\.\d{1,3}){3}$/.test(host) && host.split(".").every((o) => Number(o) <= 255);
}

function dedupe<T extends { type: string; value: string }>(xs: T[]): T[] {
  const seen = new Set<string>();
  return xs.filter((x) => {
    const k = `${x.type}\u0000${x.value}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

export function slug(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "");
}
