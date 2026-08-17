/**
 * Threat intelligence feed catalogue and parsers.
 *
 * Ported from the Python service so the whole pipeline runs on Workers: fetch,
 * parse, normalise, store. Every parser is pure and takes the raw feed body,
 * which keeps them trivially testable without network access.
 */

export type IndicatorType =
  | "ipv4-addr"
  | "ipv6-addr"
  | "url"
  | "domain-name"
  | "file"
  | "email-addr"
  | "auto";

export interface ParsedIndicator {
  value: string;
  description?: string;
  reference?: string;
  firstSeen?: string;
  tags?: string[];
}

export interface FeedDefinition {
  name: string;
  url: string;
  indicatorType: IndicatorType;
  parse: (body: string) => ParsedIndicator[];
  threatLevel: "low" | "medium" | "high" | "critical";
  confidence: "Low" | "Medium" | "High";
  reference?: string;
  method?: "GET" | "POST";
  /** Secret name that must be present for this feed to run at all. */
  authEnvVar?: string;
  authHeader?: string;
  postData?: Record<string, string>;
  /** URL contains {apiKey}. */
  urlTemplateKey?: boolean;
  tags?: string[];
}

// ---------------------------------------------------------------------------
// Parser helpers
// ---------------------------------------------------------------------------

function cleanLines(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";") || line.startsWith("//")) continue;
    out.push(line);
  }
  return out;
}

export function isIpv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

/**
 * A routable address, so blocklist artefacts never become indicators.
 *
 * Some public lists carry entries like 0.0.0.2 or 10.0.0.0. Indexed as
 * indicators they generate false positives against ordinary internal traffic,
 * which is worse than missing them.
 */
export function isPublicIpv4(value: string): boolean {
  if (!isIpv4(value)) return false;
  const [a, b] = value.split(".").map(Number);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 169 && b === 254) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  return true;
}

export function isHash(value: string): boolean {
  return /^[0-9a-fA-F]+$/.test(value) && [32, 40, 64].includes(value.length);
}

export function isUrl(value: string): boolean {
  try {
    const u = new URL(value);
    return (u.protocol === "http:" || u.protocol === "https:") && u.hostname.length > 0;
  } catch {
    return false;
  }
}

export function isDomain(value: string): boolean {
  if (!value || value.includes(" ") || value.includes("/") || isIpv4(value)) return false;
  if (!value.includes(".")) return false;
  return value.split(".").every((p) => p.length > 0 && p.length <= 63);
}

/** Minimal CSV row splitter that honours double-quoted fields. */
export function csvRows(text: string): string[][] {
  const rows: string[][] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith("#")) continue;
    const fields: string[] = [];
    let current = "";
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"') {
        if (inQuotes && line[i + 1] === '"') {
          current += '"';
          i++;
        } else {
          inQuotes = !inQuotes;
        }
      } else if (ch === "," && !inQuotes) {
        fields.push(current);
        current = "";
      } else {
        current += ch;
      }
    }
    fields.push(current);
    rows.push(fields.map((f) => f.trim()));
  }
  return rows;
}

function parseTimestamp(raw?: string): string | undefined {
  if (!raw) return undefined;
  const text = raw.trim().replace(/"/g, "").replace(" UTC", "");
  if (!text) return undefined;
  // "2026-08-15 09:00:00" is not valid ISO-8601 without the T separator.
  const isoish = text.includes("T") ? text : text.replace(" ", "T");
  const withZone = /[Zz]|[+-]\d{2}:?\d{2}$/.test(isoish) ? isoish : `${isoish}Z`;
  const parsed = Date.parse(withZone);
  return Number.isNaN(parsed) ? undefined : new Date(parsed).toISOString();
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

export function parseUrlLines(text: string): ParsedIndicator[] {
  return cleanLines(text)
    .filter(isUrl)
    .map((value) => ({ value }));
}

export function parseIpLines(text: string): ParsedIndicator[] {
  const out: ParsedIndicator[] = [];
  for (const line of cleanLines(text)) {
    const candidate = line.split(/\s+/)[0];
    if (isPublicIpv4(candidate)) out.push({ value: candidate });
  }
  return out;
}

export function parseHashLines(text: string): ParsedIndicator[] {
  const out: ParsedIndicator[] = [];
  for (const line of cleanLines(text)) {
    const candidate = line.split(/\s+/)[0];
    if (isHash(candidate)) out.push({ value: candidate.toLowerCase() });
  }
  return out;
}

export function parseDomainLines(text: string): ParsedIndicator[] {
  const out: ParsedIndicator[] = [];
  for (const line of cleanLines(text)) {
    const [head, ...rest] = line.split("#");
    const candidate = head.trim().toLowerCase().replace(/\.$/, "");
    if (isDomain(candidate)) {
      out.push({ value: candidate, description: rest.join("#").trim() || undefined });
    }
  }
  return out;
}

export function parseIpsum(text: string): ParsedIndicator[] {
  const out: ParsedIndicator[] = [];
  for (const line of cleanLines(text)) {
    const parts = line.split(/\s+/);
    if (!parts.length || !isPublicIpv4(parts[0])) continue;
    out.push({
      value: parts[0],
      description: parts[1] ? `Reported by ${parts[1]} blocklists` : undefined,
    });
  }
  return out;
}

export function parsePhishTankCsv(text: string): ParsedIndicator[] {
  const out: ParsedIndicator[] = [];
  csvRows(text).forEach((row, index) => {
    if (index === 0 && row[0]?.toLowerCase() === "phish_id") return;
    if (row.length < 2) return;
    const url = row[1];
    if (!isUrl(url)) return;
    const target = row[7] || undefined;
    out.push({
      value: url,
      description: target ? `PhishTank verified phishing page impersonating ${target}` : undefined,
      reference: row[2] || undefined,
      firstSeen: parseTimestamp(row[3]),
      tags: target ? [`target:${target}`] : undefined,
    });
  });
  return out;
}

export function parseUrlhausCsv(text: string): ParsedIndicator[] {
  const out: ParsedIndicator[] = [];
  for (const row of csvRows(text)) {
    if (row.length < 3) continue;
    const url = row[2].replace(/^"|"$/g, "");
    if (!isUrl(url)) continue;
    const threat = row[5] || undefined;
    const rawTags = row[6] && row[6] !== "None" ? row[6] : "";
    out.push({
      value: url,
      description: threat ? `URLhaus ${threat}` : undefined,
      reference: row[7] || undefined,
      firstSeen: parseTimestamp(row[1]),
      tags: rawTags ? rawTags.split(",").filter(Boolean) : undefined,
    });
  }
  return out;
}

export function parseFeodoCsv(text: string): ParsedIndicator[] {
  const out: ParsedIndicator[] = [];
  for (const row of csvRows(text)) {
    if (!row.length) continue;
    // Older exports lead with the IP, newer ones lead with first_seen.
    let candidate = row[0];
    let firstSeen: string | undefined;
    if (!isIpv4(candidate) && row.length > 1) {
      firstSeen = parseTimestamp(candidate);
      candidate = row[1];
    }
    if (!isIpv4(candidate)) continue;
    const malware = row.length > 2 ? row[row.length - 1] : undefined;
    out.push({
      value: candidate,
      description: malware ? `Feodo Tracker botnet C2 (${malware})` : "Feodo Tracker botnet C2",
      firstSeen,
    });
  }
  return out;
}

export function parseSslblCsv(text: string): ParsedIndicator[] {
  const out: ParsedIndicator[] = [];
  for (const row of csvRows(text)) {
    if (row.length < 2 || !isIpv4(row[1])) continue;
    out.push({
      value: row[1],
      description: row[2] ? `Malicious SSL certificate C2 on port ${row[2]}` : "Malicious SSL certificate C2",
      firstSeen: parseTimestamp(row[0]),
    });
  }
  return out;
}

export function parseThreatFoxJson(text: string): ParsedIndicator[] {
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch {
    return [];
  }
  const data = (payload as { data?: unknown })?.data;
  const entries: unknown[] = Array.isArray(data)
    ? data
    : data && typeof data === "object"
      ? Object.values(data as Record<string, unknown>).flatMap((v) => (Array.isArray(v) ? v : [v]))
      : [];

  const out: ParsedIndicator[] = [];
  for (const entry of entries) {
    if (!entry || typeof entry !== "object") continue;
    const e = entry as Record<string, unknown>;
    let value = String(e.ioc ?? "").trim();
    if (!value) continue;
    // ThreatFox encodes host:port for network IOCs; keep the host.
    if ((e.ioc_type === "ip:port" || e.ioc_type === "domain:port") && value.includes(":")) {
      value = value.slice(0, value.lastIndexOf(":"));
    }
    const malware = String(e.malware_printable ?? e.malware ?? "").trim() || undefined;
    out.push({
      value,
      description: malware ? `ThreatFox IOC linked to ${malware}` : "ThreatFox IOC",
      reference: String(e.reference ?? "") || undefined,
      firstSeen: parseTimestamp(String(e.first_seen ?? "")),
      tags: Array.isArray(e.tags) ? (e.tags as string[]) : undefined,
    });
  }
  return out;
}

export function parseMalwareBazaarJson(text: string): ParsedIndicator[] {
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch {
    return [];
  }
  const entries = (payload as { data?: unknown })?.data;
  if (!Array.isArray(entries)) return [];

  const out: ParsedIndicator[] = [];
  for (const entry of entries) {
    if (!entry || typeof entry !== "object") continue;
    const e = entry as Record<string, unknown>;
    const sha256 = String(e.sha256_hash ?? "").trim();
    if (sha256.length !== 64) continue;
    const signature = String(e.signature ?? "").trim() || undefined;
    out.push({
      value: sha256,
      description: signature ? `MalwareBazaar sample (${signature})` : "MalwareBazaar sample",
      reference: `https://bazaar.abuse.ch/sample/${sha256}/`,
      firstSeen: parseTimestamp(String(e.first_seen ?? "")),
      tags: Array.isArray(e.tags) ? (e.tags as string[]) : undefined,
    });
  }
  return out;
}

/**
 * MalwareBazaar recent-samples CSV export.
 *
 * The same samples as the API, but this endpoint needs no Auth-Key, so it is
 * the only source of file hashes on a deployment with no abuse.ch account.
 *
 * Columns: first_seen_utc, sha256_hash, md5_hash, sha1_hash, reporter,
 * file_name, file_type_guess, mime_type, signature, ...
 */
export function parseMalwareBazaarCsv(text: string): ParsedIndicator[] {
  const out: ParsedIndicator[] = [];
  for (const row of csvRows(text)) {
    // The export pads its separators (`", "`), so every field needs stripping.
    const fields = row.map((f) => f.replace(/^"|"$/g, "").trim());
    if (fields.length < 2) continue;
    const sha256 = fields[1];
    if (sha256.length !== 64 || !isHash(sha256)) continue;
    const fileName = fields[5] ?? "";
    let signature = fields[8] ?? "";
    if (signature.toLowerCase() === "n/a" || signature.toLowerCase() === "none") signature = "";
    const description = ["MalwareBazaar sample", fileName, signature ? `(${signature})` : ""]
      .filter(Boolean)
      .join(" ");
    out.push({
      value: sha256.toLowerCase(),
      description,
      reference: `https://bazaar.abuse.ch/sample/${sha256.toLowerCase()}/`,
      firstSeen: parseTimestamp(fields[0]),
      tags: signature ? [`signature:${signature}`] : undefined,
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Catalogue
// ---------------------------------------------------------------------------

export const FEEDS: FeedDefinition[] = [
  {
    name: "PhishTank",
    url: "https://data.phishtank.com/data/{apiKey}/online-valid.csv",
    indicatorType: "url",
    parse: parsePhishTankCsv,
    threatLevel: "high",
    confidence: "High",
    reference: "https://phishtank.org/",
    authEnvVar: "PHISHTANK_APP_KEY",
    urlTemplateKey: true,
    tags: ["phishing"],
  },
  {
    // Keyless fallback. Only used when PHISHTANK_APP_KEY is absent - the
    // anonymous endpoint is heavily rate limited, so the keyed feed above
    // supersedes it when a key exists.
    name: "PhishTank Anonymous",
    url: "http://data.phishtank.com/data/online-valid.csv",
    indicatorType: "url",
    parse: parsePhishTankCsv,
    threatLevel: "high",
    confidence: "High",
    reference: "https://phishtank.org/",
    tags: ["phishing"],
  },
  {
    name: "OpenPhish",
    url: "https://openphish.com/feed.txt",
    indicatorType: "url",
    parse: parseUrlLines,
    threatLevel: "high",
    confidence: "High",
    reference: "https://openphish.com/",
    tags: ["phishing"],
  },
  {
    name: "Phishing.Database Active",
    url: "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
    indicatorType: "url",
    parse: parseUrlLines,
    threatLevel: "high",
    confidence: "Medium",
    reference: "https://github.com/mitchellkrogza/Phishing.Database",
    tags: ["phishing"],
  },
  {
    name: "URLhaus Recent",
    url: "https://urlhaus.abuse.ch/downloads/csv_recent/",
    indicatorType: "url",
    parse: parseUrlhausCsv,
    threatLevel: "high",
    confidence: "High",
    reference: "https://urlhaus.abuse.ch/",
    tags: ["malware"],
  },
  {
    name: "Feodo Tracker C2",
    url: "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
    indicatorType: "ipv4-addr",
    parse: parseFeodoCsv,
    threatLevel: "critical",
    confidence: "High",
    reference: "https://feodotracker.abuse.ch/",
    tags: ["botnet", "c2"],
  },
  {
    name: "SSL Blacklist C2",
    url: "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
    indicatorType: "ipv4-addr",
    parse: parseSslblCsv,
    threatLevel: "high",
    confidence: "High",
    reference: "https://sslbl.abuse.ch/",
    tags: ["c2"],
  },
  {
    name: "ThreatFox",
    url: "https://threatfox-api.abuse.ch/api/v1/",
    indicatorType: "auto",
    parse: parseThreatFoxJson,
    threatLevel: "high",
    confidence: "High",
    reference: "https://threatfox.abuse.ch/",
    method: "POST",
    authEnvVar: "ABUSECH_AUTH_KEY",
    authHeader: "Auth-Key",
    postData: { query: "get_iocs", days: "1" },
    tags: ["malware", "c2"],
  },
  {
    name: "MalwareBazaar Recent",
    url: "https://mb-api.abuse.ch/api/v1/",
    indicatorType: "file",
    parse: parseMalwareBazaarJson,
    threatLevel: "critical",
    confidence: "High",
    reference: "https://bazaar.abuse.ch/",
    method: "POST",
    authEnvVar: "ABUSECH_AUTH_KEY",
    authHeader: "Auth-Key",
    postData: { query: "get_recent", selector: "time" },
    tags: ["malware"],
  },
  {
    name: "MalwareBazaar Recent CSV",
    url: "https://bazaar.abuse.ch/export/csv/recent/",
    indicatorType: "file",
    parse: parseMalwareBazaarCsv,
    threatLevel: "critical",
    confidence: "High",
    reference: "https://bazaar.abuse.ch/",
    tags: ["malware"],
  },
  {
    name: "ThreatView MD5 Hashes",
    url: "https://threatview.io/Downloads/MD5-HASH-ALL.txt",
    indicatorType: "file",
    parse: parseHashLines,
    threatLevel: "high",
    confidence: "Medium",
    reference: "https://threatview.io/",
    tags: ["malware"],
  },
  {
    name: "ThreatView URLs",
    url: "https://threatview.io/Downloads/URL-High-Confidence-Feed.txt",
    indicatorType: "url",
    parse: parseUrlLines,
    threatLevel: "high",
    confidence: "Medium",
    reference: "https://threatview.io/",
    tags: ["malware", "payload-delivery"],
  },
  {
    name: "Binary Defense Banlist",
    url: "https://binarydefense.com/banlist.txt",
    indicatorType: "ipv4-addr",
    parse: parseIpLines,
    threatLevel: "medium",
    confidence: "Medium",
    reference: "https://www.binarydefense.com/",
    tags: ["scanning", "attacker"],
  },
  {
    name: "GreenSnow",
    url: "https://blocklist.greensnow.co/greensnow.txt",
    indicatorType: "ipv4-addr",
    parse: parseIpLines,
    threatLevel: "medium",
    confidence: "Medium",
    reference: "https://greensnow.co/",
    tags: ["brute-force", "scanning"],
  },
  {
    name: "Emerging Threats Compromised",
    url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    indicatorType: "ipv4-addr",
    parse: parseIpLines,
    threatLevel: "high",
    confidence: "Medium",
    reference: "https://rules.emergingthreats.net/",
    tags: ["compromised-host"],
  },
  {
    name: "Blocklist.de All",
    url: "https://lists.blocklist.de/lists/all.txt",
    indicatorType: "ipv4-addr",
    parse: parseIpLines,
    threatLevel: "medium",
    confidence: "Medium",
    reference: "https://www.blocklist.de/",
    tags: ["brute-force"],
  },
  {
    name: "CINS Army List",
    url: "https://cinsscore.com/list/ci-badguys.txt",
    indicatorType: "ipv4-addr",
    parse: parseIpLines,
    threatLevel: "medium",
    confidence: "Medium",
    reference: "https://cinsscore.com/",
    tags: ["scanning"],
  },
  {
    name: "Stamparm Ipsum",
    url: "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    indicatorType: "ipv4-addr",
    parse: parseIpsum,
    threatLevel: "medium",
    confidence: "Medium",
    reference: "https://github.com/stamparm/ipsum",
    tags: ["aggregate"],
  },
  {
    name: "Tor Exit Nodes",
    url: "https://check.torproject.org/torbulkexitlist",
    indicatorType: "ipv4-addr",
    parse: parseIpLines,
    threatLevel: "low",
    confidence: "High",
    reference: "https://check.torproject.org/",
    tags: ["anonymiser", "tor"],
  },
  {
    name: "Botvrij Domains",
    url: "https://www.botvrij.eu/data/ioclist.domain",
    indicatorType: "domain-name",
    parse: parseDomainLines,
    threatLevel: "high",
    confidence: "Medium",
    reference: "https://www.botvrij.eu/",
    tags: ["osint"],
  },
  {
    name: "DigitalSide Domains",
    url: "https://osint.digitalside.it/Threat-Intel/lists/latestdomains.txt",
    indicatorType: "domain-name",
    parse: parseDomainLines,
    threatLevel: "high",
    confidence: "Medium",
    reference: "https://osint.digitalside.it/",
    tags: ["osint"],
  },
  {
    name: "DigitalSide URLs",
    url: "https://osint.digitalside.it/Threat-Intel/lists/latesturls.txt",
    indicatorType: "url",
    parse: parseUrlLines,
    threatLevel: "high",
    confidence: "Medium",
    reference: "https://osint.digitalside.it/",
    tags: ["osint"],
  },
  {
    name: "DigitalSide IPs",
    url: "https://osint.digitalside.it/Threat-Intel/lists/latestips.txt",
    indicatorType: "ipv4-addr",
    parse: parseIpLines,
    threatLevel: "high",
    confidence: "Medium",
    reference: "https://osint.digitalside.it/",
    tags: ["osint"],
  },
];

/**
 * Feeds that can run right now. A feed behind a free API key stays off until
 * the key is present, so a fresh deploy still gets a useful intel set.
 */
export function enabledFeeds(secrets: Record<string, string | undefined>, disabled: string): FeedDefinition[] {
  const skip = new Set(
    disabled
      .split(",")
      .map((n) => n.trim().toLowerCase())
      .filter(Boolean),
  );
  const phishtankKeyed = Boolean(secrets.PHISHTANK_APP_KEY);
  return FEEDS.filter((feed) => {
    if (skip.has(feed.name.toLowerCase())) return false;
    // The anonymous PhishTank endpoint is a fallback, not an addition.
    if (feed.name === "PhishTank Anonymous" && phishtankKeyed) return false;
    if (feed.authEnvVar && !secrets[feed.authEnvVar]) return false;
    return true;
  });
}

export function resolveFeedUrl(feed: FeedDefinition, secrets: Record<string, string | undefined>): string {
  if (!feed.urlTemplateKey) return feed.url;
  return feed.url.replace("{apiKey}", feed.authEnvVar ? (secrets[feed.authEnvVar] ?? "") : "");
}
