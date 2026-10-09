import type { Indicator } from "./store";

/**
 * Real, free, no-API-key threat-intel feeds -- replaces the Cyble/MISP-only narrative the
 * original design assumed (neither was ever actually wired up; Cyble specifically needs a paid
 * subscription nobody here has). Both abuse.ch feeds are public, well-known, and require no
 * signup for their "recent" export endpoints.
 */
const URLHAUS_RECENT_CSV = "https://urlhaus.abuse.ch/downloads/csv_recent/";
const THREATFOX_RECENT_JSON = "https://threatfox.abuse.ch/export/json/recent/";

/** Feeds are written with bulkUpsertIndicators (batched INSERT ... ON CONFLICT on the
 * (tenant_id, canonical_key) unique index), so a sync can carry thousands of rows. The cap keeps
 * one feed's worst day bounded; the canonical-key merge means overlapping windows never
 * duplicate, they refresh last_seen/confidence on existing rows. */
const MAX_INDICATORS_PER_FEED = 10_000;

function toIso(spaceSeparatedUtc: string | null | undefined): string | null {
  if (!spaceSeparatedUtc) return null;
  const iso = spaceSeparatedUtc.trim().replace(" ", "T") + "Z";
  return Number.isNaN(Date.parse(iso)) ? null : iso;
}

/** Minimal CSV line parser handling double-quoted fields (URLhaus quotes every field; a URL
 * could in principle contain a comma, so naive split(",") isn't safe). */
function parseCsvLine(line: string): string[] {
  const fields: string[] = [];
  let current = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        current += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        current += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      fields.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  fields.push(current);
  return fields;
}

export async function fetchUrlhausRecent(): Promise<Indicator[]> {
  const response = await fetch(URLHAUS_RECENT_CSV);
  if (!response.ok) throw new Error(`URLhaus fetch failed: HTTP ${response.status}`);
  const text = await response.text();
  const now = new Date().toISOString();

  const rows = text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map(parseCsvLine)
    .filter((fields) => fields.length >= 6);

  const indicators: Indicator[] = rows.map((fields) => {
    const [id, dateadded, url, , , threat] = fields;
    const seen = toIso(dateadded);
    return {
      id: `urlhaus-${id}`,
      value: url,
      indicator_type: "url",
      threat_level: "high",
      confidence: 0.9,
      source: "URLhaus",
      feed_source: threat || null,
      region: null,
      first_seen: seen,
      last_seen: seen,
      ingested_at: now,
    };
  });

  indicators.sort((a, b) => (b.last_seen ?? "").localeCompare(a.last_seen ?? ""));
  return indicators.slice(0, MAX_INDICATORS_PER_FEED);
}

interface ThreatFoxEntry {
  ioc_value: string;
  ioc_type: string;
  malware_printable?: string | null;
  malware?: string | null;
  first_seen_utc?: string | null;
  last_seen_utc?: string | null;
  confidence_level?: number;
}

function threatLevelFromConfidence(confidence: number): string {
  if (confidence >= 90) return "critical";
  if (confidence >= 70) return "high";
  if (confidence >= 40) return "medium";
  return "low";
}

export async function fetchThreatFoxRecent(): Promise<Indicator[]> {
  const response = await fetch(THREATFOX_RECENT_JSON);
  if (!response.ok) throw new Error(`ThreatFox fetch failed: HTTP ${response.status}`);
  const payload = (await response.json()) as Record<string, ThreatFoxEntry[]>;
  const now = new Date().toISOString();

  const indicators: Indicator[] = Object.entries(payload).map(([iocId, entries]) => {
    const entry = entries[0];
    const confidence = entry.confidence_level ?? 50;
    const firstSeen = toIso(entry.first_seen_utc);
    const lastSeen = toIso(entry.last_seen_utc) ?? firstSeen;
    return {
      id: `threatfox-${iocId}`,
      value: entry.ioc_value,
      indicator_type: entry.ioc_type,
      threat_level: threatLevelFromConfidence(confidence),
      confidence: confidence / 100,
      source: "ThreatFox",
      feed_source: entry.malware_printable ?? entry.malware ?? null,
      region: null,
      first_seen: firstSeen,
      last_seen: lastSeen,
      ingested_at: now,
    };
  });

  indicators.sort((a, b) => (b.last_seen ?? "").localeCompare(a.last_seen ?? ""));
  return indicators.slice(0, MAX_INDICATORS_PER_FEED);
}

// ---- plain-list and other feeds (added 2026-10-09) -------------------------------------------
// All public and keyless. List feeds carry no timestamps, so every row is stamped with the sync
// time and the sync prunes rows a list has dropped (see FEEDS[].retainDays in index.ts).

const FEODO_JSON = "https://feodotracker.abuse.ch/downloads/ipblocklist.json";
const OPENPHISH_TXT = "https://openphish.com/feed.txt";
const MALWAREBAZAAR_CSV = "https://bazaar.abuse.ch/export/csv/recent/";
const TOR_EXITS_TXT = "https://check.torproject.org/torbulkexitlist";
const ET_COMPROMISED_TXT = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt";
const IPSUM_L3_TXT = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt";
const SPAMHAUS_DROP_JSON = "https://www.spamhaus.org/drop/drop_v4.json";

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

async function fetchText(url: string, name: string): Promise<string> {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${name} fetch failed: HTTP ${response.status}`);
  return response.text();
}

function listLines(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"));
}

function stamp(
  value: string,
  fields: Pick<Indicator, "indicator_type" | "threat_level" | "confidence" | "source" | "feed_source"> & { first_seen?: string | null; last_seen?: string | null },
  now: string
): Indicator {
  return {
    id: `${fields.source.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${value}`.slice(0, 200),
    value,
    indicator_type: fields.indicator_type,
    threat_level: fields.threat_level,
    confidence: fields.confidence,
    source: fields.source,
    feed_source: fields.feed_source,
    region: null,
    first_seen: fields.first_seen ?? now,
    last_seen: fields.last_seen ?? now,
    ingested_at: now,
  };
}

/** abuse.ch Feodo Tracker: botnet C2 servers (Emotet, QakBot, Pikabot ...), as ip:port. */
export async function fetchFeodoTracker(): Promise<Indicator[]> {
  const rows = JSON.parse(await fetchText(FEODO_JSON, "Feodo Tracker")) as Array<{ ip_address: string; port: number; malware?: string; first_seen?: string; last_online?: string; status?: string }>;
  const now = new Date().toISOString();
  return rows
    .filter((r) => IPV4.test(r.ip_address))
    .map((r) =>
      stamp(`${r.ip_address}:${r.port}`, {
        indicator_type: "ip:port",
        threat_level: r.status === "online" ? "critical" : "high",
        confidence: 0.95,
        source: "Feodo Tracker",
        feed_source: r.malware ?? "Botnet C2",
        first_seen: toIso(r.first_seen),
        last_seen: r.last_online ? `${r.last_online}T00:00:00Z` : now,
      }, now)
    );
}

/** OpenPhish community feed: live phishing URLs. */
export async function fetchOpenPhish(): Promise<Indicator[]> {
  const now = new Date().toISOString();
  return listLines(await fetchText(OPENPHISH_TXT, "OpenPhish"))
    .filter((u) => /^https?:\/\//i.test(u))
    .map((u) => stamp(u, { indicator_type: "url", threat_level: "high", confidence: 0.85, source: "OpenPhish", feed_source: "Phishing" }, now));
}

/** abuse.ch MalwareBazaar: recent malware samples (48h) by SHA-256, with the family signature. */
export async function fetchMalwareBazaar(): Promise<Indicator[]> {
  const now = new Date().toISOString();
  const rows = listLines(await fetchText(MALWAREBAZAAR_CSV, "MalwareBazaar")).map((line) => parseCsvLine(line).map((f) => f.trim()));
  return rows
    .filter((f) => f.length >= 9 && /^[0-9a-f]{64}$/i.test(f[1]))
    .map((f) => {
      const family = f[8] && f[8] !== "n/a" ? f[8] : null;
      const seen = toIso(f[0]);
      return stamp(f[1].toLowerCase(), { indicator_type: "sha256_hash", threat_level: family ? "high" : "medium", confidence: 0.9, source: "MalwareBazaar", feed_source: family ?? "Malware sample", first_seen: seen, last_seen: seen }, now);
    })
    .slice(0, MAX_INDICATORS_PER_FEED);
}

/** Tor exit nodes. Context, not malice: a sign-in from one is worth knowing about. */
export async function fetchTorExits(): Promise<Indicator[]> {
  const now = new Date().toISOString();
  return listLines(await fetchText(TOR_EXITS_TXT, "Tor exit list"))
    .filter((ip) => IPV4.test(ip))
    .map((ip) => stamp(ip, { indicator_type: "ip", threat_level: "low", confidence: 1, source: "Tor Project", feed_source: "Tor exit node" }, now));
}

/** Emerging Threats: hosts known to be compromised. */
export async function fetchEtCompromised(): Promise<Indicator[]> {
  const now = new Date().toISOString();
  return listLines(await fetchText(ET_COMPROMISED_TXT, "Emerging Threats"))
    .filter((ip) => IPV4.test(ip))
    .map((ip) => stamp(ip, { indicator_type: "ip", threat_level: "medium", confidence: 0.8, source: "Emerging Threats", feed_source: "Compromised host" }, now));
}

/** IPsum level 3: IPs that appear on at least three public blocklists (attackers, scanners, brute
 * force). Aggregating across lists keeps single-list noise out. */
export async function fetchIpsum(): Promise<Indicator[]> {
  const now = new Date().toISOString();
  return listLines(await fetchText(IPSUM_L3_TXT, "IPsum"))
    .map((line) => line.split(/\s+/)[0])
    .filter((ip) => IPV4.test(ip))
    .map((ip) => stamp(ip, { indicator_type: "ip", threat_level: "medium", confidence: 0.75, source: "IPsum", feed_source: "On 3+ blocklists" }, now));
}

/** Spamhaus DROP: netblocks hijacked or run by criminals. Stored as CIDRs; intel.ts matches IPs
 * into them. */
export async function fetchSpamhausDrop(): Promise<Indicator[]> {
  const now = new Date().toISOString();
  return listLines(await fetchText(SPAMHAUS_DROP_JSON, "Spamhaus DROP"))
    .map((line) => {
      try {
        return JSON.parse(line) as { cidr?: string; sblid?: string };
      } catch {
        return {};
      }
    })
    .filter((r): r is { cidr: string; sblid?: string } => typeof r.cidr === "string" && /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(r.cidr))
    .map((r) => stamp(r.cidr, { indicator_type: "cidr", threat_level: "high", confidence: 0.95, source: "Spamhaus DROP", feed_source: r.sblid ? `Hijacked netblock (${r.sblid})` : "Hijacked netblock" }, now));
}
