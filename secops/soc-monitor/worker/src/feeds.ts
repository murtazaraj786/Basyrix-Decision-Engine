import type { Indicator } from "./store";

/**
 * Real, free, no-API-key threat-intel feeds -- replaces the Cyble/MISP-only narrative the
 * original design assumed (neither was ever actually wired up; Cyble specifically needs a paid
 * subscription nobody here has). Both abuse.ch feeds are public, well-known, and require no
 * signup for their "recent" export endpoints.
 */
const URLHAUS_RECENT_CSV = "https://urlhaus.abuse.ch/downloads/csv_recent/";
const THREATFOX_RECENT_JSON = "https://threatfox.abuse.ch/export/json/recent/";

/** Each feed's "recent" dump can run into the thousands of rows -- far more than is sane to
 * upsert (2 D1 round-trips each) in one Worker invocation. Cap to the N most recent per feed;
 * upsertIndicator's canonical-key merge means repeated syncs of an overlapping window never
 * duplicate, they just refresh last_seen/confidence on existing rows. */
const MAX_INDICATORS_PER_FEED = 100;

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
