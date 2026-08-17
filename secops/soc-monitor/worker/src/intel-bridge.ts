/**
 * Bridge from the Basyrix SecOps intel data plane into the portal's indicator table.
 *
 * The portal used to see exactly two feeds, because it fetched URLhaus and
 * ThreatFox itself. The full catalogue lives in services/secops-intel-api (and,
 * for the self-hosted path, secops/elastic/backend) and is already parsed,
 * normalised, deduplicated and scheduled there.
 *
 * So this pulls from that service rather than growing a third copy of the feed
 * catalogue. Two copies already need a parity test to stay honest; a third
 * would drift the moment anyone adds a source.
 *
 * The native URLhaus/ThreatFox fetchers stay as they are: with no intel API
 * configured the portal still works exactly as before.
 */

import type { Indicator } from "./store";

/** One row of GET /indicators from secops-intel-api. */
export interface IntelApiRow {
  id: string;
  indicator_type: string;
  value: string;
  threat_level: string;
  confidence: string;
  feed_source: string;
  first_seen?: string | null;
  last_seen?: string | null;
  sightings?: number;
}

/**
 * ECS indicator types to the vocabulary the portal's table, filters and geo
 * lookup already speak. Unmapped types pass through unchanged rather than being
 * dropped -- an unfamiliar label in the Type column is recoverable, a silently
 * missing indicator is not.
 */
export function toPortalType(ecsType: string, value: string): string {
  switch (ecsType) {
    case "ipv4-addr":
    case "ipv6-addr":
      return "ip-dst";
    case "domain-name":
      return "domain";
    case "url":
      return "url";
    case "email-addr":
      return "email";
    case "file":
      // The store keeps hashes as one value, so the algorithm is the length.
      if (value.length === 32) return "md5";
      if (value.length === 40) return "sha1";
      return "sha256";
    default:
      return ecsType;
  }
}

/**
 * The intel plane grades confidence in words (it writes ECS, where
 * threat.indicator.confidence is a label); the portal stores a 0-1 number and
 * ranks on it. These are the midpoints of the bands the Elastic rules use.
 */
export function toPortalConfidence(label: string): number {
  switch (label.trim().toLowerCase()) {
    case "high":
      return 0.9;
    case "medium":
      return 0.6;
    case "low":
      return 0.3;
    default:
      return 0.5;
  }
}

/**
 * The feed name becomes `source`, and `feed_source` is left null on purpose:
 * the portal buckets its source filter and source-counts on
 * `feed_source || source`, so this makes each feed its own bucket. Analysts get
 * "GreenSnow" and "MalwareBazaar Recent CSV" as filters rather than one
 * undifferentiated "intel" pile.
 */
export function toPortalIndicator(row: IntelApiRow, now: string): Indicator | null {
  const value = String(row.value ?? "").trim();
  const feed = String(row.feed_source ?? "").trim();
  if (!value || !feed) return null;

  const seen = row.last_seen ?? row.first_seen ?? now;
  return {
    // Prefixed so these can never collide with the urlhaus-/threatfox- ids the
    // native fetchers mint, or with an analyst's custom indicator.
    id: `intel-${row.id}`,
    value,
    indicator_type: toPortalType(String(row.indicator_type ?? ""), value),
    threat_level: String(row.threat_level ?? "medium").toLowerCase(),
    confidence: toPortalConfidence(String(row.confidence ?? "")),
    source: feed,
    feed_source: null,
    region: null,
    first_seen: row.first_seen ?? seen,
    last_seen: seen,
    ingested_at: now,
  };
}

export interface IntelBridgeConfig {
  baseUrl: string;
  apiKey: string;
  /** Most-recent indicators to pull. Each one costs two D1 round-trips to upsert. */
  limit: number;
}

/**
 * Read the bridge configuration, or null when it isn't set up.
 *
 * Both halves are required. A URL with no key would just collect 401s on every
 * cron, and the intel API refuses all requests when its own key is unset, so
 * there is no useful half-configured state to support.
 */
export function readBridgeConfig(env: {
  SECOPS_INTEL_API_URL?: string;
  SECOPS_INTEL_API_KEY?: string;
  SECOPS_INTEL_MAX_INDICATORS?: string;
}): IntelBridgeConfig | null {
  const baseUrl = (env.SECOPS_INTEL_API_URL ?? "").trim().replace(/\/+$/, "");
  const apiKey = (env.SECOPS_INTEL_API_KEY ?? "").trim();
  if (!baseUrl || !apiKey) return null;

  const parsed = Number(env.SECOPS_INTEL_MAX_INDICATORS ?? "");
  const limit = Number.isFinite(parsed) && parsed > 0 ? Math.min(parsed, 1000) : 200;
  return { baseUrl, apiKey, limit };
}

/** Smallest per-feed slice worth pulling; below this a feed barely registers in the table. */
const MIN_PER_FEED = 5;

async function getJson(config: IntelBridgeConfig, path: string): Promise<unknown> {
  const response = await fetch(`${config.baseUrl}${path}`, { headers: { "x-api-key": config.apiKey } });
  if (!response.ok) {
    throw new Error(`SecOps intel fetch failed: HTTP ${response.status}`);
  }
  return response.json();
}

function mapRows(payload: unknown, now: string): Indicator[] {
  const rows: IntelApiRow[] = Array.isArray(payload)
    ? (payload as IntelApiRow[])
    : (((payload as { indicators?: IntelApiRow[] })?.indicators ?? []) as IntelApiRow[]);

  const indicators: Indicator[] = [];
  for (const row of rows) {
    const mapped = toPortalIndicator(row, now);
    if (mapped) indicators.push(mapped);
  }
  return indicators;
}

/**
 * Pull a slice of every live feed.
 *
 * Deliberately not one flat `/indicators?limit=N` call. The intel store orders
 * by last_seen, and a sync stamps every indicator it writes with the same
 * timestamp, so the top N is whatever the tie-break happens to return -- in
 * practice 200 rows from a single feed. Verified against a populated store: the
 * flat call returned 200/200 from one IP blocklist and nothing else, which
 * would have left the portal looking exactly as narrow as before this bridge
 * existed while appearing to work.
 *
 * So the budget is divided across the feeds that are actually enabled, asking
 * each for its own most recent entries.
 */
export async function fetchIntelIndicators(config: IntelBridgeConfig): Promise<Indicator[]> {
  const now = new Date().toISOString();

  const catalogue = (await getJson(config, "/feeds")) as { name?: string; available?: boolean }[];
  const live = (Array.isArray(catalogue) ? catalogue : [])
    .filter((feed) => feed.available !== false && typeof feed.name === "string" && feed.name)
    .map((feed) => feed.name as string);

  // No catalogue to spread across (an older intel service, say): fall back to
  // the flat pull rather than returning nothing.
  if (live.length === 0) {
    return mapRows(await getJson(config, `/indicators?limit=${config.limit}`), now);
  }

  const perFeed = Math.max(MIN_PER_FEED, Math.floor(config.limit / live.length));
  const indicators: Indicator[] = [];
  for (const name of live) {
    // One failing feed must not lose the rest of the pull; the sync records a
    // single outcome for this bridge, so a partial result beats an exception.
    try {
      const rows = await getJson(config, `/indicators?feed_source=${encodeURIComponent(name)}&limit=${perFeed}`);
      indicators.push(...mapRows(rows, now));
    } catch {
      continue;
    }
  }
  return indicators;
}
