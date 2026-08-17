/**
 * ECS `threat.indicator.*` normalisation, running on Workers.
 *
 * Document ids are a deterministic sha256 of type|value|feed, so a feed pulled
 * every 15 minutes upserts rather than duplicating. Web Crypto replaces
 * Python's hashlib, which makes id generation async - the one real shape
 * difference from the Python implementation.
 */

import {
  FeedDefinition,
  IndicatorType,
  ParsedIndicator,
  isDomain,
  isIpv4,
  isUrl,
} from "./feeds";

export const ECS_VERSION = "8.11.0";

export interface IndicatorRecord {
  id: string;
  indicatorType: Exclude<IndicatorType, "auto">;
  value: string;
  threatLevel: string;
  confidence: string;
  provider: string;
  feedSource: string;
  description?: string;
  reference?: string;
  firstSeen: string;
  lastSeen: string;
  expiresAt: string;
  tags: string[];
  /** Full ECS document, for the Elastic sink and for analyst drill-down. */
  ecs: Record<string, unknown>;
}

export async function deterministicId(...parts: string[]): Promise<string> {
  const joined = parts
    .filter(Boolean)
    .map((p) => p.trim().toLowerCase())
    .join("|");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(joined));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function detectType(value: string): Exclude<IndicatorType, "auto"> | "unknown" {
  if (isIpv4(value)) return "ipv4-addr";
  if (value.includes(":") && /^[0-9a-fA-F:]+$/.test(value)) return "ipv6-addr";
  if (isUrl(value)) return "url";
  if (value.includes("@") && value.split("@")[1]?.includes(".")) return "email-addr";
  const trimmed = value.trim();
  if ([32, 40, 64].includes(trimmed.length) && /^[0-9a-fA-F]+$/.test(trimmed)) return "file";
  if (isDomain(value)) return "domain-name";
  return "unknown";
}

function hashField(value: string): "md5" | "sha1" | "sha256" {
  if (value.length === 32) return "md5";
  if (value.length === 40) return "sha1";
  return "sha256";
}

/**
 * Build an ECS indicator record, or null when the value cannot be classified
 * or does not match the feed's declared type. Rejecting mismatches stops a
 * feed that changes format from quietly poisoning the store.
 */
export async function buildIndicator(
  feed: FeedDefinition,
  parsed: ParsedIndicator,
  options: { now?: Date; maxAgeHours?: number; customerId?: string } = {},
): Promise<IndicatorRecord | null> {
  const now = options.now ?? new Date();
  const maxAgeHours = options.maxAgeHours ?? 168;
  const value = parsed.value.trim();
  if (!value) return null;

  let type: Exclude<IndicatorType, "auto"> | "unknown" =
    feed.indicatorType === "auto" ? detectType(value) : feed.indicatorType;
  if (type === "unknown") return null;

  if ((type === "ipv4-addr" || type === "ipv6-addr") && !isIpv4(value) && !value.includes(":")) return null;
  if (type === "url" && !isUrl(value)) return null;
  if (type === "domain-name" && !isDomain(value)) return null;

  const nowIso = now.toISOString();
  const firstSeen = parsed.firstSeen ?? nowIso;
  const expiresAt = new Date(now.getTime() + maxAgeHours * 3600_000).toISOString();

  const indicator: Record<string, unknown> = {
    type,
    confidence: feed.confidence,
    provider: feed.name,
    first_seen: firstSeen,
    last_seen: nowIso,
    modified_at: nowIso,
    sightings: 1,
    marking: { tlp: "CLEAR" },
  };
  if (parsed.description) indicator.description = parsed.description;
  if (parsed.reference ?? feed.reference) indicator.reference = parsed.reference ?? feed.reference;

  if (type === "ipv4-addr" || type === "ipv6-addr") {
    indicator.ip = value;
  } else if (type === "url") {
    const parsedUrl = new URL(value);
    indicator.url = {
      full: value,
      original: value,
      domain: parsedUrl.hostname,
      path: parsedUrl.pathname,
      scheme: parsedUrl.protocol.replace(":", ""),
    };
    // Also set so domain-based matching catches URL feeds.
    indicator.domain = parsedUrl.hostname;
  } else if (type === "domain-name") {
    indicator.domain = value.toLowerCase();
    indicator.url = { domain: value.toLowerCase() };
  } else if (type === "file") {
    indicator.file = { hash: { [hashField(value)]: value.toLowerCase() } };
  } else if (type === "email-addr") {
    indicator.email = { address: value.toLowerCase() };
  }

  const tags = [
    "basyrix-secops",
    "threat-intel",
    `feed:${feed.name.toLowerCase().replace(/\s+/g, "-")}`,
    ...(feed.tags ?? []),
    ...(parsed.tags ?? []),
  ];

  const id = await deterministicId(type, value, feed.name);

  const ecs: Record<string, unknown> = {
    "@timestamp": nowIso,
    ecs: { version: ECS_VERSION },
    event: {
      kind: "enrichment",
      category: ["threat"],
      type: ["indicator"],
      dataset: "secops_ti.indicator",
      module: "basyrix_secops",
      provider: feed.name,
      created: nowIso,
      ingested: nowIso,
      reference: feed.reference,
    },
    threat: {
      feed: { name: feed.name, reference: feed.reference },
      indicator,
    },
    secops: {
      indicator_id: id,
      indicator_value: value,
      threat_level: feed.threatLevel,
      feed_source: feed.name,
      region: "Global",
      expires_at: expiresAt,
      ...(options.customerId ? { customer_id: options.customerId } : {}),
    },
    tags: [...new Set(tags)].sort(),
  };

  return {
    id,
    indicatorType: type,
    value,
    threatLevel: feed.threatLevel,
    confidence: feed.confidence,
    provider: feed.name,
    feedSource: feed.name,
    description: parsed.description,
    reference: parsed.reference ?? feed.reference,
    firstSeen,
    lastSeen: nowIso,
    expiresAt,
    tags: [...new Set(tags)].sort(),
    ecs,
  };
}
