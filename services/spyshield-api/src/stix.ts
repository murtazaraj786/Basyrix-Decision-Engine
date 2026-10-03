/**
 * STIX 2.1 bundle -> Basyrix Shield's compact feed format.
 *
 * MVT-style bundles are simple: every indicator is a single comparison like
 * `[domain-name:value='weather4free.com']`, and `indicates` relationships tie each indicator to a
 * malware object. Compound patterns (AND/OR) don't occur in any published feed today; if one ever
 * does it is skipped rather than half-matched, because matching one side of an AND would claim a
 * hit the researchers never claimed.
 *
 * Dependency-free so scripts/build-ioc-snapshot.ts can import it outside the Worker.
 */
export type IocType =
  | "domain"
  | "ipv4"
  | "email"
  | "process"
  | "file_path"
  | "file_name"
  | "sha256"
  | "app_id"
  | "cert_sha1"
  | "cert_sha256"
  | "android_property"
  | "url"
  | "profile_id";

export const IOC_TYPES: IocType[] = [
  "domain", "ipv4", "email", "process", "file_path", "file_name", "sha256",
  "app_id", "cert_sha1", "cert_sha256", "android_property", "url", "profile_id",
];

const STIX_KEY_TO_TYPE: Record<string, IocType> = {
  "domain-name:value": "domain",
  "ipv4-addr:value": "ipv4",
  "email-addr:value": "email",
  "process:name": "process",
  "file:path": "file_path",
  "file:name": "file_name",
  "file:hashes.sha256": "sha256",
  "app:id": "app_id",
  "app:cert.sha1": "cert_sha1",
  "app:cert.sha256": "cert_sha256",
  "android-property:name": "android_property",
  "url:value": "url",
  "configuration-profile:id": "profile_id",
};

export interface FeedFamily {
  name: string;
  /** True for ECHAP's "Watchware" entries: overt parental-control / monitoring apps. */
  watchware?: boolean;
}

/** Per-feed compact store: values grouped by type, each tagged with an index into `families`. */
export interface CompactFeed {
  families: FeedFamily[];
  iocs: Partial<Record<IocType, [string, number][]>>;
  count: number;
}

/** Canonical form every comparison uses, on both the feed side and the device side. */
export function normalizeIoc(type: IocType, value: string): string {
  const v = value.trim();
  switch (type) {
    case "domain":
      return v.toLowerCase().replace(/\.$/, "").replace(/^\*\./, "");
    case "email":
    case "url":
    case "app_id":
      return v.toLowerCase();
    case "sha256":
    case "cert_sha1":
    case "cert_sha256":
      return v.toLowerCase().replace(/[^0-9a-f]/g, "");
    default:
      return v;
  }
}

interface StixObject {
  type: string;
  id: string;
  name?: string;
  description?: string;
  pattern?: string;
  relationship_type?: string;
  source_ref?: string;
  target_ref?: string;
}

const SINGLE_PATTERN = /^\[\s*([a-z0-9-]+:[a-zA-Z0-9_.\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]$/;

export function parseStixBundle(bundle: unknown, fallbackFamily: string): CompactFeed {
  const objects = (bundle as { objects?: StixObject[] })?.objects;
  if (!Array.isArray(objects)) throw new Error("not a STIX bundle: missing objects[]");

  const families: FeedFamily[] = [];
  const familyIndexById = new Map<string, number>();
  for (const o of objects) {
    if (o.type !== "malware") continue;
    familyIndexById.set(o.id, families.length);
    families.push({ name: o.name || fallbackFamily, ...(o.description?.toLowerCase().includes("watchware") ? { watchware: true } : {}) });
  }
  if (families.length === 0) families.push({ name: fallbackFamily });

  const familyOfIndicator = new Map<string, number>();
  for (const o of objects) {
    if (o.type === "relationship" && o.relationship_type === "indicates" && o.source_ref && o.target_ref) {
      const idx = familyIndexById.get(o.target_ref);
      if (idx !== undefined) familyOfIndicator.set(o.source_ref, idx);
    }
  }

  const seen = new Set<string>();
  const iocs: CompactFeed["iocs"] = {};
  let count = 0;
  for (const o of objects) {
    if (o.type !== "indicator" || typeof o.pattern !== "string") continue;
    const m = o.pattern.trim().match(SINGLE_PATTERN);
    if (!m) continue;
    const type = STIX_KEY_TO_TYPE[m[1]];
    if (!type) continue;
    const value = normalizeIoc(type, m[2].replace(/\\(.)/g, "$1"));
    if (!value) continue;
    const fam = familyOfIndicator.get(o.id) ?? 0;
    const key = `${type}\u0000${value}\u0000${fam}`;
    if (seen.has(key)) continue;
    seen.add(key);
    (iocs[type] ??= []).push([value, fam]);
    count++;
  }
  return { families, iocs, count };
}
