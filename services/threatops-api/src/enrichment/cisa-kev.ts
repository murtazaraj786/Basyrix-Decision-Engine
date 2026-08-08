/**
 * CISA Known Exploited Vulnerabilities (KEV) catalog enrichment. Public,
 * unauthenticated JSON feed, refreshed by CISA continuously; a CVE appearing
 * here means CISA has confirmed active in-the-wild exploitation, the
 * strongest possible signal for the risk engine's `known_exploitation`
 * factor (see threat-intel.ts's scoreRisk()). Cached in-module for 6 hours
 * so a burst of lookups (e.g. across many findings mentioning CVEs in one
 * connector run) doesn't refetch a multi-hundred-KB feed on every call.
 */
const KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const CACHE_TTL_MS = 6 * 60 * 60 * 1000;

interface KevCatalog {
  vulnerabilities: Array<{ cveID: string; vendorProject: string; product: string; dateAdded: string; shortDescription: string }>;
}

let cache: { catalog: KevCatalog; fetchedAt: number } | null = null;

async function getKevCatalog(feedUrl: string = KEV_FEED_URL): Promise<KevCatalog> {
  if (cache && Date.now() - cache.fetchedAt < CACHE_TTL_MS) return cache.catalog;
  const res = await fetch(feedUrl, { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`CISA KEV feed fetch failed: HTTP ${res.status}`);
  const catalog = (await res.json()) as KevCatalog;
  cache = { catalog, fetchedAt: Date.now() };
  return catalog;
}

export interface KevMatch {
  cve_id: string;
  vendor_project: string;
  product: string;
  date_added: string;
  short_description: string;
}

/** Returns the KEV entry for a CVE ID, or null if it isn't listed (i.e. not confirmed as
 * actively exploited by CISA — absence is not proof of safety, just "not confirmed here"). */
export async function lookupKev(cveId: string, feedUrl?: string): Promise<KevMatch | null> {
  const catalog = await getKevCatalog(feedUrl);
  const entry = catalog.vulnerabilities.find((v) => v.cveID.toUpperCase() === cveId.toUpperCase());
  if (!entry) return null;
  return {
    cve_id: entry.cveID,
    vendor_project: entry.vendorProject,
    product: entry.product,
    date_added: entry.dateAdded,
    short_description: entry.shortDescription,
  };
}

/** Test-only hook to reset the module cache between test cases. */
export function _resetKevCacheForTests(): void {
  cache = null;
}
