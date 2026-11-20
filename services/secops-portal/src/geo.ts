/**
 * Real geolocation for a threat indicator.
 *
 * This replaces the deterministic pseudo-random coordinates the map used to invent for every
 * indicator (`indicatorCoords` in app/monitor.html), which scattered hundreds of markers at
 * meaningless positions -- visually busy and actively misleading, since a reader naturally assumes
 * a plotted point means "this is where it is".
 *
 * Two steps, both server-side on purpose:
 *   1. Get an IP. Indicators are IPs, domains or URLs; a hostname is resolved via Cloudflare's
 *      DNS-over-HTTPS JSON endpoint (1.1.1.1), which needs no key.
 *   2. Geolocate that IP through a keyless provider (freeipapi.com by default, overridable via
 *      GEOIP_API_URL so it can be swapped or pointed at a paid/self-hosted service without a code
 *      change).
 *
 * Doing it here rather than in the browser means the provider stays swappable, results are cached
 * so a shared rate limit isn't burned per page view, and -- importantly -- the page's CSP never has
 * to allow a third-party host, since the browser only ever talks to this Worker.
 *
 * Geolocation of an IP is approximate by nature (it locates the registrant/hosting network, not a
 * person), so every result carries the provider name and the resolved IP for honesty.
 */

const DOH_URL = "https://cloudflare-dns.com/dns-query";
const DEFAULT_GEOIP_URL = "https://freeipapi.com/api/json";
/** Long enough that repeat views are free, short enough that re-hosted infrastructure gets noticed. */
const CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export interface GeoLocation {
  ip: string;
  lat: number;
  lng: number;
  country: string | null;
  city: string | null;
  /** Which provider answered, so a surprising position can be attributed rather than guessed at. */
  provider: string;
  cached: boolean;
}

const SCHEMA = `CREATE TABLE IF NOT EXISTS geo_cache (
  ip TEXT PRIMARY KEY, lat REAL NOT NULL, lng REAL NOT NULL,
  country TEXT, city TEXT, provider TEXT NOT NULL, fetched_at TEXT NOT NULL)`;

let schemaReady = false;
async function ensureSchema(db: D1Database): Promise<void> {
  if (schemaReady) return;
  await db.prepare(SCHEMA).run();
  schemaReady = true;
}

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9a-f:]+$/i;

/** Pulls a hostname or IP out of an indicator value -- they arrive as bare IPs, bare domains, or
 * full URLs (URLhaus in particular is URL-heavy). Returns null when there's nothing to locate,
 * e.g. a file hash. */
export function extractHost(value: string, indicatorType?: string): string | null {
  const raw = String(value || "").trim();
  if (!raw) return null;

  // A hash has no location; don't waste a lookup or imply one exists.
  const type = String(indicatorType || "").toLowerCase();
  if (type.includes("hash") || type.includes("md5") || type.includes("sha")) return null;

  let host = raw;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(host)) {
    try {
      host = new URL(host).hostname;
    } catch {
      return null;
    }
  } else if (host.includes("/")) {
    host = host.split("/")[0];
  }
  host = host.replace(/^\[|\]$/g, "").split(":")[0] || host;
  if (!host || host.length > 253) return null;
  if (IPV4.test(host) || (host.includes(":") && IPV6.test(host))) return host;
  // Must look like a hostname: at least one dot, no spaces.
  return /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host) ? host.toLowerCase() : null;
}

export function isIpAddress(host: string): boolean {
  return IPV4.test(host) || (host.includes(":") && IPV6.test(host));
}

/** Resolves a hostname to an IP via DNS-over-HTTPS. Returns null rather than throwing -- an
 * unresolvable domain is an ordinary outcome (sinkholed, expired, never existed). */
export async function resolveHostToIp(host: string, fetchImpl: typeof fetch = fetch): Promise<string | null> {
  try {
    const res = await fetchImpl(`${DOH_URL}?name=${encodeURIComponent(host)}&type=A`, {
      headers: { accept: "application/dns-json" },
    });
    if (!res.ok) return null;
    const body = (await res.json()) as { Answer?: Array<{ type: number; data: string }> };
    const a = (body.Answer ?? []).find((entry) => entry.type === 1 && IPV4.test(entry.data));
    return a ? a.data : null;
  } catch {
    return null;
  }
}

interface GeoProviderResponse {
  latitude?: number | string;
  longitude?: number | string;
  countryName?: string;
  cityName?: string;
}

async function lookupIp(ip: string, baseUrl: string, fetchImpl: typeof fetch): Promise<GeoLocation | null> {
  try {
    const res = await fetchImpl(`${baseUrl.replace(/\/+$/, "")}/${encodeURIComponent(ip)}`, {
      headers: { accept: "application/json" },
    });
    if (!res.ok) return null;
    const body = (await res.json()) as GeoProviderResponse;
    const lat = Number(body.latitude);
    const lng = Number(body.longitude);
    // A provider that can't place an IP often returns 0/0 rather than an error; treating Null
    // Island as a real location would put markers in the Gulf of Guinea.
    if (!Number.isFinite(lat) || !Number.isFinite(lng) || (lat === 0 && lng === 0)) return null;
    return {
      ip,
      lat,
      lng,
      country: body.countryName || null,
      city: body.cityName || null,
      provider: new URL(baseUrl).hostname,
      cached: false,
    };
  } catch {
    return null;
  }
}

/**
 * Full pipeline: value -> host -> IP -> coordinates, with a D1 cache keyed on the resolved IP.
 * Returns null whenever any step can't produce an honest answer; callers surface that as
 * "location unavailable" rather than plotting a guess.
 */
export async function locateIndicator(
  db: D1Database,
  input: { value: string; indicator_type?: string },
  opts: { geoipUrl?: string; fetchImpl?: typeof fetch } = {}
): Promise<GeoLocation | null> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const host = extractHost(input.value, input.indicator_type);
  if (!host) return null;

  const ip = isIpAddress(host) ? host : await resolveHostToIp(host, fetchImpl);
  if (!ip) return null;

  await ensureSchema(db);
  const cached = await db.prepare("SELECT * FROM geo_cache WHERE ip = ?").bind(ip).first<{
    ip: string;
    lat: number;
    lng: number;
    country: string | null;
    city: string | null;
    provider: string;
    fetched_at: string;
  }>();
  if (cached && Date.now() - Date.parse(cached.fetched_at) < CACHE_TTL_MS) {
    return { ip: cached.ip, lat: cached.lat, lng: cached.lng, country: cached.country, city: cached.city, provider: cached.provider, cached: true };
  }

  const located = await lookupIp(ip, opts.geoipUrl || DEFAULT_GEOIP_URL, fetchImpl);
  if (!located) return null;

  // Cache failures are not worth failing the request over -- the caller already has an answer.
  try {
    await db
      .prepare(
        "INSERT INTO geo_cache (ip, lat, lng, country, city, provider, fetched_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET lat = excluded.lat, lng = excluded.lng, country = excluded.country, city = excluded.city, provider = excluded.provider, fetched_at = excluded.fetched_at"
      )
      .bind(located.ip, located.lat, located.lng, located.country, located.city, located.provider, new Date().toISOString())
      .run();
  } catch {
    /* cache write is best-effort */
  }
  return located;
}
