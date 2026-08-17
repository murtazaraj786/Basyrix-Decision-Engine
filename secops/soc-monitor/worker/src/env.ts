import type { AuthEnv } from "../../../../services/shared/auth";

export interface Env extends AuthEnv {
  /** D1-backed store of dashboard events, ingested workflow results, and indicators. */
  SOC_MONITOR_DB: D1Database;
  /** Shared bridge key -- must match services/secops-api's SOC_MONITOR_INGEST_API_KEY exactly. */
  TORQ_INGEST_API_KEY?: string;
  /** Auth for the generic indicator-ingest endpoint. Legacy name; MISP-specific work is parked. */
  MISP_INGEST_API_KEY?: string;
  /** Set to "1" to let the ingest endpoints accept the well-known local dev key when no real
   * secret is configured. Local development only -- without it, an unset secret rejects every
   * ingest request, which is the intended behaviour for any deployed environment. */
  ALLOW_DEV_INGEST_KEY?: string;
  /** Service binding to services/council-api -- powers POST /indicators/:id/council-review over
   * Cloudflare's internal network instead of a public round-trip. Preferred over COUNCIL_API_URL. */
  COUNCIL_API?: { fetch(request: Request): Promise<Response> };
  /** Fallback base URL for the same call, used only when the binding above isn't configured (local
   * dev, or a deployment that hasn't been re-provisioned). */
  COUNCIL_API_URL?: string;
  /** IP-geolocation provider for GET /indicators/:id/geo (see src/geo.ts). Defaults to the keyless
   * freeipapi.com endpoint; override to swap providers or point at a paid/self-hosted one without
   * a code change. The lookup is server-side, so the browser never talks to this host. */
  GEOIP_API_URL?: string;
  /** Hours a Council review stays fresh before a re-request re-dispatches. Default 24. Set to 0
   * to disable caching entirely (every request spends a deliberation). */
  COUNCIL_REVIEW_TTL_HOURS?: string;
  /** Deliberations one tenant may spend per UTC day through this service. Default 50; 0 disables
   * the cap. council-api has no quota of its own, so this is the only bound on the SecOps path. */
  COUNCIL_DAILY_DELIBERATION_CAP?: string;
  /** Base URL of services/secops-intel-api. Set it, and the feed sync also pulls that service's
   * whole catalogue (see src/intel-bridge.ts) instead of just the two feeds this Worker fetches
   * itself. Unset, the portal behaves exactly as it did before the bridge existed. */
  SECOPS_INTEL_API_URL?: string;
  /** Must match secops-intel-api's SECOPS_INGEST_API_KEY. Required alongside the URL above -- that
   * service authenticates every route except /health, so a URL without a key only collects 401s. */
  SECOPS_INTEL_API_KEY?: string;
  /** Most-recent indicators to pull per sync. Default 200, hard cap 1000. Each one costs two D1
   * round-trips to upsert, and the portal is an analyst view, not a copy of the intel store. */
  SECOPS_INTEL_MAX_INDICATORS?: string;
}
