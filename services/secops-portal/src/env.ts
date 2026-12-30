import type { AuthEnv } from "../../shared/auth";
import type { RateLimitEnv } from "../../shared/rate-limit";

export interface Env extends AuthEnv, RateLimitEnv {
  /** SecOps-owned Workers AI binding, used only for Ask Bashir. */
  AI?: Pick<Ai, "run">;
  /** Dedicated AES-GCM key for CSPM credentials; JWT_SIGNING_SECRET is HKDF fallback. */
  CSPM_ENCRYPTION_KEY?: string;
  /** Local Floci integration only. Production connection forms cannot choose an arbitrary URL. */
  CSPM_ALLOW_FLOCI_ENDPOINT?: string;
  /** D1-backed store of dashboard events, ingested workflow results, and indicators. */
  SOC_MONITOR_DB: D1Database;
  /** Shared bridge key -- must match services/secops-api's SOC_MONITOR_INGEST_API_KEY exactly. */
  TORQ_INGEST_API_KEY?: string;
  /** Staged next ingest key, accepted alongside TORQ_INGEST_API_KEY only while a rotation is in
   * progress (deploy-shield.yml stages it, moves the senders, promotes it, then deletes it). */
  TORQ_INGEST_API_KEY_NEXT?: string;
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
  /** Rows the threat-feed sync may write to D1 per UTC day (rows plus their index entries).
   * Default 20000. The account is on Workers Paid, so this is cost control rather than the Free
   * plan's 100,000-row daily cap (which fails every D1 query on the account once hit). */
  FEED_DAILY_WRITE_BUDGET?: string;
  /** Service binding to services/secops-api -- powers the situation -> Decision Engine bridge
   * (POST /situations/:id/decide, /situations/:id/run). Preferred over SECOPS_API_URL. */
  SECOPS_API?: { fetch(request: Request): Promise<Response> };
  /** Fallback base URL for the same calls when the binding isn't configured. */
  SECOPS_API_URL?: string;
  /** How many hours an open situation keeps absorbing related alerts after its last activity.
   * Default 24 (see DEFAULT_CORRELATION_WINDOW_HOURS in situations.ts). */
  SITUATION_WINDOW_HOURS?: string;
}
