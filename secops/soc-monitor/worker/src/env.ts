import type { AuthEnv } from "../../../../services/shared/auth";

export interface Env extends AuthEnv {
  /** D1-backed store of dashboard events, ingested workflow results, and indicators. */
  SOC_MONITOR_DB: D1Database;
  /** Shared bridge key -- must match services/secops-api's SOC_MONITOR_INGEST_API_KEY exactly. */
  TORQ_INGEST_API_KEY?: string;
  /** Auth for the generic indicator-ingest endpoint. Legacy name; MISP-specific work is parked. */
  MISP_INGEST_API_KEY?: string;
  /** Base URL of services/council-api's deployed Worker -- powers POST /indicators/:id/council-review. */
  COUNCIL_API_URL?: string;
  /** IP-geolocation provider for GET /indicators/:id/geo (see src/geo.ts). Defaults to the keyless
   * freeipapi.com endpoint; override to swap providers or point at a paid/self-hosted one without
   * a code change. The lookup is server-side, so the browser never talks to this host. */
  GEOIP_API_URL?: string;
}
