export interface Env {
  /** D1-backed store of dashboard events, ingested workflow results, and indicators. */
  SOC_MONITOR_DB: D1Database;
  /** Shared bridge key -- must match services/secops-api's SOC_MONITOR_INGEST_API_KEY exactly. */
  TORQ_INGEST_API_KEY?: string;
  /** Auth for the generic indicator-ingest endpoint (any source, not just MISP -- see store.ts). */
  MISP_INGEST_API_KEY?: string;
  /** Base URL of services/council-api's deployed Worker -- powers POST /indicators/:id/council-review. */
  COUNCIL_API_URL?: string;
}
