import type { AuthEnv } from "../../shared/auth";

export interface Env extends AuthEnv {
  /** Feeds (refreshed IOC sets), scans, enrollments, alerts. */
  SPYSHIELD_DB: D1Database;
  /** secops-portal, for forwarding enterprise detections into the SecOps situation queue. */
  SECOPS_PORTAL?: Fetcher;
  /** Must match secops-portal's TORQ_INGEST_API_KEY -- its /ingest/* routes check it. */
  SECOPS_INGEST_KEY?: string;
  /** Comma-separated OAuth resources whose tokens this API accepts (the Shield ChatGPT plugin's MCP
   * endpoint). Defaults to https://spyshield.basyrix.com/mcp. */
  OAUTH_AUDIENCES?: string;
}
