import type { AuthEnv } from "../../shared/auth";
import type { RateLimitEnv } from "../../shared/rate-limit";

export interface Env extends AuthEnv, RateLimitEnv {
  /** Feeds (refreshed IOC sets), scans, enrollments, alerts. */
  SPYSHIELD_DB: D1Database;
  /** secops-portal, for forwarding enterprise detections into the SecOps situation queue. */
  SECOPS_PORTAL?: Fetcher;
  /** Must match secops-portal's TORQ_INGEST_API_KEY -- its /ingest/* routes check it. */
  SECOPS_INGEST_KEY?: string;
}
