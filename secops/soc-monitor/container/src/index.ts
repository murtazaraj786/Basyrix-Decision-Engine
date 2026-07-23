import { Container, getContainer } from "@cloudflare/containers";

export interface Env {
  SOC_MONITOR: DurableObjectNamespace<SocMonitorContainer>;
  /** Must match services/secops-api's SOC_MONITOR_INGEST_API_KEY -- the shared bridge key. */
  TORQ_INGEST_API_KEY?: string;
  SOC_FRONTEND_ORIGINS?: string;
}

/** Runs secops/soc-monitor/backend's FastAPI app (see ../backend/Dockerfile) as a single
 * always-on-demand container instance. No MISP/sandbox wiring here -- those are separate,
 * out-of-scope integrations (the scheduler is explicitly disabled below); this exists to give
 * services/secops-api's soc-monitor-bridge.ts a real endpoint to push WorkflowResults to. */
export class SocMonitorContainer extends Container<Env> {
  defaultPort = 8000;
  sleepAfter = "30m";
  // Field initializers run after the (implicit) super() call, so `this.env` -- set by
  // DurableObject's own constructor -- is already populated here; no need to override the
  // constructor (whose exact ctx parameter type varies across @cloudflare/containers versions).
  envVars: Record<string, string> = {
    SOC_MONITOR_ENV: "production",
    SOC_MONITOR_VERSION: "0.1.0",
    TORQ_INGEST_API_KEY: this.env.TORQ_INGEST_API_KEY ?? "replace-with-local-dev-key",
    SOC_MISP_SCHEDULER_ENABLED: "false",
    SOC_FRONTEND_ORIGINS: this.env.SOC_FRONTEND_ORIGINS ?? "",
  };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    // Single shared instance -- this is a telemetry sink, not a per-tenant workload, so every
    // request routes to the same container rather than spinning up one per caller.
    const container = getContainer(env.SOC_MONITOR, "singleton");
    return container.fetch(request);
  },
};
