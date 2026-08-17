/**
 * Cloudflare Worker fronting the Basyrix SecOps Elastic container.
 *
 * The container runs the Python service (threat intel feeds, SIEM/XDR
 * connectors, ECS audit trail). This Worker does three things:
 *
 *   1. Routes authenticated HTTP requests through to the container.
 *   2. Drives the scheduled work with cron triggers, because container
 *      instances sleep when idle and cannot be trusted to keep an in-process
 *      scheduler running.
 *   3. Keeps the service off the public internet unauthenticated - the
 *      container itself has no auth layer.
 */

import { Container, getContainer } from "@cloudflare/containers";

export interface Env {
  SECOPS_ELASTIC: DurableObjectNamespace<SecOpsElasticContainer>;
  ELASTIC_URL: string;
  ELASTIC_VERIFY_TLS: string;
  ELASTIC_API_KEY?: string;
  SECOPS_INGEST_API_KEY?: string;
  SECOPS_TI_SCHEDULER_ENABLED: string;
  SECOPS_CONNECTOR_SCHEDULER_ENABLED: string;
  SECOPS_CONNECTOR_LOOKBACK_HOURS: string;
  SECOPS_SECURITY_LOG_FLUSH_SECONDS: string;
  SECOPS_SECURITY_LOG_TO_ELASTIC: string;
  SECOPS_SECURITY_LOG_TO_STDOUT: string;
  PHISHTANK_APP_KEY?: string;
  ABUSECH_AUTH_KEY?: string;
  AZURE_TENANT_ID?: string;
  AZURE_CLIENT_ID?: string;
  AZURE_CLIENT_SECRET?: string;
  AZURE_SUBSCRIPTION_ID?: string;
  SENTINEL_RESOURCE_GROUP?: string;
  SENTINEL_WORKSPACE_NAME?: string;
  SENTINEL_WORKSPACE_ID?: string;
  CLOUDFLARE_API_TOKEN?: string;
  CLOUDFLARE_ACCOUNT_ID?: string;
  CLOUDFLARE_ZONE_IDS?: string;
}

/** Every instance shares one identity: this is a single logical service. */
const INSTANCE = "singleton";

/** Feed pulls against a dozen upstreams take a while. */
const SYNC_TIMEOUT_MS = 300_000;

export class SecOpsElasticContainer extends Container<Env> {
  defaultPort = 8080;

  // Long enough that back-to-back cron runs reuse a warm instance, short
  // enough that an idle service is not billed for sitting there.
  sleepAfter = "20m";

  // Only variables that are actually set are forwarded; passing `undefined`
  // through would surface as the literal string "undefined" inside Python and
  // make an unconfigured connector look configured.
  get envVars(): Record<string, string> {
    const candidates: Record<string, string | undefined> = {
      ELASTIC_URL: this.env.ELASTIC_URL,
      ELASTIC_VERIFY_TLS: this.env.ELASTIC_VERIFY_TLS,
      ELASTIC_API_KEY: this.env.ELASTIC_API_KEY,
      SECOPS_TI_SCHEDULER_ENABLED: this.env.SECOPS_TI_SCHEDULER_ENABLED,
      SECOPS_CONNECTOR_SCHEDULER_ENABLED: this.env.SECOPS_CONNECTOR_SCHEDULER_ENABLED,
      SECOPS_CONNECTOR_LOOKBACK_HOURS: this.env.SECOPS_CONNECTOR_LOOKBACK_HOURS,
      SECOPS_SECURITY_LOG_FLUSH_SECONDS: this.env.SECOPS_SECURITY_LOG_FLUSH_SECONDS,
      SECOPS_SECURITY_LOG_TO_ELASTIC: this.env.SECOPS_SECURITY_LOG_TO_ELASTIC,
      SECOPS_SECURITY_LOG_TO_STDOUT: this.env.SECOPS_SECURITY_LOG_TO_STDOUT,
      PHISHTANK_APP_KEY: this.env.PHISHTANK_APP_KEY,
      ABUSECH_AUTH_KEY: this.env.ABUSECH_AUTH_KEY,
      AZURE_TENANT_ID: this.env.AZURE_TENANT_ID,
      AZURE_CLIENT_ID: this.env.AZURE_CLIENT_ID,
      AZURE_CLIENT_SECRET: this.env.AZURE_CLIENT_SECRET,
      AZURE_SUBSCRIPTION_ID: this.env.AZURE_SUBSCRIPTION_ID,
      SENTINEL_RESOURCE_GROUP: this.env.SENTINEL_RESOURCE_GROUP,
      SENTINEL_WORKSPACE_NAME: this.env.SENTINEL_WORKSPACE_NAME,
      SENTINEL_WORKSPACE_ID: this.env.SENTINEL_WORKSPACE_ID,
      CLOUDFLARE_API_TOKEN: this.env.CLOUDFLARE_API_TOKEN,
      CLOUDFLARE_ACCOUNT_ID: this.env.CLOUDFLARE_ACCOUNT_ID,
      CLOUDFLARE_ZONE_IDS: this.env.CLOUDFLARE_ZONE_IDS,
    };

    const vars: Record<string, string> = {};
    for (const [key, value] of Object.entries(candidates)) {
      if (value !== undefined && value !== "") vars[key] = value;
    }
    return vars;
  }

  override onError(error: unknown): Response {
    console.error("secops-elastic container error", error);
    return new Response(JSON.stringify({ error: "container unavailable" }), {
      status: 503,
      headers: { "content-type": "application/json" },
    });
  }
}

function unauthorized(): Response {
  return new Response(JSON.stringify({ error: "unauthorized" }), {
    status: 401,
    headers: { "content-type": "application/json" },
  });
}

/**
 * The container has no auth of its own, so the Worker is the only thing
 * standing between the public internet and the connector credentials it holds.
 * If no key is configured, refuse everything rather than fail open.
 */
function authorized(request: Request, env: Env): boolean {
  const expected = env.SECOPS_INGEST_API_KEY;
  if (!expected) return false;
  const presented = request.headers.get("x-api-key");
  return presented !== null && presented === expected;
}

async function callContainer(env: Env, path: string, method = "POST"): Promise<string> {
  const container = getContainer(env.SECOPS_ELASTIC, INSTANCE);
  const response = await container.fetch(
    new Request(`http://container${path}`, {
      method,
      signal: AbortSignal.timeout(SYNC_TIMEOUT_MS),
    }),
  );
  const body = await response.text();
  return `${path} -> ${response.status} ${body.slice(0, 200)}`;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // Unauthenticated liveness probe. Deliberately does not touch the
    // container, so it stays cheap and does not wake a sleeping instance.
    if (url.pathname === "/health") {
      return new Response(JSON.stringify({ status: "ok", service: "secops-elastic-api" }), {
        headers: { "content-type": "application/json" },
      });
    }

    if (!authorized(request, env)) return unauthorized();

    return getContainer(env.SECOPS_ELASTIC, INSTANCE).fetch(request);
  },

  async scheduled(event: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    // Two schedules share this handler; cron identifies which fired.
    const isConnectorRun = event.cron === "*/30 * * * *";

    const paths = isConnectorRun
      ? [
          "/connectors/sentinel/sync",
          "/connectors/defender/sync",
          "/connectors/cloudflare/sync",
          "/connectors/cloudflare/sync-logs",
        ]
      : ["/integrations/threat-intel/sync", "/integrations/threat-intel/expire"];

    ctx.waitUntil(
      (async () => {
        for (const path of paths) {
          try {
            console.log(await callContainer(env, path));
          } catch (error) {
            // One unconfigured or failing connector must not stop the rest.
            console.error(`scheduled ${path} failed`, error);
          }
        }
      })(),
    );
  },
};
