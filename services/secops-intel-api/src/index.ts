/**
 * Basyrix SecOps Intel API — the security data plane, native to Workers.
 *
 * Replaces the Python container: threat intel feed ingestion, SIEM/XDR
 * connector pulls, and the audit trail all run as a Worker on Cron Triggers.
 *
 *   D1              indicators and connector alerts (updatable, bounded set)
 *   Workers Logs    audit trail, as structured JSON on stdout
 *   Elasticsearch   optional mirror, for estates running Elastic Security
 *
 * Elasticsearch is not required. It is a second sink for people who want the
 * Security app's detection engine; D1 is authoritative for this API.
 */

import { Hono } from "hono";
import { FEEDS, enabledFeeds, resolveFeedUrl } from "./feeds";
import { buildIndicator, type IndicatorRecord } from "./indicators";
import {
  bulkIndexToElastic,
  elasticConfigured,
  expireIndicatorsInD1,
  writeAlertsToD1,
  writeIndicatorsToD1,
  type ElasticConfig,
} from "./storage";
import {
  defenderConfigured,
  fetchDefenderIncidents,
  fetchSentinelIncidents,
  sentinelConfigured,
  type DefenderConfig,
  type SentinelConfig,
} from "./connectors/microsoft";
import type { NormalisedAlert } from "./connectors/base";

export interface Env {
  SECOPS_DB: D1Database;

  SECOPS_INGEST_API_KEY?: string;
  SECOPS_TI_DISABLED_FEEDS?: string;
  SECOPS_TI_MAX_PER_FEED?: string;
  SECOPS_INDICATOR_MAX_AGE_HOURS?: string;
  SECOPS_CONNECTOR_LOOKBACK_HOURS?: string;
  SECOPS_CUSTOMER_ID?: string;

  ELASTIC_URL?: string;
  ELASTIC_API_KEY?: string;

  PHISHTANK_APP_KEY?: string;
  ABUSECH_AUTH_KEY?: string;

  AZURE_TENANT_ID?: string;
  AZURE_CLIENT_ID?: string;
  AZURE_CLIENT_SECRET?: string;
  AZURE_SUBSCRIPTION_ID?: string;
  SENTINEL_RESOURCE_GROUP?: string;
  SENTINEL_WORKSPACE_NAME?: string;
}

const THREAT_INTEL_INDEX = "secops-threat-intel";
const ALERTS_INDEX = "secops-alerts";

// Workers cap outbound subrequests per invocation, and each feed is one fetch
// plus a handful of D1 batches. Feeds are pulled in small groups so one cron
// run cannot exhaust the budget.
const FEED_CONCURRENCY = 4;

function intVar(raw: string | undefined, fallback: number): number {
  const parsed = Number.parseInt(raw ?? "", 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function secretsOf(env: Env): Record<string, string | undefined> {
  return { PHISHTANK_APP_KEY: env.PHISHTANK_APP_KEY, ABUSECH_AUTH_KEY: env.ABUSECH_AUTH_KEY };
}

function elasticOf(env: Env): ElasticConfig {
  return { url: env.ELASTIC_URL, apiKey: env.ELASTIC_API_KEY };
}

/**
 * Audit event, emitted as structured JSON to Workers Logs.
 *
 * Deliberately not Analytics Engine: that store samples under load, and a
 * security audit trail that answers "who did what" cannot be a statistically
 * representative subset. Workers Logs keeps every event, is included in the
 * Paid plan, and can be Logpushed to long-term storage if retention beyond
 * 7 days is needed.
 *
 * Anything resembling a credential is kept out by construction: only these
 * fixed fields are ever emitted, never raw request data.
 */
function audit(
  _env: Env,
  action: string,
  outcome: "success" | "failure",
  detail: Record<string, string | number> = {},
): void {
  console.log(
    JSON.stringify({
      "@timestamp": new Date().toISOString(),
      event: { kind: "event", category: ["process"], action, outcome, dataset: "secops.audit" },
      service: { name: "secops-intel-api" },
      secops: { audit_action: action, ...detail },
    }),
  );
}

// ---------------------------------------------------------------------------
// Threat intel
// ---------------------------------------------------------------------------

export interface FeedSyncOutcome {
  feed: string;
  fetched: number;
  stored: number;
  errors: string[];
}

async function syncOneFeed(env: Env, feed: (typeof FEEDS)[number]): Promise<FeedSyncOutcome> {
  const outcome: FeedSyncOutcome = { feed: feed.name, fetched: 0, stored: 0, errors: [] };
  const secrets = secretsOf(env);
  const maxPerFeed = intVar(env.SECOPS_TI_MAX_PER_FEED, 2000);
  const maxAgeHours = intVar(env.SECOPS_INDICATOR_MAX_AGE_HOURS, 168);

  let body: string;
  try {
    const headers: Record<string, string> = { "user-agent": "basyrix-secops-intel/1.0" };
    if (feed.authEnvVar && feed.authHeader) headers[feed.authHeader] = secrets[feed.authEnvVar] ?? "";

    const response = await fetch(resolveFeedUrl(feed, secrets), {
      method: feed.method ?? "GET",
      headers:
        feed.method === "POST"
          ? { ...headers, "content-type": "application/x-www-form-urlencoded" }
          : headers,
      body: feed.method === "POST" ? new URLSearchParams(feed.postData ?? {}).toString() : undefined,
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    body = await response.text();
  } catch (error) {
    outcome.errors.push(`fetch failed: ${String(error).slice(0, 200)}`);
    return outcome;
  }

  const seen = new Set<string>();
  const records: IndicatorRecord[] = [];
  for (const parsed of feed.parse(body)) {
    if (records.length >= maxPerFeed) break;
    const record = await buildIndicator(feed, parsed, {
      maxAgeHours,
      customerId: env.SECOPS_CUSTOMER_ID,
    });
    if (!record || seen.has(record.id)) continue;
    seen.add(record.id);
    records.push(record);
  }
  outcome.fetched = records.length;

  const d1 = await writeIndicatorsToD1(env.SECOPS_DB, records);
  outcome.stored = d1.written;
  outcome.errors.push(...d1.errors);

  if (elasticConfigured(elasticOf(env)) && records.length) {
    const mirrored = await bulkIndexToElastic(
      elasticOf(env),
      THREAT_INTEL_INDEX,
      records.map((r) => ({ id: r.id, source: r.ecs })),
    );
    outcome.errors.push(...mirrored.errors);
  }

  return outcome;
}

export async function syncThreatIntel(env: Env): Promise<{ indexedTotal: number; feeds: FeedSyncOutcome[] }> {
  const feeds = enabledFeeds(secretsOf(env), env.SECOPS_TI_DISABLED_FEEDS ?? "");
  const results: FeedSyncOutcome[] = [];

  for (let i = 0; i < feeds.length; i += FEED_CONCURRENCY) {
    const group = feeds.slice(i, i + FEED_CONCURRENCY);
    results.push(...(await Promise.all(group.map((feed) => syncOneFeed(env, feed)))));
  }

  const indexedTotal = results.reduce((sum, r) => sum + r.stored, 0);
  audit(env, "threat_intel.sync", indexedTotal > 0 ? "success" : "failure", {
    count: indexedTotal,
    feeds: results.length,
    errors: results.reduce((n, r) => n + r.errors.length, 0),
  });
  return { indexedTotal, feeds: results };
}

// ---------------------------------------------------------------------------
// Connectors
// ---------------------------------------------------------------------------

export async function syncConnectors(env: Env): Promise<Record<string, unknown>> {
  const lookback = intVar(env.SECOPS_CONNECTOR_LOOKBACK_HOURS, 24);
  const since = new Date(Date.now() - lookback * 3600_000);
  const summary: Record<string, unknown> = {};

  const sentinel: SentinelConfig = {
    tenantId: env.AZURE_TENANT_ID,
    clientId: env.AZURE_CLIENT_ID,
    clientSecret: env.AZURE_CLIENT_SECRET,
    subscriptionId: env.AZURE_SUBSCRIPTION_ID,
    resourceGroup: env.SENTINEL_RESOURCE_GROUP,
    workspaceName: env.SENTINEL_WORKSPACE_NAME,
    customerId: env.SECOPS_CUSTOMER_ID,
  };
  const defender: DefenderConfig = {
    tenantId: env.AZURE_TENANT_ID,
    clientId: env.AZURE_CLIENT_ID,
    clientSecret: env.AZURE_CLIENT_SECRET,
    customerId: env.SECOPS_CUSTOMER_ID,
  };

  const jobs: Array<[string, boolean, () => Promise<NormalisedAlert[]>]> = [
    ["sentinel", sentinelConfigured(sentinel), () => fetchSentinelIncidents(sentinel, since)],
    ["defender", defenderConfigured(defender), () => fetchDefenderIncidents(defender, since)],
  ];

  for (const [name, configured, run] of jobs) {
    if (!configured) {
      summary[name] = { skipped: "not configured" };
      continue;
    }
    try {
      const alerts = await run();
      const stored = await writeAlertsToD1(env.SECOPS_DB, alerts);

      if (elasticConfigured(elasticOf(env)) && alerts.length) {
        await bulkIndexToElastic(
          elasticOf(env),
          ALERTS_INDEX,
          alerts.map((a) => ({ id: a.documentId, source: a as unknown as Record<string, unknown> })),
        );
      }

      summary[name] = { fetched: alerts.length, stored: stored.written, errors: stored.errors };
      audit(env, "connector.sync", "success", { connector: name, count: stored.written });
    } catch (error) {
      // One failing connector must not stop the others.
      summary[name] = { error: String(error).slice(0, 300) };
      audit(env, "connector.sync", "failure", { connector: name });
    }
  }

  return summary;
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

const app = new Hono<{ Bindings: Env }>();

app.get("/health", (c) => c.json({ status: "ok", service: "secops-intel-api" }));

// Everything else requires the shared key. If it is unset the service refuses
// all requests rather than failing open - it holds connector credentials.
app.use("*", async (c, next) => {
  if (c.req.path === "/health") return next();
  const expected = c.env.SECOPS_INGEST_API_KEY;
  if (!expected || c.req.header("x-api-key") !== expected) {
    return c.json({ error: "unauthorized" }, 401);
  }
  return next();
});

app.get("/feeds", (c) => {
  const live = new Set(enabledFeeds(secretsOf(c.env), c.env.SECOPS_TI_DISABLED_FEEDS ?? "").map((f) => f.name));
  return c.json(
    FEEDS.map((f) => ({
      name: f.name,
      indicator_type: f.indicatorType,
      threat_level: f.threatLevel,
      confidence: f.confidence,
      reference: f.reference,
      available: live.has(f.name),
      requires_key: f.authEnvVar ?? null,
    })),
  );
});

app.post("/sync/threat-intel", async (c) => c.json(await syncThreatIntel(c.env)));
app.post("/sync/connectors", async (c) => c.json(await syncConnectors(c.env)));

app.post("/expire", async (c) => {
  const deleted = await expireIndicatorsInD1(c.env.SECOPS_DB);
  audit(c.env, "threat_intel.expire", "success", { count: deleted });
  return c.json({ deleted });
});

app.get("/indicators", async (c) => {
  const limit = Math.min(Number(c.req.query("limit") ?? 100), 1000);
  const type = c.req.query("type");
  const feed = c.req.query("feed_source");

  const where: string[] = [];
  const binds: unknown[] = [];
  if (type) {
    where.push(`indicator_type = ?${binds.length + 1}`);
    binds.push(type);
  }
  if (feed) {
    where.push(`feed_source = ?${binds.length + 1}`);
    binds.push(feed);
  }

  const sql =
    `SELECT id, indicator_type, value, threat_level, confidence, feed_source, first_seen, last_seen, sightings
     FROM indicators ${where.length ? `WHERE ${where.join(" AND ")}` : ""}
     ORDER BY last_seen DESC LIMIT ?${binds.length + 1}`;
  const { results } = await c.env.SECOPS_DB.prepare(sql).bind(...binds, limit).all();
  return c.json(results ?? []);
});

app.get("/indicators/source-counts", async (c) => {
  const { results } = await c.env.SECOPS_DB.prepare(
    "SELECT feed_source, COUNT(*) AS count FROM indicators GROUP BY feed_source ORDER BY count DESC",
  ).all();
  return c.json(results ?? []);
});

app.get("/alerts", async (c) => {
  const limit = Math.min(Number(c.req.query("limit") ?? 100), 1000);
  const severity = c.req.query("severity");

  const sql =
    `SELECT alert_id, source_system, title, severity, status, created_at, updated_at, rule_name, source_url
     FROM alerts ${severity ? "WHERE severity = ?1" : ""}
     ORDER BY updated_at DESC LIMIT ?${severity ? 2 : 1}`;
  const statement = severity
    ? c.env.SECOPS_DB.prepare(sql).bind(severity, limit)
    : c.env.SECOPS_DB.prepare(sql).bind(limit);
  const { results } = await statement.all();
  return c.json(results ?? []);
});

export default {
  fetch: app.fetch,

  async scheduled(event: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    // */30 drives connectors; the hourly cron drives the threat intel cycle.
    const isConnectorRun = event.cron.startsWith("*/30");
    ctx.waitUntil(
      (async () => {
        try {
          if (isConnectorRun) {
            await syncConnectors(env);
          } else {
            await syncThreatIntel(env);
            await expireIndicatorsInD1(env.SECOPS_DB);
          }
        } catch (error) {
          console.error("scheduled run failed", error);
          audit(env, "scheduled.run", "failure", { cron: event.cron });
        }
      })(),
    );
  },
};
