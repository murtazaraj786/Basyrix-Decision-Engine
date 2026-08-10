import { Hono } from "hono";
import { cors } from "hono/cors";
import { fetchThreatFoxRecent, fetchUrlhausRecent } from "./feeds";
import { locateIndicator } from "./geo";
import {
  getIndicator,
  getSummary,
  indicatorSourceCounts,
  listCouncilReviews,
  listDashboardEvents,
  listFeedSyncState,
  listIndicators,
  listWorkflowResults,
  recordCouncilReview,
  recordFeedSync,
  upsertDashboardEvent,
  upsertIndicator,
  upsertWorkflowResult,
  type DashboardEvent,
  type Indicator,
  type WorkflowResult,
} from "./store";
import type { Env } from "./env";
import { authenticate, requireSurfaceAccess, tenantFilter } from "../../../../services/shared/auth";
import type { AuthContext } from "../../../../services/shared/auth";

interface FeedSyncOutcome {
  feed: string;
  fetched: number;
  error: string | null;
}

// Matches wrangler.toml's `crons = ["0 */6 * * *"]` -- used to report a real next-run estimate,
// not a fabricated one.
const SYNC_INTERVAL_SECONDS = 6 * 60 * 60;

/** Each feed fails independently -- URLhaus being down (or rate-limiting us) shouldn't block
 * ThreatFox from syncing, and vice versa. Every outcome (success or failure) is persisted via
 * recordFeedSync so /integrations/misp/status reflects what actually happened, not a guess. */
async function syncFeeds(db: D1Database): Promise<FeedSyncOutcome[]> {
  const feeds: [string, () => Promise<Indicator[]>][] = [
    ["URLhaus", fetchUrlhausRecent],
    ["ThreatFox", fetchThreatFoxRecent],
  ];
  const outcomes: FeedSyncOutcome[] = [];
  for (const [name, fetcher] of feeds) {
    try {
      const indicators = await fetcher();
      for (const indicator of indicators) await upsertIndicator(db, indicator);
      await recordFeedSync(db, name, indicators.length, null);
      outcomes.push({ feed: name, fetched: indicators.length, error: null });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      await recordFeedSync(db, name, 0, message);
      outcomes.push({ feed: name, fetched: 0, error: message });
    }
  }
  return outcomes;
}

const app = new Hono<{ Bindings: Env; Variables: { auth: AuthContext } }>();

// The dashboard frontend (secops/soc-monitor/frontend/, deployed separately as a static Pages
// site) calls this Worker cross-origin, so a wildcard origin is deliberate.
//
// This used to be justified with "there's no cookie/session auth this could leak" -- that is no
// longer true: the middleware below authenticates session cookies. It stays safe only because
// Hono's default cors() does NOT set Access-Control-Allow-Credentials, so browsers won't attach
// the session cookie to cross-origin requests and a wildcard origin can't read authenticated
// responses. **Do not add `credentials: true` here.** Doing so with a wildcard origin would let
// any site read a logged-in user's SecOps data; if per-origin credentialed access is ever needed,
// pin `origin` to an explicit allowlist at the same time.
app.use("*", cors());

function requireApiKey(expected: string | undefined, provided: string | undefined | null): boolean {
  const want = expected ?? "replace-with-local-dev-key";
  return Boolean(provided) && provided === want;
}

app.get("/health", (c) => c.json({ status: "ok", service: "secops-portal" }));

function isMachineIngestPath(path: string): boolean {
  return path.startsWith("/ingest/torq/") || path === "/ingest/misp/indicator";
}

app.use("*", async (c, next) => {
  if (c.req.method === "OPTIONS" || isMachineIngestPath(c.req.path)) {
    await next();
    return;
  }
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  const need = c.req.method === "GET" ? "read" : "write";
  const accessError = requireSurfaceAccess(c, auth, "secops", need);
  if (accessError) return accessError;
  c.set("auth", auth);
  await next();
});

app.get("/version", (c) => c.json({ version: "0.1.0" }));

app.get("/dashboard/summary", async (c) => c.json(await getSummary(c.env.SOC_MONITOR_DB, tenantFilter(c.get("auth")))));

app.get("/dashboard/threats", async (c) => {
  const events = await listDashboardEvents(c.env.SOC_MONITOR_DB, tenantFilter(c.get("auth")));
  return c.json(events.filter((e) => e.category.toLowerCase() === "threat"));
});

app.get("/dashboard/vulnerabilities", async (c) => {
  const events = await listDashboardEvents(c.env.SOC_MONITOR_DB, tenantFilter(c.get("auth")));
  return c.json(events.filter((e) => e.category.toLowerCase() === "vulnerability"));
});

app.get("/dashboard/incidents", async (c) => {
  const events = await listDashboardEvents(c.env.SOC_MONITOR_DB, tenantFilter(c.get("auth")));
  return c.json(events.filter((e) => ["incident", "case"].includes(e.category.toLowerCase())));
});

app.get("/dashboard/workflows", async (c) => c.json(await listWorkflowResults(c.env.SOC_MONITOR_DB, tenantFilter(c.get("auth")))));

app.post("/ingest/torq/dashboard-event", async (c) => {
  if (!requireApiKey(c.env.TORQ_INGEST_API_KEY, c.req.header("x-api-key"))) {
    return c.json({ detail: "Invalid ingest API key" }, 401);
  }
  const payload = (await c.req.json()) as DashboardEvent;
  const created = await upsertDashboardEvent(c.env.SOC_MONITOR_DB, payload, payload.tenant_id ?? payload.customer_id ?? "system");
  return c.json({ accepted: true, message: created ? "created" : "updated", id: payload.event_id });
});

// Despite the path/env-var name (a Torq-era holdover from the FastAPI backend this ports), this
// endpoint receives real results from services/secops-api's Decision Engine (see its
// soc-monitor-bridge.ts) -- the auth check and payload shape don't care which control plane sent it.
app.post("/ingest/torq/workflow-result", async (c) => {
  if (!requireApiKey(c.env.TORQ_INGEST_API_KEY, c.req.header("x-api-key"))) {
    return c.json({ detail: "Invalid ingest API key" }, 401);
  }
  const payload = (await c.req.json()) as WorkflowResult;
  const created = await upsertWorkflowResult(c.env.SOC_MONITOR_DB, payload, payload.tenant_id ?? "system");
  return c.json({ accepted: true, message: created ? "created" : "updated", id: payload.id });
});

app.post("/ingest/simulate", async (c) => {
  const event: DashboardEvent = {
    event_id: "sim-event-001",
    timestamp: new Date().toISOString(),
    customer_id: "customer-a",
    category: "threat",
    title: "Simulated curated threat",
    severity: "high",
    confidence: 0.91,
    source_systems: ["torq", "sentinel"],
    status: "active",
    summary: "Simulated event for local dashboard testing",
    linked_records: { finding_id: "finding-sim-001" },
  };
  await upsertDashboardEvent(c.env.SOC_MONITOR_DB, event, c.get("auth").tenant_id);
  return c.json({ accepted: true, message: "simulation ingested", id: event.event_id });
});

// Generic indicator ingest -- no MISP dependency; accepts an indicator from any feed you point at
// this endpoint. Path/env-var name kept from the FastAPI backend this ports for continuity.
app.post("/ingest/misp/indicator", async (c) => {
  if (!requireApiKey(c.env.MISP_INGEST_API_KEY, c.req.header("x-api-key"))) {
    return c.json({ detail: "Invalid MISP ingest API key" }, 401);
  }
  const payload = (await c.req.json()) as Indicator;
  const created = await upsertIndicator(c.env.SOC_MONITOR_DB, payload);
  return c.json({ accepted: true, message: created ? "created" : "updated", id: payload.id });
});

app.post("/ingest/misp/simulate", async (c) => {
  const now = new Date().toISOString();
  const indicators: Indicator[] = [
    {
      id: "sim-ioc-001",
      value: "185.220.101.4",
      indicator_type: "ip-dst",
      threat_level: "high",
      confidence: 0.88,
      source: "MISP",
      feed_source: null,
      region: "EU",
      first_seen: now,
      last_seen: now,
      ingested_at: now,
    },
    {
      id: "sim-ioc-002",
      value: "hxxp://malicious-control-node.example",
      indicator_type: "url",
      threat_level: "critical",
      confidence: 0.94,
      source: "MISP",
      feed_source: null,
      region: "US",
      first_seen: now,
      last_seen: now,
      ingested_at: now,
    },
  ];
  for (const indicator of indicators) await upsertIndicator(c.env.SOC_MONITOR_DB, indicator);
  return c.json({ accepted: true, message: "simulation ingested", id: indicators[0].id });
});

app.get("/indicators", async (c) => {
  const source = c.req.query("source");
  return c.json(await listIndicators(c.env.SOC_MONITOR_DB, { source, maxAgeHours: 168, tenantId: tenantFilter(c.get("auth")) }));
});

app.get("/indicators/source-counts", async (c) => {
  const source = c.req.query("source");
  return c.json(await indicatorSourceCounts(c.env.SOC_MONITOR_DB, { source, maxAgeHours: 168, tenantId: tenantFilter(c.get("auth")) }));
});

app.get("/indicators/:id", async (c) => {
  const indicator = await getIndicator(c.env.SOC_MONITOR_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  return indicator ? c.json(indicator) : c.json({ detail: "Indicator not found" }, 404);
});

// Real geolocation for a single indicator, resolved on demand rather than for every indicator at
// once -- see src/geo.ts. `located: false` is a normal answer (a hash has no location, a domain may
// not resolve, a provider may not place an IP); the map shows that plainly instead of inventing a
// position, which is what the old client-side pseudo-random placement did.
app.get("/indicators/:id/geo", async (c) => {
  const indicator = await getIndicator(c.env.SOC_MONITOR_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  if (!indicator) return c.json({ detail: "Indicator not found" }, 404);

  const location = await locateIndicator(
    c.env.SOC_MONITOR_DB,
    { value: indicator.value, indicator_type: indicator.indicator_type },
    { geoipUrl: c.env.GEOIP_API_URL }
  );
  return location
    ? c.json({ located: true, indicator_id: indicator.id, value: indicator.value, ...location })
    : c.json({ located: false, indicator_id: indicator.id, value: indicator.value, detail: "No location could be resolved for this indicator" });
});

// Ties SecOps to services/council-api: an analyst can send any indicator to the Basyrix
// Council for a governed multi-model triage opinion (respond -> anonymized rank -> chairman
// synthesis -> independent verification -> fail-closed gate) instead of reading raw feed fields
// alone. The deliberation itself runs entirely in council-api; this just builds the query, calls
// it, and keeps a local copy of the result for the dashboard.
app.post("/indicators/:id/council-review", async (c) => {
  const indicator = await getIndicator(c.env.SOC_MONITOR_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  if (!indicator) return c.json({ detail: "Indicator not found" }, 404);

  // With the service binding present the hostname is never actually dialled -- the binding
  // dispatches directly -- but a URL is still needed to build a well-formed Request, and it's what
  // the fallback path uses.
  const councilUrl = c.env.COUNCIL_API_URL ?? "https://council-api.internal";
  if (!c.env.COUNCIL_API && !c.env.COUNCIL_API_URL) {
    return c.json({ detail: "council-api is not reachable: neither the COUNCIL_API service binding nor COUNCIL_API_URL is configured" }, 501);
  }

  const query =
    `Triage this threat indicator for a SecOps analyst. Indicator type: ${indicator.indicator_type}. ` +
    `Value: ${indicator.value}. Source: ${indicator.source}${indicator.feed_source ? ` (${indicator.feed_source})` : ""}. ` +
    `Reported threat level: ${indicator.threat_level}, confidence: ${indicator.confidence}. ` +
    `Region: ${indicator.region ?? "unknown"}. Last seen: ${indicator.last_seen ?? "unknown"}. ` +
    `Assess likely severity, recommended analyst action, and whether this warrants an automated response workflow.`;

  let body: Record<string, unknown> = {};
  try {
    body = await c.req.json();
  } catch {
    // no body is fine -- query is auto-built above
  }

  const headers: Record<string, string> = { "content-type": "application/json" };
  for (const name of ["cookie", "authorization", "x-api-key"]) {
    const value = c.req.header(name);
    if (value) headers[name] = value;
  }

  const request = new Request(`${councilUrl}/council/deliberate`, {
    method: "POST",
    headers,
    body: JSON.stringify({ query, gate_policy_ref: body.gate_policy_ref, api_keys: body.api_keys }),
  });

  let response: Response;
  try {
    // Prefer the service binding: it dispatches to council-api over Cloudflare's internal network
    // rather than making a public round-trip out to council-api.basyrix.workers.dev and back. That
    // avoids the DNS + TLS + internet hop entirely, and -- more importantly -- it means this call
    // keeps working if the backends are ever taken off their public workers.dev hostnames, which
    // is the direction this platform should move. The URL fetch stays only as a fallback for
    // environments where the binding isn't configured (e.g. a local dev run).
    response = c.env.COUNCIL_API
      ? await c.env.COUNCIL_API.fetch(request)
      : await fetch(request);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return c.json({ detail: `council-api unreachable: ${message}` }, 502);
  }
  if (!response.ok) {
    const detail = await response.text();
    return c.json({ detail: `council-api returned ${response.status}: ${detail}` }, 502);
  }
  const record = (await response.json()) as {
    id?: string;
    session_id?: string;
    synthesis?: { answer?: string };
    consensus_score?: number;
    verification_score?: number;
  };

  const review = await recordCouncilReview(c.env.SOC_MONITOR_DB, {
    id: crypto.randomUUID(),
    indicator_id: indicator.id,
    query,
    synthesis: record.synthesis?.answer ?? null,
    consensus_score: typeof record.consensus_score === "number" ? record.consensus_score : null,
    verification_score: typeof record.verification_score === "number" ? record.verification_score : null,
    session_id: record.id ?? record.session_id ?? null,
    raw: record,
  }, c.get("auth").tenant_id);
  return c.json(review);
});

app.get("/indicators/:id/council-review", async (c) => {
  const reviews = await listCouncilReviews(c.env.SOC_MONITOR_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  return c.json(reviews);
});

app.get("/council-reviews", async (c) => c.json(await listCouncilReviews(c.env.SOC_MONITOR_DB, undefined, tenantFilter(c.get("auth")))));

// Real threat-intel ingestion, replacing the Cyble/MISP-only narrative the original design
// assumed (neither was ever wired up -- Cyble specifically needs a paid subscription nobody
// here has). URLhaus + ThreatFox are free, well-known, no-API-key-required feeds -- see feeds.ts.
// Runs on the cron trigger (see scheduled() below) and can also be triggered on demand.
app.post("/ingest/feeds/sync", async (c) => c.json({ synced_at: new Date().toISOString(), results: await syncFeeds(c.env.SOC_MONITOR_DB) }));

// Open (no API key) -- for a human adding one indicator from the dashboard UI, not a feed
// integration. Consistent with the rest of this app having no authentication yet at all.
app.post("/indicators/custom", async (c) => {
  const body = (await c.req.json()) as Partial<Indicator>;
  if (!body.value || !body.indicator_type) {
    return c.json({ detail: "value and indicator_type are required" }, 400);
  }
  const now = new Date().toISOString();
  const indicator: Indicator = {
    id: `manual-${crypto.randomUUID()}`,
    value: body.value,
    indicator_type: body.indicator_type,
    threat_level: body.threat_level ?? "medium",
    confidence: typeof body.confidence === "number" ? body.confidence : 0.7,
    source: "manual",
    feed_source: "Manual entry",
    region: body.region ?? null,
    first_seen: now,
    last_seen: now,
    ingested_at: now,
  };
  // Attributed to the analyst's own tenant, not "system" -- an analyst-authored IOC is that
  // tenant's intelligence. Feed-sourced indicators (syncFeeds, /ingest/misp/*) keep the "system"
  // default and stay shared with everyone.
  const created = await upsertIndicator(c.env.SOC_MONITOR_DB, indicator, c.get("auth").tenant_id);
  return c.json({ accepted: true, message: created ? "created" : "updated", id: indicator.id });
});

async function buildFeedStatus(db: D1Database) {
  const states = await listFeedSyncState(db);
  const completedRuns = states.filter((s) => s.last_synced_at);
  const lastSyncCompletedAt = completedRuns.length > 0
    ? completedRuns.map((s) => s.last_synced_at as string).sort().at(-1)!
    : null;
  const totalFetched = states.reduce((sum, s) => sum + s.fetched, 0);
  const firstError = states.find((s) => s.last_error)?.last_error ?? null;

  return {
    provider: "URLhaus + ThreatFox",
    scheduler_enabled: true,
    interval_seconds: SYNC_INTERVAL_SECONDS,
    last_sync_started_at: lastSyncCompletedAt,
    last_sync_completed_at: lastSyncCompletedAt,
    last_sync_upserts: states.length > 0 ? totalFetched : null,
    next_scheduled_run_at: lastSyncCompletedAt
      ? new Date(Date.parse(lastSyncCompletedAt) + SYNC_INTERVAL_SECONDS * 1000).toISOString()
      : null,
    last_error: firstError,
  };
}

// Live feed status. MISP is parked; the active implementation is the serverless
// URLhaus/ThreatFox feed sync that fits the current Cloudflare Workers deployment.
app.get("/integrations/feeds/status", async (c) => c.json(await buildFeedStatus(c.env.SOC_MONITOR_DB)));

// Compatibility shim for older UI/API callers. This intentionally reports MISP as parked instead
// of pretending the old FastAPI MISP client is live.
app.get("/integrations/misp/status", async (c) =>
  c.json({
    configured: false,
    provider: "parked",
    detail: "MISP integration is parked for this deployment. Use /integrations/feeds/status for live URLhaus/ThreatFox feed state.",
    feeds: await buildFeedStatus(c.env.SOC_MONITOR_DB),
  })
);

app.get("/integrations/sandbox/status", (c) =>
  c.json({ configured: false, provider: "parked", base_url: null, healthy: false, detail: "Sandbox detonation is parked for this deployment." })
);
app.get("/integrations/sandbox/jobs", (c) => c.json([]));

// Placeholder routes for the broader API surface, ported as-is from the FastAPI backend --
// these were unimplemented there too (empty lists / static stub data), not something lost in the port.
app.get("/findings", (c) => c.json([]));
app.get("/findings/:id", (c) => c.json({ id: c.req.param("id"), status: "not-implemented" }));
app.get("/assets", (c) => c.json([]));
app.get("/cases", (c) => c.json([]));
app.get("/customers", (c) => c.json([{ id: "customer-a", name: "Customer A" }]));
app.post("/actions/acknowledge", (c) => c.json({ status: "queued" }));
app.post("/actions/escalate", (c) => c.json({ status: "queued" }));
app.post("/actions/create-report", (c) => c.json({ status: "queued" }));

export { app };

export default {
  fetch: app.fetch,
  /** Cron trigger (see wrangler.toml's [triggers]) -- keeps the indicators table refreshed from
   * URLhaus + ThreatFox without anyone needing to hit /ingest/feeds/sync manually. */
  async scheduled(_event: ScheduledEvent, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(syncFeeds(env.SOC_MONITOR_DB));
  },
};
