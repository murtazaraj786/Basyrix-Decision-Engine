import { Hono } from "hono";
import { cors } from "hono/cors";
import { fetchThreatFoxRecent, fetchUrlhausRecent } from "./feeds";
import { locateIndicator } from "./geo";
import { buildIndicatorTriageQuery, configuredCouncil, dispatchDeliberation, FORWARDED_AUTH_HEADERS } from "./council-client";
import { configuredSandbox, isSensitive, sandboxFetch, SandboxUpstreamError, submitAndAnalyse, toSandboxJob, type SandboxSubmission, type SubmitUrlBody } from "./sandbox-bridge";
import {
  getIndicator,
  getSummary,
  indicatorSourceCounts,
  listCouncilReviews,
  listLatestCouncilReviews,
  countCouncilSpend,
  recordCouncilSpend,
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

/**
 * Machine-ingest auth, fail-closed.
 *
 * This used to fall back to the literal "replace-with-local-dev-key" whenever the secret was
 * unset, which meant an unprovisioned deploy accepted a key published in this very file --
 * anyone who read the repo could write dashboard events, workflow results and indicators. That
 * is the single guard in front of every ingest path, and those paths are about to carry
 * SIEM/SOAR/ITSM traffic, so a missing secret must now reject rather than silently degrade.
 *
 * ALLOW_DEV_INGEST_KEY keeps local development working, but it has to be asked for explicitly.
 * It is deliberately not a default: an environment that forgot to set the real secret and an
 * environment that wants the dev key are indistinguishable otherwise, and only one of them is
 * safe to guess.
 */
export const DEV_INGEST_KEY = "replace-with-local-dev-key";

function requireApiKey(expected: string | undefined, provided: string | undefined | null, allowDevKey?: string): boolean {
  const want = expected ?? (allowDevKey === "1" ? DEV_INGEST_KEY : undefined);
  if (!want || !provided) return false;
  // Length-check first so the comparison below can't leak the secret's length by timing alone.
  return provided.length === want.length && provided === want;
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
  if (!requireApiKey(c.env.TORQ_INGEST_API_KEY, c.req.header("x-api-key"), c.env.ALLOW_DEV_INGEST_KEY)) {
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
  if (!requireApiKey(c.env.TORQ_INGEST_API_KEY, c.req.header("x-api-key"), c.env.ALLOW_DEV_INGEST_KEY)) {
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
  if (!requireApiKey(c.env.MISP_INGEST_API_KEY, c.req.header("x-api-key"), c.env.ALLOW_DEV_INGEST_KEY)) {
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

/** How many indicators one geo request may resolve. Matches the map's selection cap, and bounds
 * how long a single request can sit in the sequential loop below. */
export const MAX_GEO_BATCH = 25;

type GeoLookup =
  | { located: true; indicator_id: string; value: string; severity: string }
  | { located: false; indicator_id: string; value?: string; detail: string };

/**
 * Resolve locations for several indicators in one pass.
 *
 * Sequential on purpose. The default provider is the keyless freeipapi.com endpoint, which
 * rate-limits a burst, and geo.ts caches each resolved IP for 7 days -- so a parallel fan-out
 * would mostly buy throttling on the first run and nothing at all on later ones. Each id also
 * succeeds or fails independently: one unresolvable domain or one throttled lookup degrades that
 * entry, never the batch.
 */
async function locateMany(
  db: D1Database,
  ids: string[],
  tenantId: string | null,
  geoipUrl: string | undefined
): Promise<GeoLookup[]> {
  const results: GeoLookup[] = [];
  for (const id of ids) {
    const indicator = await getIndicator(db, id, tenantId);
    // Deliberately the same answer as an id that doesn't exist: getIndicator already refuses
    // another tenant's indicator, and distinguishing "not yours" from "not real" here would turn
    // this into a cross-tenant existence probe.
    if (!indicator) {
      results.push({ located: false, indicator_id: id, detail: "Indicator not found" });
      continue;
    }
    const location = await locateIndicator(db, { value: indicator.value, indicator_type: indicator.indicator_type }, { geoipUrl });
    results.push(
      location
        ? { located: true, indicator_id: indicator.id, value: indicator.value, severity: indicator.threat_level, ...location }
        : { located: false, indicator_id: indicator.id, value: indicator.value, detail: "No location could be resolved for this indicator" }
    );
  }
  return results;
}

// Batch geolocation, for plotting a multi-indicator selection in one round-trip.
//
// Registered before /indicators/:id -- Hono matches in declaration order, so the param route would
// otherwise swallow "geo" and 404. A GET, not a POST, because the auth middleware derives
// `need = method === "GET" ? "read" : "write"`: a POST here would demand secops:write for what is
// purely a read.
app.get("/indicators/geo", async (c) => {
  const ids = (c.req.query("ids") ?? "")
    .split(",")
    .map((id) => id.trim())
    .filter(Boolean)
    .slice(0, MAX_GEO_BATCH);
  const results = await locateMany(c.env.SOC_MONITOR_DB, ids, tenantFilter(c.get("auth")), c.env.GEOIP_API_URL);
  return c.json({ requested: ids.length, limit: MAX_GEO_BATCH, results });
});

/** Cached reviews for a whole selection, so the page paints what's already enriched and only
 * spends deliberations on the gaps. Registered before /indicators/:id -- see the note there. */
app.get("/indicators/enrichment", async (c) => {
  const ids = (c.req.query("ids") ?? "").split(",").map((id) => id.trim()).filter(Boolean).slice(0, MAX_GEO_BATCH);
  const reviews = await listLatestCouncilReviews(c.env.SOC_MONITOR_DB, ids, tenantFilter(c.get("auth")));
  return c.json({ requested: ids.length, reviews });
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
  const [result] = await locateMany(c.env.SOC_MONITOR_DB, [c.req.param("id")], tenantFilter(c.get("auth")), c.env.GEOIP_API_URL);
  if (!result.located && result.detail === "Indicator not found") return c.json({ detail: "Indicator not found" }, 404);
  return c.json(result);
});

// Ties SecOps to services/council-api: an analyst can send any indicator to the Basyrix
// Council for a governed multi-model triage opinion (respond -> anonymized rank -> chairman
// synthesis -> independent verification -> fail-closed gate) instead of reading raw feed fields
// alone. The deliberation itself runs entirely in council-api; this just builds the query, calls
// it, and keeps a local copy of the result for the dashboard.

/** Hours a review stays fresh. Re-enriching inside this window returns the stored row instead of
 * spending ~10 model calls to re-derive the same verdict. */
const COUNCIL_REVIEW_TTL_HOURS_DEFAULT = 24;
/** Deliberations one tenant may spend per UTC day through this service. */
const COUNCIL_DAILY_CAP_DEFAULT = 50;

function numericEnv(value: string | undefined, fallback: number): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

app.post("/indicators/:id/council-review", async (c) => {
  const auth = c.get("auth");
  const indicator = await getIndicator(c.env.SOC_MONITOR_DB, c.req.param("id"), tenantFilter(auth));
  if (!indicator) return c.json({ detail: "Indicator not found" }, 404);

  let body: Record<string, unknown> = {};
  try {
    body = await c.req.json();
  } catch {
    // no body is fine -- the query is built from the indicator
  }

  // A deliberation is ~10 sequential live model calls, so the cheapest one is the one not made.
  // Re-selecting an indicator on the map re-requests its review; without this that would re-spend
  // every time. `force: true` is the explicit opt-out for "I want a fresh opinion".
  const ttlHours = numericEnv(c.env.COUNCIL_REVIEW_TTL_HOURS, COUNCIL_REVIEW_TTL_HOURS_DEFAULT);
  if (body.force !== true && ttlHours > 0) {
    const cached = (await listLatestCouncilReviews(c.env.SOC_MONITOR_DB, [indicator.id], tenantFilter(auth)))[indicator.id];
    if (cached && Date.now() - Date.parse(cached.created_at) < ttlHours * 3600_000) {
      return c.json({ ...cached, cached: true });
    }
  }

  // council-api itself has no quota, no rate limit and no concurrency cap, so this bounds spend at
  // the SecOps boundary only -- any other caller of /council/deliberate bypasses it entirely. The
  // real fix belongs in council-api; this stops one map click running up a bill in the meantime.
  const cap = numericEnv(c.env.COUNCIL_DAILY_DELIBERATION_CAP, COUNCIL_DAILY_CAP_DEFAULT);
  const day = new Date().toISOString().slice(0, 10);
  if (cap > 0 && (await countCouncilSpend(c.env.SOC_MONITOR_DB, auth.tenant_id, day)) >= cap) {
    return c.json({ detail: `Daily Council limit reached (${cap} deliberations). Resets at 00:00 UTC.`, cap, day }, 429);
  }

  const headers: Record<string, string> = {};
  for (const name of FORWARDED_AUTH_HEADERS) {
    const value = c.req.header(name);
    if (value) headers[name] = value;
  }

  // Counted before dispatch: a deliberation that fails partway has still spent the model calls, so
  // charging only on success would let repeated failures run past the cap.
  await recordCouncilSpend(c.env.SOC_MONITOR_DB, auth.tenant_id, day);

  // The tenant's configured council, so enriching from the map uses the same models as a
  // deliberation started in the Council designer rather than council-api's built-in fallback.
  const council = await configuredCouncil(c.env.AUTH_DB, auth.tenant_id);

  const query = buildIndicatorTriageQuery(indicator);
  const result = await dispatchDeliberation(c.env, headers, query, {
    gate_policy_ref: body.gate_policy_ref,
    api_keys: body.api_keys,
    members: council?.members,
    chairman: council?.chairman,
  });
  if (!result.ok) return c.json({ detail: result.detail }, result.status);

  const review = await recordCouncilReview(c.env.SOC_MONITOR_DB, {
    id: crypto.randomUUID(),
    indicator_id: indicator.id,
    subject_kind: "indicator",
    query,
    synthesis: result.parsed.final_answer,
    verdict: result.parsed.verdict,
    consensus_score: result.parsed.consensus_score,
    verification_score: result.parsed.verification_score,
    session_id: result.parsed.session_id,
    raw: result.raw,
  }, auth.tenant_id);
  return c.json({ ...review, cached: false });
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

// ---- Sandbox tab -> sandbox-api (secops/sandbox/worker) ----
//
// Until 2026-09 these were "parked" stubs. They now bridge to sandbox-api (see sandbox-bridge.ts),
// which does URL detonation on Browser Run and queues file detonation for a self-hosted CAPE box.

function sandboxUnavailable(c: { json: (data: unknown, status?: 503) => Response }, detail: string): Response {
  return c.json({ configured: false, provider: "sandbox-api", base_url: null, healthy: false, detail }, 503);
}

app.get("/integrations/sandbox/status", async (c) => {
  if (!configuredSandbox(c.env)) {
    return c.json({ configured: false, provider: "sandbox-api", base_url: null, healthy: false, detail: "sandbox-api is not configured: set the SANDBOX_API service binding (or SANDBOX_API_URL)." });
  }
  try {
    const res = await sandboxFetch(c.env, c.req.raw, "/api/engines/status");
    if (!res.ok) return c.json({ configured: true, provider: "sandbox-api", base_url: null, healthy: false, detail: `sandbox-api returned ${res.status}` });
    const { engines } = (await res.json()) as { engines: { name: string; configured: boolean }[] };
    const ready = engines.filter((e) => e.configured && e.name !== "localMockEngine").map((e) => e.name);
    return c.json({
      configured: true,
      provider: "sandbox-api",
      base_url: null,
      healthy: true,
      detail: ready.length ? `engines ready: ${ready.join(", ")}` : "reachable, but no real engine is configured -- submissions will use the mock engine",
    });
  } catch (error) {
    return c.json({ configured: true, provider: "sandbox-api", base_url: null, healthy: false, detail: error instanceof Error ? error.message : String(error) });
  }
});

app.get("/integrations/sandbox/jobs", async (c) => {
  if (!configuredSandbox(c.env)) return c.json([]);
  try {
    const res = await sandboxFetch(c.env, c.req.raw, "/api/submissions");
    if (!res.ok) return c.json({ detail: `sandbox-api returned ${res.status}` }, 502);
    const items = (await res.json()) as SandboxSubmission[];
    return c.json(items.map(toSandboxJob));
  } catch (error) {
    return c.json({ detail: error instanceof Error ? error.message : String(error) }, 502);
  }
});

app.post("/integrations/sandbox/submit-url", async (c) => {
  if (!configuredSandbox(c.env)) return sandboxUnavailable(c, "sandbox-api is not configured");
  const body = (await c.req.json().catch(() => ({}))) as SubmitUrlBody;
  if (!body.url) return c.json({ detail: "url is required" }, 400);
  let host = body.url;
  try {
    host = new URL(body.url).hostname;
  } catch {
    return c.json({ detail: "url must be an absolute http(s) URL" }, 400);
  }
  try {
    const record = await submitAndAnalyse(c.env, c.req.raw, {
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        sampleName: host,
        source: body.submitted_by || "analyst",
        url: body.url,
        artifact_type: "url",
        sensitive: isSensitive(body),
        source_case_id: body.source_case_id || undefined,
      }),
    });
    const job = toSandboxJob(record);
    return c.json({ accepted: true, message: `Submitted to ${job.environment_profile ?? "sandbox"}: ${job.status}`, job });
  } catch (error) {
    if (error instanceof SandboxUpstreamError) return c.json({ detail: error.body || error.message }, 502);
    return c.json({ detail: error instanceof Error ? error.message : String(error) }, 502);
  }
});

app.post("/integrations/sandbox/submit-file", async (c) => {
  if (!configuredSandbox(c.env)) return sandboxUnavailable(c, "sandbox-api is not configured");
  const form = await c.req.parseBody();
  const file = form.file;
  if (!(file instanceof File)) return c.json({ detail: "file is required" }, 400);
  const str = (v: unknown) => (typeof v === "string" ? v : "");
  const forward = new FormData();
  forward.append("sampleName", file.name);
  forward.append("source", str(form.submitted_by) || "analyst");
  forward.append("sensitive", String(isSensitive({ source_alert_id: str(form.source_alert_id) })));
  if (str(form.source_case_id)) forward.append("source_case_id", str(form.source_case_id));
  forward.append("file", file, file.name);
  try {
    const record = await submitAndAnalyse(c.env, c.req.raw, { body: forward });
    const job = toSandboxJob(record);
    return c.json({ accepted: true, message: `Submitted to ${job.environment_profile ?? "sandbox"}: ${job.status}`, job });
  } catch (error) {
    if (error instanceof SandboxUpstreamError) return c.json({ detail: error.body || error.message }, 502);
    return c.json({ detail: error instanceof Error ? error.message : String(error) }, 502);
  }
});

app.post("/integrations/sandbox/jobs/:id/cancel", async (c) => {
  if (!configuredSandbox(c.env)) return sandboxUnavailable(c, "sandbox-api is not configured");
  try {
    const res = await sandboxFetch(c.env, c.req.raw, `/api/submissions/${encodeURIComponent(c.req.param("id"))}`, { method: "DELETE" });
    if (!res.ok) return c.json({ detail: `sandbox-api returned ${res.status}` }, res.status === 404 ? 404 : 502);
    return c.json({ cancelled: true, id: c.req.param("id") });
  } catch (error) {
    return c.json({ detail: error instanceof Error ? error.message : String(error) }, 502);
  }
});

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
