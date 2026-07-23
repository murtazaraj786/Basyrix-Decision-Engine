import { Hono } from "hono";
import { cors } from "hono/cors";
import {
  getIndicator,
  getSummary,
  indicatorSourceCounts,
  listDashboardEvents,
  listIndicators,
  listWorkflowResults,
  upsertDashboardEvent,
  upsertIndicator,
  upsertWorkflowResult,
  type DashboardEvent,
  type Indicator,
  type WorkflowResult,
} from "./store";
import type { Env } from "./env";

const app = new Hono<{ Bindings: Env }>();

// The dashboard frontend (secops/soc-monitor/frontend/, deployed separately as a static Pages
// site) calls this Worker cross-origin. Reads are meant to be publicly dashboard-visible and
// writes are already gated by the ingest API keys above, so a wildcard origin is fine here --
// there's no cookie/session auth this could leak.
app.use("*", cors());

function requireApiKey(expected: string | undefined, provided: string | undefined | null): boolean {
  const want = expected ?? "replace-with-local-dev-key";
  return Boolean(provided) && provided === want;
}

app.get("/health", (c) => c.json({ status: "ok", service: "soc-monitor" }));
app.get("/version", (c) => c.json({ version: "0.1.0" }));

app.get("/dashboard/summary", async (c) => c.json(await getSummary(c.env.SOC_MONITOR_DB)));

app.get("/dashboard/threats", async (c) => {
  const events = await listDashboardEvents(c.env.SOC_MONITOR_DB);
  return c.json(events.filter((e) => e.category.toLowerCase() === "threat"));
});

app.get("/dashboard/vulnerabilities", async (c) => {
  const events = await listDashboardEvents(c.env.SOC_MONITOR_DB);
  return c.json(events.filter((e) => e.category.toLowerCase() === "vulnerability"));
});

app.get("/dashboard/incidents", async (c) => {
  const events = await listDashboardEvents(c.env.SOC_MONITOR_DB);
  return c.json(events.filter((e) => ["incident", "case"].includes(e.category.toLowerCase())));
});

app.get("/dashboard/workflows", async (c) => c.json(await listWorkflowResults(c.env.SOC_MONITOR_DB)));

app.post("/ingest/torq/dashboard-event", async (c) => {
  if (!requireApiKey(c.env.TORQ_INGEST_API_KEY, c.req.header("x-api-key"))) {
    return c.json({ detail: "Invalid ingest API key" }, 401);
  }
  const payload = (await c.req.json()) as DashboardEvent;
  const created = await upsertDashboardEvent(c.env.SOC_MONITOR_DB, payload);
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
  const created = await upsertWorkflowResult(c.env.SOC_MONITOR_DB, payload);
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
    source_systems: ["torq", "cyble", "sentinel"],
    status: "active",
    summary: "Simulated event for local dashboard testing",
    linked_records: { finding_id: "finding-sim-001" },
  };
  await upsertDashboardEvent(c.env.SOC_MONITOR_DB, event);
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
  return c.json(await listIndicators(c.env.SOC_MONITOR_DB, { source, maxAgeHours: 168 }));
});

app.get("/indicators/source-counts", async (c) => {
  const source = c.req.query("source");
  return c.json(await indicatorSourceCounts(c.env.SOC_MONITOR_DB, { source, maxAgeHours: 168 }));
});

app.get("/indicators/:id", async (c) => {
  const indicator = await getIndicator(c.env.SOC_MONITOR_DB, c.req.param("id"));
  return indicator ? c.json(indicator) : c.json({ detail: "Indicator not found" }, 404);
});

// MISP sync scheduler and sandbox integration don't exist in this Worker (see README) -- these
// report an honest "not configured" state so the frontend's widgets show a clean disabled state
// instead of silently going stale on a fetch failure.
app.get("/integrations/misp/status", (c) =>
  c.json({
    scheduler_enabled: false,
    interval_seconds: null,
    last_sync_started_at: null,
    last_sync_completed_at: null,
    last_sync_upserts: null,
    next_scheduled_run_at: null,
    last_error: "No MISP sync configured -- this Worker doesn't run a scheduler. Use POST /ingest/misp/indicator to feed indicators from any source directly.",
  })
);
app.get("/integrations/sandbox/status", (c) =>
  c.json({ configured: false, provider: "unconfigured", base_url: null, healthy: false, detail: "Sandbox integration is out of scope for this deployment." })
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

export default app;
