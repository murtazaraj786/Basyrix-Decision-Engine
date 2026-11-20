import { describe, expect, it } from "vitest";
import { FakeD1 } from "./fake-d1";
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
} from "../src/store";

function workflowResult(overrides: Partial<WorkflowResult> = {}): WorkflowResult {
  return {
    id: "wf-result-1",
    workflow_name: "test workflow",
    source_event_id: null,
    status: "completed",
    started_at: "2026-07-23T18:00:00.000Z",
    completed_at: "2026-07-23T18:00:05.000Z",
    decisions: [{ node_id: "triage", decision: "compromise" }],
    actions_taken: [{ node_id: "isolate", status: "executed" }],
    errors: [],
    ticket_id: null,
    dashboard_event_id: null,
    ...overrides,
  };
}

function dashboardEvent(overrides: Partial<DashboardEvent> = {}): DashboardEvent {
  return {
    event_id: "evt-1",
    timestamp: "2026-07-23T18:00:00.000Z",
    customer_id: "customer-a",
    category: "threat",
    title: "Test threat",
    severity: "high",
    confidence: 0.9,
    source_systems: ["sentinel"],
    status: "active",
    summary: "test",
    linked_records: {},
    ...overrides,
  };
}

// first_seen/last_seen/ingested_at default to "now" rather than a fixed past date -- listIndicators
// and indicatorSourceCounts filter by maxAgeHours relative to Date.now() (see src/store.ts), so a
// hardcoded historical timestamp here silently rots: it reads as "fresh" only until maxAgeHours
// (168h/7d in every test below) actually elapses since that fixed date, then every indicator test
// starts failing for a reason that has nothing to do with the code under test.
function indicator(overrides: Partial<Indicator> = {}): Indicator {
  const now = new Date().toISOString();
  return {
    id: "ind-1",
    value: "1.2.3.4",
    indicator_type: "ip-dst",
    threat_level: "medium",
    confidence: 0.8,
    source: "test-feed",
    feed_source: null,
    region: null,
    first_seen: now,
    last_seen: now,
    ingested_at: now,
    ...overrides,
  };
}

describe("workflow results", () => {
  it("creates on first upsert, updates on second", async () => {
    const db = new FakeD1();
    expect(await upsertWorkflowResult(db, workflowResult())).toBe(true);
    expect(await upsertWorkflowResult(db, workflowResult({ status: "halted" }))).toBe(false);
    const results = await listWorkflowResults(db);
    expect(results).toHaveLength(1);
    expect(results[0].status).toBe("halted");
    expect(results[0].decisions).toEqual([{ node_id: "triage", decision: "compromise" }]);
  });

  it("lists only workflow results for the requested tenant", async () => {
    const db = new FakeD1();
    await upsertWorkflowResult(db, workflowResult({ id: "wf-a", tenant_id: "tenant-a" }), "tenant-a");
    await upsertWorkflowResult(db, workflowResult({ id: "wf-b", tenant_id: "tenant-b" }), "tenant-b");
    const results = await listWorkflowResults(db, "tenant-a");
    expect(results).toHaveLength(1);
    expect(results[0].id).toBe("wf-a");
  });
});

describe("dashboard events", () => {
  it("creates on first upsert, updates on second, round-trips JSON fields", async () => {
    const db = new FakeD1();
    expect(await upsertDashboardEvent(db, dashboardEvent())).toBe(true);
    expect(await upsertDashboardEvent(db, dashboardEvent({ status: "closed" }))).toBe(false);
    const events = await listDashboardEvents(db);
    expect(events).toHaveLength(1);
    expect(events[0].status).toBe("closed");
    expect(events[0].source_systems).toEqual(["sentinel"]);
  });

  it("lists only dashboard events for the requested tenant", async () => {
    const db = new FakeD1();
    await upsertDashboardEvent(db, dashboardEvent({ event_id: "evt-a", tenant_id: "tenant-a", customer_id: "tenant-a" }), "tenant-a");
    await upsertDashboardEvent(db, dashboardEvent({ event_id: "evt-b", tenant_id: "tenant-b", customer_id: "tenant-b" }), "tenant-b");
    const events = await listDashboardEvents(db, "tenant-a");
    expect(events).toHaveLength(1);
    expect(events[0].event_id).toBe("evt-a");
  });
});

describe("indicators", () => {
  it("creates a brand-new indicator", async () => {
    const db = new FakeD1();
    expect(await upsertIndicator(db, indicator())).toBe(true);
    const list = await listIndicators(db, { maxAgeHours: 168 });
    expect(list).toHaveLength(1);
  });

  it("merges on canonical (source, type, value) key: best severity wins, confidence takes the max", async () => {
    const db = new FakeD1();
    await upsertIndicator(db, indicator({ threat_level: "medium", confidence: 0.6 }));
    const created = await upsertIndicator(db, indicator({ id: "ind-2", threat_level: "critical", confidence: 0.95 }));
    expect(created).toBe(false); // merged into the existing canonical key, not a new row
    const list = await listIndicators(db, { maxAgeHours: 168 });
    expect(list).toHaveLength(1);
    expect(list[0].threat_level).toBe("critical");
    expect(list[0].confidence).toBe(0.95);
  });

  it("filters by source", async () => {
    const db = new FakeD1();
    await upsertIndicator(db, indicator({ id: "a", value: "1.1.1.1", source: "feed-a" }));
    await upsertIndicator(db, indicator({ id: "b", value: "2.2.2.2", source: "feed-b" }));
    const list = await listIndicators(db, { source: "feed-a", maxAgeHours: 168 });
    expect(list).toHaveLength(1);
    expect(list[0].source).toBe("feed-a");
  });

  it("excludes indicators older than maxAgeHours", async () => {
    const db = new FakeD1();
    const old = new Date(Date.now() - 1000 * 3600 * 24 * 30).toISOString();
    await upsertIndicator(db, indicator({ id: "old", value: "9.9.9.9", last_seen: old, first_seen: old }));
    const list = await listIndicators(db, { maxAgeHours: 168 });
    expect(list).toHaveLength(0);
  });

  it("computes source-counts bucketed by feed_source or source", async () => {
    const db = new FakeD1();
    await upsertIndicator(db, indicator({ id: "a", value: "1.1.1.1", feed_source: "urlhaus" }));
    await upsertIndicator(db, indicator({ id: "b", value: "2.2.2.2", feed_source: "urlhaus" }));
    await upsertIndicator(db, indicator({ id: "c", value: "3.3.3.3", feed_source: null, source: "manual" }));
    const counts = await indicatorSourceCounts(db, { maxAgeHours: 168 });
    expect(counts).toEqual({ urlhaus: 2, manual: 1 });
  });

  it("getIndicator returns null for an unknown id", async () => {
    const db = new FakeD1();
    expect(await getIndicator(db, "nope")).toBeNull();
  });
});

describe("getSummary", () => {
  it("aggregates events and workflow results the same way the FastAPI backend did", async () => {
    const db = new FakeD1();
    await upsertDashboardEvent(db, dashboardEvent({ event_id: "t1", category: "threat", status: "active", severity: "high" }));
    await upsertDashboardEvent(db, dashboardEvent({ event_id: "t2", category: "threat", status: "resolved", severity: "critical" }));
    await upsertDashboardEvent(db, dashboardEvent({ event_id: "v1", category: "vulnerability", status: "active", severity: "medium" }));
    await upsertDashboardEvent(db, dashboardEvent({ event_id: "i1", category: "incident", status: "open", severity: "low" }));
    await upsertWorkflowResult(db, workflowResult({ id: "wf-1", status: "completed" }));
    await upsertWorkflowResult(db, workflowResult({ id: "wf-2", status: "failed" }));

    const summary = await getSummary(db);
    expect(summary).toEqual({
      total_events: 4,
      active_threats: 1,
      high_severity_alerts: 2,
      open_incidents: 1,
      assets_at_risk: 1,
      workflow_runs: 2,
      workflow_failures: 1,
    });
  });
});
