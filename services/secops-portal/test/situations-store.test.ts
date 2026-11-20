import { describe, expect, it } from "vitest";
import { FakeD1 } from "./fake-d1";
import {
  StoreError,
  correlateDashboardEvent,
  getReliefMetrics,
  getSituation,
  linkToSituation,
  listDashboardEventsByIds,
  listIndicatorsByIds,
  listSituations,
  listWorkflowResultsByIds,
  setSituationStatus,
  upsertDashboardEvent,
  upsertIndicator,
  upsertSituation,
  upsertWorkflowResult,
  type DashboardEvent,
} from "../src/store";
import { newSituation } from "../src/situations";

const T0 = new Date("2026-09-15T10:00:00.000Z");

function alert(overrides: Partial<DashboardEvent> = {}): DashboardEvent {
  return {
    event_id: "evt-1",
    timestamp: T0.toISOString(),
    customer_id: "customer-a",
    category: "threat",
    title: "Impossible travel for user",
    severity: "high",
    confidence: 0.8,
    source_systems: ["sentinel"],
    status: "active",
    summary: "Sign-in from two countries within 10 minutes",
    linked_records: { user_principal_name: "alice@example.com" },
    ...overrides,
  };
}

function d1(db: FakeD1): D1Database {
  return db as unknown as D1Database;
}

describe("situations store", () => {
  it("round-trips a situation whole and refuses an invalid one", async () => {
    const db = new FakeD1();
    const s = newSituation(alert(), "tenant-a", "first", T0, "sit-1");
    await upsertSituation(d1(db), s);
    expect(await getSituation(d1(db), "sit-1", "tenant-a")).toEqual(s);
    await expect(upsertSituation(d1(db), { ...s, severity: "urgent" as never })).rejects.toBeInstanceOf(StoreError);
  });

  it("never shows one tenant's situation to another, and never lets it be overwritten", async () => {
    const db = new FakeD1();
    const a = newSituation(alert(), "tenant-a", "first", T0, "sit-1");
    await upsertSituation(d1(db), a);
    expect(await getSituation(d1(db), "sit-1", "tenant-b")).toBeNull();
    expect(await listSituations(d1(db), "tenant-b")).toEqual([]);
    // Cross-tenant operator (null) sees it.
    expect((await listSituations(d1(db), null)).map((s) => s.id)).toEqual(["sit-1"]);

    await upsertSituation(d1(db), { ...a, tenant_id: "tenant-b", title: "hijacked" });
    expect((await getSituation(d1(db), "sit-1", "tenant-a"))?.title).toBe("Impossible travel for user");
  });

  it("correlates a stream of alerts into fewer situations, with reasons, per tenant", async () => {
    const db = new FakeD1();
    const first = await correlateDashboardEvent(d1(db), alert(), "tenant-a", { windowHours: 24, now: T0 });
    expect(first.outcome).toBe("new");
    expect(first.situation.alert_ids).toEqual(["evt-1"]);

    const dup = await correlateDashboardEvent(d1(db), alert({ event_id: "evt-2", timestamp: "2026-09-15T10:01:00.000Z" }), "tenant-a", { windowHours: 24, now: T0 });
    expect(dup.outcome).toBe("duplicate");
    expect(dup.situation.id).toBe(first.situation.id);

    const related = await correlateDashboardEvent(
      d1(db),
      alert({ event_id: "evt-3", title: "Inbox rule created", source_systems: ["defender"], severity: "critical", linked_records: { AccountUpn: "alice@example.com", host: "LAPTOP-01" } }),
      "tenant-a",
      { windowHours: 24, now: T0 }
    );
    expect(related.outcome).toBe("related");
    expect(related.situation.id).toBe(first.situation.id);
    expect(related.situation.severity).toBe("critical");

    // Same alert in another tenant is a brand-new situation there -- tenants never correlate together.
    const other = await correlateDashboardEvent(d1(db), alert({ event_id: "evt-4" }), "tenant-b", { windowHours: 24, now: T0 });
    expect(other.outcome).toBe("new");
    expect(other.situation.id).not.toBe(first.situation.id);

    const stored = await getSituation(d1(db), first.situation.id, "tenant-a");
    expect(stored?.alert_ids).toEqual(["evt-1", "evt-2", "evt-3"]);
    expect(stored?.duplicate_alert_ids).toEqual(["evt-2"]);
    expect(stored?.grouping_reasons).toHaveLength(3);
    expect(stored?.entities).toEqual([
      { kind: "user", value: "alice@example.com" },
      { kind: "host", value: "laptop-01" },
    ]);
  });

  it("filters the list by status and orders by activity", async () => {
    const db = new FakeD1();
    await upsertSituation(d1(db), newSituation(alert({ event_id: "e1", timestamp: "2026-09-15T08:00:00.000Z" }), "tenant-a", "r", T0, "sit-old"));
    await upsertSituation(d1(db), { ...newSituation(alert({ event_id: "e2", timestamp: "2026-09-15T09:00:00.000Z" }), "tenant-a", "r", T0, "sit-closed"), status: "closed" });
    await upsertSituation(d1(db), newSituation(alert({ event_id: "e3", timestamp: "2026-09-15T10:00:00.000Z" }), "tenant-a", "r", T0, "sit-new"));
    expect((await listSituations(d1(db), "tenant-a")).map((s) => s.id)).toEqual(["sit-new", "sit-closed", "sit-old"]);
    expect((await listSituations(d1(db), "tenant-a", { status: "open" })).map((s) => s.id)).toEqual(["sit-new", "sit-old"]);
  });

  it("links evidence ids without duplicating them and respects tenant on the link", async () => {
    const db = new FakeD1();
    await upsertSituation(d1(db), newSituation(alert(), "tenant-a", "r", T0, "sit-1"));
    const linked = await linkToSituation(d1(db), "sit-1", "tenant-a", "workflow_result_ids", ["wf-1", "wf-2"]);
    expect(linked?.workflow_result_ids).toEqual(["wf-1", "wf-2"]);
    const again = await linkToSituation(d1(db), "sit-1", "tenant-a", "workflow_result_ids", ["wf-2", "wf-3"]);
    expect(again?.workflow_result_ids).toEqual(["wf-1", "wf-2", "wf-3"]);
    expect(await linkToSituation(d1(db), "sit-1", "tenant-b", "workflow_result_ids", ["wf-9"])).toBeNull();
    expect((await getSituation(d1(db), "sit-1", "tenant-a"))?.workflow_result_ids).toEqual(["wf-1", "wf-2", "wf-3"]);
  });

  it("moves status only along the legal transitions", async () => {
    const db = new FakeD1();
    await upsertSituation(d1(db), newSituation(alert(), "tenant-a", "r", T0, "sit-1"));
    expect((await setSituationStatus(d1(db), "sit-1", "tenant-a", "acknowledged")).ok).toBe(true);
    expect((await setSituationStatus(d1(db), "sit-1", "tenant-a", "closed")).ok).toBe(true);
    const illegal = await setSituationStatus(d1(db), "sit-1", "tenant-a", "acknowledged");
    expect(illegal).toMatchObject({ ok: false, reason: "illegal_transition" });
    expect(await setSituationStatus(d1(db), "sit-1", "tenant-b", "open")).toEqual({ ok: false, reason: "not_found" });
    expect((await getSituation(d1(db), "sit-1", "tenant-a"))?.status).toBe("closed");
  });

  it("hydrates linked evidence by id with tenant scoping", async () => {
    const db = new FakeD1();
    await upsertDashboardEvent(d1(db), alert({ event_id: "evt-a" }), "tenant-a");
    await upsertDashboardEvent(d1(db), alert({ event_id: "evt-b" }), "tenant-b");
    await upsertWorkflowResult(d1(db), { id: "wf-a", workflow_name: "w", source_event_id: null, status: "completed", started_at: T0.toISOString(), completed_at: null, decisions: [], actions_taken: [], errors: [], ticket_id: null, dashboard_event_id: null }, "tenant-a");
    await upsertIndicator(d1(db), { id: "ioc-shared", value: "1.2.3.4", indicator_type: "ip-dst", threat_level: "high", confidence: 0.9, source: "urlhaus", feed_source: null, region: null, first_seen: null, last_seen: null, ingested_at: null });
    await upsertIndicator(d1(db), { id: "ioc-b", value: "5.6.7.8", indicator_type: "ip-dst", threat_level: "high", confidence: 0.9, source: "manual", feed_source: null, region: null, first_seen: null, last_seen: null, ingested_at: null }, "tenant-b");

    expect((await listDashboardEventsByIds(d1(db), ["evt-a", "evt-b"], "tenant-a")).map((e) => e.event_id)).toEqual(["evt-a"]);
    expect((await listDashboardEventsByIds(d1(db), ["evt-a", "evt-b"], null)).map((e) => e.event_id).sort()).toEqual(["evt-a", "evt-b"]);
    expect((await listWorkflowResultsByIds(d1(db), ["wf-a"], "tenant-b"))).toEqual([]);
    expect((await listWorkflowResultsByIds(d1(db), ["wf-a"], "tenant-a")).map((w) => w.id)).toEqual(["wf-a"]);
    expect((await listIndicatorsByIds(d1(db), ["ioc-shared", "ioc-b"], "tenant-a")).map((i) => i.id)).toEqual(["ioc-shared"]);
    expect(await listDashboardEventsByIds(d1(db), [], "tenant-a")).toEqual([]);
  });

  it("reports the relief metrics from stored facts", async () => {
    const db = new FakeD1();
    const events = [
      alert({ event_id: "e1" }),
      alert({ event_id: "e2", timestamp: "2026-09-15T10:01:00.000Z" }),
      alert({ event_id: "e3", timestamp: "2026-09-15T10:02:00.000Z", title: "Inbox rule", source_systems: ["defender"] }),
      alert({ event_id: "e4", title: "Malware on host", linked_records: { host: "SRV-1" } }),
    ];
    for (const e of events) {
      await upsertDashboardEvent(d1(db), e, "tenant-a");
      await correlateDashboardEvent(d1(db), e, "tenant-a", { windowHours: 24, now: T0 });
    }
    const [sit] = await listSituations(d1(db), "tenant-a", { status: "open" });
    await linkToSituation(d1(db), sit.id, "tenant-a", "decision_audit_ids", ["aud-1"]);
    const metrics = await getReliefMetrics(d1(db), "tenant-a");
    expect(metrics).toEqual({
      raw_alerts: 4,
      situations: 2,
      situations_open: 2,
      situations_acknowledged: 0,
      situations_closed: 0,
      alerts_grouped: 2,
      duplicates_suppressed: 1,
      queue_reduction: 0.5,
      situations_with_council_review: 0,
      situations_with_policy_decision: 1,
      situations_with_workflow_run: 0,
    });
    expect((await getReliefMetrics(d1(db), "tenant-b")).raw_alerts).toBe(0);
  });
});
