import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { app } from "../src/index";
import { claimLabItems, createLabRun, resetSchemaCacheForTests } from "../src/store";
import { buildTimeline, dueItems, LAB_AGENTS, LAB_SCENARIOS, LAB_SOURCE, type LabRun } from "../src/lab";
import { sqliteD1 } from "./sqlite-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../../../services/shared/auth";
import type { Env } from "../src/env";

const A = { "content-type": "application/json", "X-Api-Key": "tenant-a-key" };
const B = { "content-type": "application/json", "X-Api-Key": "tenant-b-key" };
const T0 = new Date("2026-10-09T12:00:00Z");

async function env(): Promise<Env> {
  const auth = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(auth, { tenant_id: "tenant-a", key_hash: await hashApiKey("tenant-a-key"), label: "a", roles: ["customer"] });
  await createApiKey(auth, { tenant_id: "tenant-b", key_hash: await hashApiKey("tenant-b-key"), label: "b", roles: ["customer"] });
  return { SOC_MONITOR_DB: sqliteD1(), AUTH_DB: auth, JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long", TORQ_INGEST_API_KEY: "k", MISP_INGEST_API_KEY: "k" } as unknown as Env;
}

const run = (over: Partial<LabRun> = {}): LabRun => ({
  id: "r1", tenant_id: "t", scenario: "cloud-key-leak", speed: 1, noise: false, started_at: T0.toISOString(),
  emitted: 0, total: 0, status: "running", intel: { c2Ip: null, c2Domain: null, phishUrl: null }, ...over,
});

const at = (s: number) => new Date(T0.getTime() + s * 1000);

describe("lab timelines", () => {
  it("mark every alert as lab, fictional and mapped to a technique", () => {
    for (const s of LAB_SCENARIOS) {
      const events = buildTimeline(run({ scenario: s.id, noise: true })).flatMap((i) => i.events);
      expect(events.length).toBeGreaterThan(3);
      for (const e of events) {
        expect(e.event_id.startsWith("lab-t-r1-")).toBe(true);
        expect(e.source_systems).toContain(LAB_SOURCE);
        expect(e.customer_id).toBe("lab");
        expect(e.summary.startsWith("Lab: ")).toBe(true);
        const user = e.linked_records.user;
        if (typeof user === "string" && user.includes("@")) expect(user.endsWith("@northwind.example")).toBe(true);
      }
      // Every stage names a real agent in the roster.
      const ids = new Set(LAB_AGENTS.map((a) => a.id));
      expect(s.stages({ c2Ip: null, c2Domain: null, phishUrl: null }, T0).every((st) => ids.has(st.agent))).toBe(true);
    }
  });

  it("run cloud stages through the CloudTrail detector, so undetectable steps stay silent", () => {
    const items = buildTimeline(run()).filter((i) => i.stage !== null);
    const titles = items.map((i) => i.events.map((e) => e.title));
    expect(titles[0]).toEqual([]); // GetCallerIdentity
    expect(titles[1]).toEqual([]); // ListBuckets
    expect(titles.slice(2).flat()).toEqual([
      "Access denied on ListUsers",
      "IAM user created",
      "Access key created for another IAM user",
      "Administrator policy attached",
      "Bulk download from an S3 bucket",
      "S3 bucket policy opened to everyone",
      "CloudTrail logging stopped",
    ]);
  });

  it("compress time by the speed and are deterministic per run", () => {
    const slow = buildTimeline(run());
    const fast = buildTimeline(run({ speed: 5 }));
    expect(fast[fast.length - 1].at.getTime() - T0.getTime()).toBe((slow[slow.length - 1].at.getTime() - T0.getTime()) / 5);
    expect(JSON.stringify(buildTimeline(run({ noise: true })))).toBe(JSON.stringify(buildTimeline(run({ noise: true }))));
  });

  it("release only what is due", () => {
    const r = run();
    expect(dueItems(r, at(0)).map((i) => i.stage)).toEqual([0]);
    expect(dueItems(r, at(45)).map((i) => i.stage)).toEqual([0, 1, 2]);
    expect(dueItems({ ...r, emitted: 2 }, at(45)).map((i) => i.stage)).toEqual([2]);
  });
});

describe("lab over HTTP", () => {
  beforeEach(() => {
    resetSchemaCacheForTests();
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(T0);
  });
  afterEach(() => vi.useRealTimers());

  it("plays a scenario into one situation and scores the analyst's verdict", async () => {
    const e = await env();
    const start = await app.request("/lab/runs", { method: "POST", headers: A, body: JSON.stringify({ scenario: "ransomware-precursor", speed: 20, noise: false }) }, e);
    expect(start.status).toBe(201);

    // The first stage is due immediately.
    let lab = (await (await app.request("/lab", { headers: A }, e)).json()) as any;
    expect(lab.runs[0].stages[0].state).toBe("detected");
    expect(lab.runs[0].stages[1].state).toBe("pending");
    expect(lab.agents.find((a: any) => a.id === "mail").alerts).toBe(1);

    // A second scenario run of the same kind is refused while it plays.
    expect((await app.request("/lab/runs", { method: "POST", headers: A, body: JSON.stringify({ scenario: "ransomware-precursor" }) }, e)).status).toBe(409);

    // 270s at 20x is 13.5s. The situations queue drives the lab too.
    vi.setSystemTime(at(20));
    const sits = (await (await app.request("/situations", { headers: A }, e)).json()) as any[];
    expect(sits).toHaveLength(1);
    expect(sits[0].alert_ids).toHaveLength(7);

    lab = (await (await app.request("/lab", { headers: A }, e)).json()) as any;
    const r = lab.runs[0];
    expect(r.status).toBe("completed");
    expect(r.score).toMatchObject({ stages_total: 8, detected: 7, missed: 1, situations: 1, verdicts: [] });
    expect(r.stages.find((s: any) => s.state === "missed")).toMatchObject({ technique: { id: "T1135" }, gap: expect.stringContaining("normal admin activity") });

    vi.setSystemTime(at(80));
    await app.request(`/situations/${sits[0].id}/verdict`, { method: "POST", headers: A, body: JSON.stringify({ verdict: "true_positive" }) }, e);
    lab = (await (await app.request("/lab", { headers: A }, e)).json()) as any;
    expect(lab.runs[0].score.verdicts).toEqual([expect.objectContaining({ verdict: "true_positive", correct: true })]);
    expect(lab.runs[0].score.time_to_verdict_seconds).toBe(80);

    // Another tenant sees none of it.
    const other = (await (await app.request("/lab", { headers: B }, e)).json()) as any;
    expect(other.runs).toEqual([]);
    expect((await (await app.request("/situations", { headers: B }, e)).json()) as any[]).toEqual([]);

    // Clearing removes runs, situations and verdicts.
    expect(await (await app.request("/lab", { method: "DELETE", headers: A }, e)).json()).toEqual({ runs: 1, situations: 1 });
    expect((await (await app.request("/situations", { headers: A }, e)).json()) as any[]).toEqual([]);
  });

  it("stops a run where it is", async () => {
    const e = await env();
    const { id } = (await (await app.request("/lab/runs", { method: "POST", headers: A, body: JSON.stringify({ scenario: "mfa-fatigue-bec", speed: 1 }) }, e)).json()) as any;
    expect((await app.request(`/lab/runs/${id}/stop`, { method: "POST", headers: A }, e)).status).toBe(200);
    vi.setSystemTime(at(600));
    const lab = (await (await app.request("/lab", { headers: A }, e)).json()) as any;
    expect(lab.runs[0].status).toBe("stopped");
    expect(lab.runs[0].score.stages_happened).toBe(1);
    expect((await app.request(`/lab/runs/${id}/stop`, { method: "POST", headers: B }, e)).status).toBe(404);
  });

  it("rejects an unknown scenario", async () => {
    const e = await env();
    expect((await app.request("/lab/runs", { method: "POST", headers: A, body: JSON.stringify({ scenario: "nope" }) }, e)).status).toBe(400);
  });

  it("lets only one of two concurrent ticks claim the same items", async () => {
    const e = await env();
    const db = e.SOC_MONITOR_DB;
    await createLabRun(db, run({ tenant_id: "tenant-a" }));
    const [x, y] = await Promise.all([claimLabItems(db, "r1", "tenant-a", 0, 3, "running", T0), claimLabItems(db, "r1", "tenant-a", 0, 3, "running", T0)]);
    expect([x, y].sort()).toEqual([false, true]);
  });

  it("turns posted CloudTrail into situations", async () => {
    const e = await env();
    const base = { eventTime: T0.toISOString(), sourceIPAddress: "203.0.113.77", userIdentity: { type: "IAMUser", userName: "ci-deploy" } };
    const res = await app.request("/ingest/cloudtrail?lab=1", {
      method: "POST",
      headers: A,
      body: JSON.stringify({ Records: [
        { ...base, eventID: "e1", eventName: "CreateAccessKey", eventSource: "iam.amazonaws.com", requestParameters: { userName: "backup-svc" } },
        { ...base, eventID: "e2", eventName: "StopLogging", eventSource: "cloudtrail.amazonaws.com", requestParameters: { name: "t" } },
        { ...base, eventID: "e3", eventName: "ListBuckets", eventSource: "s3.amazonaws.com" },
      ] }),
    }, e);
    const out = (await res.json()) as any;
    expect(out).toMatchObject({ records: 3, detections: 2 });
    expect(out.alerts[0].situation_id).toBe(out.alerts[1].situation_id);
    const sits = (await (await app.request("/situations", { headers: A }, e)).json()) as any[];
    expect(sits[0].source_systems).toContain(LAB_SOURCE);
    expect((await app.request("/ingest/cloudtrail", { method: "POST", headers: A, body: "{}" }, e)).status).toBe(400);
    expect((await app.request("/ingest/cloudtrail", { method: "POST", headers: { "content-type": "application/json" }, body: "[]" }, e)).status).toBe(401);
  });
});
