import { describe, expect, it } from "vitest";
import { app } from "../src/index";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../shared/auth";
import type { Env } from "../src/env";
import type { DeliberationRecord } from "../../council-api/src/council";

/**
 * HTTP-level coverage for the operational-situation surface: ingest routes alerts into
 * situations, the queue is tenant-scoped, the context packet is bounded, and the two bridge
 * routes reach secops-api with the situation id as the correlation id.
 */

const TENANT_A_KEY = "tenant-a-key";
const TENANT_B_KEY = "tenant-b-key";
const A = { "content-type": "application/json", "X-Api-Key": TENANT_A_KEY };
const B = { "content-type": "application/json", "X-Api-Key": TENANT_B_KEY };
const INGEST = { "content-type": "application/json", "x-api-key": "secret-torq" };

async function seedAuthDb(): Promise<D1Database> {
  const db = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(db, { tenant_id: "tenant-a", key_hash: await hashApiKey(TENANT_A_KEY), label: "a", roles: ["customer"] });
  await createApiKey(db, { tenant_id: "tenant-b", key_hash: await hashApiKey(TENANT_B_KEY), label: "b", roles: ["customer"] });
  return db;
}

async function env(db: FakeD1, overrides: Partial<Env> = {}): Promise<Env> {
  return {
    SOC_MONITOR_DB: db as unknown as D1Database,
    TORQ_INGEST_API_KEY: "secret-torq",
    MISP_INGEST_API_KEY: "secret-misp",
    AUTH_DB: await seedAuthDb(),
    JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long",
    ...overrides,
  } as Env;
}

/**
 * Fixture timestamps are anchored to *now*, not to a fixed calendar date.
 *
 * Correlation only groups situations whose `last_seen` falls inside
 * DEFAULT_CORRELATION_WINDOW_HOURS of the current time, and the ingest route measures that against
 * the real clock -- `CorrelationOptions.now` is injectable for unit tests, but nothing plumbs it
 * through an HTTP request. Hardcoded dates therefore stop grouping the moment they age past the
 * window: this suite passed on the day it was written and started failing ~24h later, with every
 * alert opening its own situation instead of collapsing into one. The assertions never referenced
 * the literal dates, so the failure looked like a correlation bug rather than a stale fixture.
 *
 * Anchoring to now keeps these tests exercising the branch they mean to -- alerts that arrived
 * recently. One hour back, so the whole ordered series stays in the past while sitting comfortably
 * inside the window.
 */
const BASE_MS = Date.now() - 60 * 60 * 1000;
const at = (minutes = 0) => new Date(BASE_MS + minutes * 60_000).toISOString();

function alert(overrides: Record<string, unknown> = {}) {
  return {
    event_id: "evt-1",
    tenant_id: "tenant-a",
    timestamp: at(0),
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

async function ingest(e: Env, payload: Record<string, unknown>) {
  const res = await app.request("/ingest/torq/dashboard-event", { method: "POST", headers: INGEST, body: JSON.stringify(payload) }, e);
  expect(res.status).toBe(200);
  return (await res.json()) as { situation_id: string; correlation: string; grouping_reason: string };
}

/** A minimal secops-api stand-in that records what it was asked and answers like the real thing. */
function fakeSecOpsApi(reply: (path: string, body: Record<string, unknown>) => { status?: number; body: unknown }) {
  const calls: Array<{ path: string; headers: Record<string, string>; body: Record<string, unknown> }> = [];
  const binding = {
    async fetch(request: Request): Promise<Response> {
      const body = (await request.json()) as Record<string, unknown>;
      const headers: Record<string, string> = {};
      request.headers.forEach((v, k) => (headers[k] = v));
      const path = new URL(request.url).pathname;
      calls.push({ path, headers, body });
      const r = reply(path, body);
      return new Response(JSON.stringify(r.body), { status: r.status ?? 200, headers: { "content-type": "application/json" } });
    },
  };
  return { binding, calls };
}

function councilResponse(final_answer = "mock synthesis"): DeliberationRecord {
  return {
    session_id: "session-test",
    query: "triage",
    members: [],
    chairman_id: "chairman",
    responses: [],
    rankings: [],
    synthesis: { chairman_id: "chairman", final_answer, rationale: "because" },
    consensus_score: 0.9,
    verifications: [],
    verification_score: 0.8,
    gate_decision: null,
    halted: false,
    created_at: "2026-01-01T00:00:00.000Z",
  };
}

describe("alert ingest routes into situations", () => {
  it("opens a situation, then groups a duplicate and a related alert into it", async () => {
    const e = await env(new FakeD1());
    const first = await ingest(e, alert());
    expect(first.correlation).toBe("new");
    expect(first.situation_id).toMatch(/^sit-/);

    const dup = await ingest(e, alert({ event_id: "evt-2", timestamp: at(1) }));
    expect(dup).toMatchObject({ situation_id: first.situation_id, correlation: "duplicate" });

    const related = await ingest(e, alert({ event_id: "evt-3", title: "Inbox rule created", source_systems: ["defender"], linked_records: { AccountUpn: "alice@example.com" } }));
    expect(related).toMatchObject({ situation_id: first.situation_id, correlation: "related" });
    expect(related.grouping_reason).toContain("user 'alice@example.com'");

    const list = await app.request("/situations", { headers: A }, e);
    const rows = (await list.json()) as Array<Record<string, unknown>>;
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ id: first.situation_id, alert_ids: ["evt-1", "evt-2", "evt-3"], duplicate_alert_ids: ["evt-2"], tenant_id: "tenant-a" });
  });

  it("keeps situations inside their tenant", async () => {
    const e = await env(new FakeD1());
    const { situation_id } = await ingest(e, alert());
    expect((await (await app.request("/situations", { headers: B }, e)).json())).toEqual([]);
    expect((await app.request(`/situations/${situation_id}`, { headers: B }, e)).status).toBe(404);
    expect((await app.request(`/situations/${situation_id}`, { headers: A }, e)).status).toBe(200);
  });

  it("rejects an unknown status filter", async () => {
    const e = await env(new FakeD1());
    expect((await app.request("/situations?status=weird", { headers: A }, e)).status).toBe(400);
  });

  it("requires authentication", async () => {
    const e = await env(new FakeD1());
    expect((await app.request("/situations", {}, e)).status).toBe(401);
  });
});

describe("GET /situations/:id and its context packet", () => {
  it("hydrates evidence and builds a bounded packet with provenance ids", async () => {
    const e = await env(new FakeD1());
    const { situation_id } = await ingest(e, alert());
    for (let n = 2; n <= 14; n++) {
      await ingest(e, alert({ event_id: `evt-${n}`, timestamp: at(n), summary: "x".repeat(2000) }));
    }
    const detail = (await (await app.request(`/situations/${situation_id}`, { headers: A }, e)).json()) as Record<string, any>;
    expect(detail.evidence.alerts).toHaveLength(14);
    expect(detail.evidence.council_reviews).toEqual([]);

    const packet = (await (await app.request(`/situations/${situation_id}/context-packet`, { headers: A }, e)).json()) as Record<string, any>;
    expect(packet.packet_version).toBe("1.0");
    expect(packet.situation).toMatchObject({ id: situation_id, correlation_id: situation_id, alert_count: 14, duplicate_count: 13 });
    expect(packet.alerts).toHaveLength(10);
    expect(packet.alerts[0].id).toBe("evt-14"); // newest first
    expect(packet.alerts[1].summary.length).toBeLessThanOrEqual(600);
    expect(packet.truncated.alerts).toBe(4);
    expect(packet.source_ids.alerts).toHaveLength(10);
    expect(packet.bounds.max_alerts).toBe(10);
  });
});

describe("POST /situations/:id/status", () => {
  it("walks the lifecycle and refuses illegal moves", async () => {
    const e = await env(new FakeD1());
    const { situation_id } = await ingest(e, alert());
    const ack = await app.request(`/situations/${situation_id}/status`, { method: "POST", headers: A, body: JSON.stringify({ status: "acknowledged" }) }, e);
    expect(ack.status).toBe(200);
    expect(((await ack.json()) as { status: string }).status).toBe("acknowledged");
    const close = await app.request(`/situations/${situation_id}/status`, { method: "POST", headers: A, body: JSON.stringify({ status: "closed" }) }, e);
    expect(close.status).toBe(200);
    const illegal = await app.request(`/situations/${situation_id}/status`, { method: "POST", headers: A, body: JSON.stringify({ status: "acknowledged" }) }, e);
    expect(illegal.status).toBe(409);
    const bad = await app.request(`/situations/${situation_id}/status`, { method: "POST", headers: A, body: JSON.stringify({ status: "done" }) }, e);
    expect(bad.status).toBe(400);
    const otherTenant = await app.request(`/situations/${situation_id}/status`, { method: "POST", headers: B, body: JSON.stringify({ status: "open" }) }, e);
    expect(otherTenant.status).toBe(404);
  });

  it("a closed situation no longer absorbs alerts; the next one opens fresh", async () => {
    const e = await env(new FakeD1());
    const { situation_id } = await ingest(e, alert());
    await app.request(`/situations/${situation_id}/status`, { method: "POST", headers: A, body: JSON.stringify({ status: "closed" }) }, e);
    const next = await ingest(e, alert({ event_id: "evt-2" }));
    expect(next.correlation).toBe("new");
    expect(next.situation_id).not.toBe(situation_id);
  });
});

describe("POST /situations/:id/council-review", () => {
  it("sends the packet-built query, records the review as a situation subject with provenance, and links it", async () => {
    let sent: Record<string, unknown> | null = null;
    const COUNCIL_API = {
      async fetch(request: Request): Promise<Response> {
        sent = (await request.json()) as Record<string, unknown>;
        return Response.json(councilResponse("Likely account compromise."));
      },
    };
    const e = await env(new FakeD1(), { COUNCIL_API });
    const { situation_id } = await ingest(e, alert());
    const res = await app.request(`/situations/${situation_id}/council-review`, { method: "POST", headers: A, body: "{}" }, e);
    expect(res.status).toBe(200);
    const review = (await res.json()) as Record<string, any>;
    expect(review.subject_kind).toBe("situation");
    expect(review.indicator_id).toBe(situation_id);
    expect(review.synthesis).toBe("Likely account compromise.");
    expect(review.raw.context_packet.source_ids.alerts).toEqual(["evt-1"]);
    expect(String(sent!.query)).toContain("Impossible travel for user");
    expect(String(sent!.query)).toContain("user alice@example.com");

    const detail = (await (await app.request(`/situations/${situation_id}`, { headers: A }, e)).json()) as Record<string, any>;
    expect(detail.council_review_ids).toEqual([review.id]);
    expect(detail.evidence.council_reviews).toHaveLength(1);

    // Second call inside the TTL returns the cached review instead of spending again.
    const again = (await (await app.request(`/situations/${situation_id}/council-review`, { method: "POST", headers: A, body: "{}" }, e)).json()) as Record<string, any>;
    expect(again.cached).toBe(true);
    expect(again.id).toBe(review.id);
  });

  /**
   * The cache must survive the review's own side effects. Writing a review links it to the
   * situation, and that link bumps `updated_at` a beat after the review row is written -- so a
   * staleness check against `updated_at` made every review invalidate itself, and the deliberation
   * (the one call here that spends model tokens) re-ran on every duplicate request. It presented as
   * an intermittently failing assertion rather than as the cost bug it was, because whether the two
   * writes landed in the same millisecond decided the outcome.
   *
   * Asserted twice over so the fix cannot regress into "the cache never invalidates": a repeat call
   * is cached, and a genuinely newer alert still busts it.
   */
  it("keeps the cached review when only updated_at moves, but invalidates on a newer alert", async () => {
    let deliberations = 0;
    const COUNCIL_API = {
      async fetch(): Promise<Response> {
        deliberations += 1;
        return Response.json(councilResponse("Likely account compromise."));
      },
    };
    const e = await env(new FakeD1(), { COUNCIL_API });
    const { situation_id } = await ingest(e, alert());

    const first = (await (await app.request(`/situations/${situation_id}/council-review`, { method: "POST", headers: A, body: "{}" }, e)).json()) as Record<string, any>;
    expect(first.cached).toBe(false);
    expect(deliberations).toBe(1);

    // Acknowledging the situation is the deterministic version of the same hazard. It is a separate
    // request, so it moves `updated_at` strictly past the review's `created_at` -- where the review's
    // own link write only did so when the two happened to straddle a millisecond, which is why the
    // bug read as flaky. It leaves `last_seen` untouched, because no new alert arrived.
    //
    // So the cache must hold: an analyst acknowledging a situation has not changed the evidence and
    // must not cost another deliberation.
    const ack = await app.request(`/situations/${situation_id}/status`, { method: "POST", headers: A, body: JSON.stringify({ status: "acknowledged" }) }, e);
    expect(ack.status).toBe(200);

    const repeat = (await (await app.request(`/situations/${situation_id}/council-review`, { method: "POST", headers: A, body: "{}" }, e)).json()) as Record<string, any>;
    expect(repeat.cached).toBe(true);
    expect(repeat.id).toBe(first.id);
    expect(deliberations).toBe(1);

    // A new alert on the same situation is the condition the staleness check exists for: the
    // verdict no longer describes the evidence, so it must be recomputed. Timestamped after the
    // review so last_seen genuinely advances past it.
    await ingest(e, alert({ event_id: "evt-late", timestamp: at(61) }));
    const afterAlert = (await (await app.request(`/situations/${situation_id}/council-review`, { method: "POST", headers: A, body: "{}" }, e)).json()) as Record<string, any>;
    expect(afterAlert.cached).toBe(false);
    expect(deliberations).toBe(2);
  });

  it("reports 501 when council-api is not configured", async () => {
    const e = await env(new FakeD1());
    const { situation_id } = await ingest(e, alert());
    expect((await app.request(`/situations/${situation_id}/council-review`, { method: "POST", headers: A, body: "{}" }, e)).status).toBe(501);
  });
});

describe("situation -> secops-api bridge", () => {
  it("POST /decide forwards the caller's credentials and the situation id as x-correlation-id, then links the audit id", async () => {
    const api = fakeSecOpsApi((path, body) => ({
      body: { policy_id: body.policy_ref, policy_version: "2.1", result: "deny", reason: "triage.decision missing", audit_id: "aud-123", correlation_id: (body.context as any).correlation_id },
    }));
    const e = await env(new FakeD1(), { SECOPS_API: api.binding });
    const { situation_id } = await ingest(e, alert());
    const res = await app.request(`/situations/${situation_id}/decide`, { method: "POST", headers: A, body: JSON.stringify({ policy_ref: "governance.identity.auto_isolate_v2" }) }, e);
    expect(res.status).toBe(200);
    const out = (await res.json()) as Record<string, any>;
    expect(out.decision.audit_id).toBe("aud-123");
    expect(out.situation.decision_audit_ids).toEqual(["aud-123"]);
    // No triage was supplied and no Council review exists, so the context has no triage block --
    // a policy that needs one fails closed over there rather than being fed an invented decision.
    expect(out.context.triage).toBeUndefined();
    expect(out.context.situation).toMatchObject({ id: situation_id, severity: "high", alert_count: 1 });

    expect(api.calls).toHaveLength(1);
    expect(api.calls[0].path).toBe("/decisions");
    expect(api.calls[0].headers["x-correlation-id"]).toBe(situation_id);
    expect(api.calls[0].headers["x-api-key"]).toBe(TENANT_A_KEY);
    expect(api.calls[0].body.policy_ref).toBe("governance.identity.auto_isolate_v2");
  });

  it("POST /decide carries an explicit analyst triage into the policy context", async () => {
    const api = fakeSecOpsApi(() => ({ body: { result: "allow", audit_id: "aud-2" } }));
    const e = await env(new FakeD1(), { SECOPS_API: api.binding });
    const { situation_id } = await ingest(e, alert());
    await app.request(
      `/situations/${situation_id}/decide`,
      { method: "POST", headers: A, body: JSON.stringify({ policy_ref: "governance.identity.auto_isolate_v2", triage: { decision: "compromise", confidence: 0.9, rationale: "token replay confirmed" } }) },
      e
    );
    expect((api.calls[0].body.context as any).triage).toEqual({ decision: "compromise", confidence: 0.9, rationale: "token replay confirmed", source: "analyst" });
  });

  it("POST /decide passes a secops-api 4xx through and links nothing", async () => {
    const api = fakeSecOpsApi(() => ({ status: 404, body: { detail: "no policy 'nope'" } }));
    const e = await env(new FakeD1(), { SECOPS_API: api.binding });
    const { situation_id } = await ingest(e, alert());
    const res = await app.request(`/situations/${situation_id}/decide`, { method: "POST", headers: A, body: JSON.stringify({ policy_ref: "nope" }) }, e);
    expect(res.status).toBe(404);
    expect(((await res.json()) as { detail: string }).detail).toBe("no policy 'nope'");
    const detail = (await (await app.request(`/situations/${situation_id}`, { headers: A }, e)).json()) as Record<string, any>;
    expect(detail.decision_audit_ids).toEqual([]);
  });

  it("POST /decide requires policy_ref and 501s without a secops-api binding", async () => {
    const e = await env(new FakeD1());
    const { situation_id } = await ingest(e, alert());
    expect((await app.request(`/situations/${situation_id}/decide`, { method: "POST", headers: A, body: "{}" }, e)).status).toBe(400);
    expect((await app.request(`/situations/${situation_id}/decide`, { method: "POST", headers: A, body: JSON.stringify({ policy_ref: "x" }) }, e)).status).toBe(501);
  });

  it("POST /run triggers the workflow from the situation, and the result pushed back links itself", async () => {
    const api = fakeSecOpsApi(() => ({ body: { workflow_id: "wf-001", engine_origin: "secops", halted: false, nodes: {} } }));
    const e = await env(new FakeD1(), { SECOPS_API: api.binding });
    const { situation_id } = await ingest(e, alert({ linked_records: { user_principal_name: "alice@example.com", host: "LAPTOP-01" } }));
    const res = await app.request(`/situations/${situation_id}/run`, { method: "POST", headers: A, body: JSON.stringify({ workflow_id: "wf-001", trigger: { token_id: "tok-9" } }) }, e);
    expect(res.status).toBe(200);
    const out = (await res.json()) as Record<string, any>;
    expect(out.run.workflow_id).toBe("wf-001");
    expect(out.trigger_event).toMatchObject({ id: situation_id, correlation_id: situation_id, user_id: "alice@example.com", host: "laptop-01", token_id: "tok-9", alert_type: "threat", source: "sentinel" });
    expect(api.calls[0].path).toBe("/runs");
    expect(api.calls[0].headers["x-correlation-id"]).toBe(situation_id);
    expect((api.calls[0].body.trigger_event as any).situation_id).toBe(situation_id);

    // What secops-api's soc-monitor-bridge would push back after the run.
    const pushed = await app.request(
      "/ingest/torq/workflow-result",
      {
        method: "POST",
        headers: INGEST,
        body: JSON.stringify({
          id: "wfr-1",
          tenant_id: "tenant-a",
          correlation_id: situation_id,
          workflow_name: "Suspicious OIDC token reuse → isolate + notify",
          source_event_id: situation_id,
          status: "completed",
          started_at: "2026-09-15T10:05:00.000Z",
          completed_at: "2026-09-15T10:05:02.000Z",
          decisions: [{ node_id: "policy_check", type: "gate", result: "allow" }],
          actions_taken: [{ node_id: "isolate_action", status: "executed" }],
          errors: [],
          ticket_id: null,
          dashboard_event_id: null,
        }),
      },
      e
    );
    expect(((await pushed.json()) as { situation_id: string }).situation_id).toBe(situation_id);
    const detail = (await (await app.request(`/situations/${situation_id}`, { headers: A }, e)).json()) as Record<string, any>;
    expect(detail.workflow_result_ids).toEqual(["wfr-1"]);
    expect(detail.evidence.workflow_results[0].workflow_name).toContain("OIDC");
  });

  it("a pushed result whose correlation id belongs to another tenant's situation does not link", async () => {
    const e = await env(new FakeD1());
    const { situation_id } = await ingest(e, alert());
    const pushed = await app.request(
      "/ingest/torq/workflow-result",
      { method: "POST", headers: INGEST, body: JSON.stringify({ id: "wfr-x", tenant_id: "tenant-b", correlation_id: situation_id, workflow_name: "w", source_event_id: null, status: "completed", started_at: "2026-09-15T10:05:00.000Z", completed_at: null, decisions: [], actions_taken: [], errors: [], ticket_id: null, dashboard_event_id: null }) },
      e
    );
    expect(((await pushed.json()) as { situation_id: string | null }).situation_id).toBeNull();
  });
});

describe("GET /metrics/relief", () => {
  it("reports queue reduction for the caller's tenant only", async () => {
    const e = await env(new FakeD1());
    await ingest(e, alert());
    await ingest(e, alert({ event_id: "evt-2", timestamp: at(1) }));
    await ingest(e, alert({ event_id: "evt-3", title: "Other thing", linked_records: { host: "SRV-2" } }));
    await ingest(e, alert({ event_id: "evt-b", tenant_id: "tenant-b", customer_id: "customer-b" }));
    const metrics = (await (await app.request("/metrics/relief", { headers: A }, e)).json()) as Record<string, number>;
    expect(metrics).toMatchObject({ raw_alerts: 3, situations: 2, alerts_grouped: 1, duplicates_suppressed: 1, queue_reduction: 0.333 });
    const other = (await (await app.request("/metrics/relief", { headers: B }, e)).json()) as Record<string, number>;
    expect(other).toMatchObject({ raw_alerts: 1, situations: 1 });
  });
});

describe("Ask Bashir and the Bashir hand-offs", () => {
  it("answers through Workers AI with tenant history and proposes a gated action", async () => {
    const calls: Array<{ model: string; input: { messages: Array<{ content: string }> } }> = [];
    const AI = { async run(model: string, input: { messages: Array<{ content: string }> }) {
      calls.push({ model, input });
      return { response: "Same pattern as last week's confirmed token theft. Revoke the session." };
    } } as unknown as Env["AI"];
    const council = fakeSecOpsApi(() => ({ body: councilResponse() }));
    const e = await env(new FakeD1(), { AI, COUNCIL_API: council.binding });
    // An earlier situation on the same user, closed and labelled by an analyst.
    const earlier = await ingest(e, alert({ event_id: "evt-old", title: "Token replay for alice" }));
    await app.request(`/situations/${earlier.situation_id}/status`, { method: "POST", headers: A, body: JSON.stringify({ status: "closed" }) }, e);
    await app.request(`/situations/${earlier.situation_id}/verdict`, { method: "POST", headers: A, body: JSON.stringify({ verdict: "true_positive" }) }, e);
    const { situation_id } = await ingest(e, alert({ event_id: "evt-new", timestamp: at(30) }));
    expect(situation_id).not.toBe(earlier.situation_id);

    const res = await app.request(`/situations/${situation_id}/ask`, { method: "POST", headers: A, body: JSON.stringify({ question: "Have we seen this before?", api_keys: { anthropic: "canary-key" } }) }, e);
    expect(res.status).toBe(200);
    const out = (await res.json()) as Record<string, any>;
    expect(out.answer).toContain("Revoke the session");
    expect(out.used.precedents).toContain(earlier.situation_id);
    expect(out.proposal).toMatchObject({ policy_ref: "governance.identity.auto_isolate_v2" });
    expect(out.guardrail).toMatch(/never acts/);
    expect(calls).toHaveLength(1);
    expect(calls[0].model).toBe("@cf/meta/llama-3.3-70b-instruct-fp8-fast");
    expect(out).toMatchObject({ provider: "workers_ai", model: calls[0].model, consensus_score: null });
    expect(council.calls).toHaveLength(0);
    expect(JSON.stringify(calls)).not.toContain("canary-key");
    const q = calls[0].input.messages[1].content;
    expect(q).toContain("The analyst asks: Have we seen this before?");
    expect(q).toContain("analyst verdict true positive");

    const detail = (await (await app.request(`/situations/${situation_id}`, { headers: A }, e)).json()) as Record<string, any>;
    expect(detail.council_review_ids).toEqual([]);
    expect(await (await app.request("/council-reviews", { headers: A }, e)).json()).toEqual([]);
    expect(detail.evidence.council_reviews[0]).toMatchObject({
      subject_kind: "bashir", session_id: null, raw: { provider: "workers_ai", model: calls[0].model },
    });
  });

  it("keeps questions on Cloudflare when the binding is missing or unavailable", async () => {
    const council = fakeSecOpsApi(() => ({ body: councilResponse() }));
    const e = await env(new FakeD1(), { COUNCIL_API: council.binding });
    const { situation_id } = await ingest(e, alert());
    const ask = () => app.request(`/situations/${situation_id}/ask`, {
      method: "POST", headers: A, body: JSON.stringify({ question: "Which evidence supports this?" }),
    }, e);
    expect((await ask()).status).toBe(501);
    e.AI = { async run() { throw new Error("offline"); } } as unknown as Env["AI"];
    expect((await ask()).status).toBe(502);
    expect(council.calls).toHaveLength(0);
  });

  it("rejects an empty question without spending a deliberation", async () => {
    let calls = 0;
    const COUNCIL_API = { async fetch(): Promise<Response> { calls++; return Response.json(councilResponse()); } };
    const e = await env(new FakeD1(), { COUNCIL_API });
    const { situation_id } = await ingest(e, alert());
    const res = await app.request(`/situations/${situation_id}/ask`, { method: "POST", headers: A, body: JSON.stringify({ question: "  " }) }, e);
    expect(res.status).toBe(400);
    expect(calls).toBe(0);
  });

  it("puts Bashir's lean into the policy context as bashir.*", async () => {
    const api = fakeSecOpsApi((_path, body) => ({ body: { policy_id: body.policy_ref, result: "deny", reason: "x", audit_id: "aud-9" } }));
    const e = await env(new FakeD1(), { SECOPS_API: api.binding });
    const { situation_id } = await ingest(e, alert());
    await app.request(`/situations/${situation_id}/decide`, { method: "POST", headers: A, body: JSON.stringify({ policy_ref: "governance.triage.close_false_positive_v1" }) }, e);
    const ctx = api.calls[0].body.context as Record<string, any>;
    expect(ctx.bashir).toMatchObject({ lean: null, labelled: 0 });
  });
});
