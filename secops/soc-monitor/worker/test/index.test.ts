import { describe, expect, it, vi } from "vitest";
import { app, DEV_INGEST_KEY, MAX_GEO_BATCH } from "../src/index";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey, updateTenantSettings } from "../../../../services/shared/auth";
import type { Env } from "../src/env";
import type { DeliberationRecord } from "../../../../services/council-api/src/council";

/**
 * A council-api response in its *real* shape.
 *
 * The mocks here used to emit `{ id, synthesis: { answer } }` -- fields council-api has never
 * produced -- which made the consumer's matching misread invisible: the assertions passed while
 * production persisted NULL into every council_reviews.synthesis. Typing the literal as
 * DeliberationRecord is what stops that recurring; a rename in council-api now fails this file's
 * typecheck instead of being silently mocked around.
 */
function councilResponse(overrides: { session_id?: string; final_answer?: string; consensus_score?: number; verification_score?: number } = {}): DeliberationRecord {
  return {
    session_id: overrides.session_id ?? "session-test",
    query: "triage",
    members: [],
    chairman_id: "chairman",
    responses: [],
    rankings: [],
    synthesis: { chairman_id: "chairman", final_answer: overrides.final_answer ?? "mock synthesis", rationale: "because" },
    consensus_score: overrides.consensus_score ?? 0.9,
    verifications: [],
    verification_score: overrides.verification_score ?? 0.9,
    gate_decision: null,
    halted: false,
    created_at: "2026-01-01T00:00:00.000Z",
  };
}

const CUSTOMER_KEY = "tenant-a-key";
const AUTH = { "X-Api-Key": CUSTOMER_KEY };
const JSON_AUTH = { "content-type": "application/json", "X-Api-Key": CUSTOMER_KEY };

async function seedAuthDb(): Promise<D1Database> {
  const db = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(db, { tenant_id: "tenant-a", key_hash: await hashApiKey(CUSTOMER_KEY), label: "customer", roles: ["customer"] });
  return db;
}

/** A second tenant, for proving one tenant's manually-added indicators aren't visible to another. */
const OTHER_TENANT_KEY = "tenant-b-key";
async function seedOtherTenantAuthDb(): Promise<D1Database> {
  const db = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(db, { tenant_id: "tenant-b", key_hash: await hashApiKey(OTHER_TENANT_KEY), label: "other", roles: ["customer"] });
  return db;
}

const TEST_ENV = async (db: FakeD1, overrides: Partial<Env> = {}): Promise<Env> =>
  ({ SOC_MONITOR_DB: db as unknown as D1Database, TORQ_INGEST_API_KEY: "secret-torq", MISP_INGEST_API_KEY: "secret-misp", AUTH_DB: await seedAuthDb(), JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long", ...overrides }) as Env;

describe("GET /health", () => {
  it("reports ok", async () => {
    const res = await app.request("/health", { headers: AUTH }, await TEST_ENV(new FakeD1()));
    expect(await res.json()).toEqual({ status: "ok", service: "secops-portal" });
  });
});

describe("POST /ingest/torq/workflow-result", () => {
  const payload = {
    id: "wf-result-1",
    tenant_id: "tenant-a",
    workflow_name: "test",
    source_event_id: null,
    status: "completed",
    started_at: "2026-07-23T18:00:00.000Z",
    completed_at: null,
    decisions: [],
    actions_taken: [],
    errors: [],
    ticket_id: null,
    dashboard_event_id: null,
  };

  it("rejects a missing/wrong API key", async () => {
    const res = await app.request(
      "/ingest/torq/workflow-result",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify(payload) },
      await TEST_ENV(new FakeD1())
    );
    expect(res.status).toBe(401);
  });

  it("accepts with the correct key and shows up on the dashboard", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const res = await app.request(
      "/ingest/torq/workflow-result",
      { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-torq" }, body: JSON.stringify(payload) },
      env
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ accepted: true, message: "created", id: "wf-result-1", situation_id: null });

    const dashboard = await app.request("/dashboard/workflows", { headers: AUTH }, env);
    const results = await dashboard.json();
    expect(results).toHaveLength(1);
    expect(results[0].id).toBe("wf-result-1");
  });
});

describe("POST /ingest/torq/dashboard-event", () => {
  it("requires the API key and then appears on /dashboard/threats", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const event = {
      event_id: "evt-1",
      tenant_id: "tenant-a",
      timestamp: "2026-07-23T18:00:00.000Z",
      customer_id: "customer-a",
      category: "threat",
      title: "Test",
      severity: "high",
      confidence: 0.9,
      source_systems: ["sentinel"],
      status: "active",
      summary: "test",
      linked_records: {},
    };
    const unauthorized = await app.request(
      "/ingest/torq/dashboard-event",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify(event) },
      env
    );
    expect(unauthorized.status).toBe(401);

    await app.request(
      "/ingest/torq/dashboard-event",
      { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-torq" }, body: JSON.stringify(event) },
      env
    );
    const threats = await (await app.request("/dashboard/threats", { headers: AUTH }, env)).json();
    expect(threats).toHaveLength(1);
    expect(threats[0].event_id).toBe("evt-1");
  });
});

describe("POST /ingest/simulate and /ingest/misp/simulate", () => {
  it("need no auth and populate the dashboard/indicators", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    await app.request("/ingest/simulate", { method: "POST", headers: AUTH }, env);
    await app.request("/ingest/misp/simulate", { method: "POST", headers: AUTH }, env);

    const threats = await (await app.request("/dashboard/threats", { headers: AUTH }, env)).json();
    expect(threats).toHaveLength(1);
    const indicators = await (await app.request("/indicators", { headers: AUTH }, env)).json();
    expect(indicators).toHaveLength(2);
  });
});

/**
 * Route-level coverage for geolocation, which had none -- only geo.ts's unit layer was tested, so
 * the routes themselves (tenant scoping, batching, and Hono's declaration-order matching) were
 * unverified.
 */
describe("geolocation routes", () => {
  const GEO = { latitude: 51.5074, longitude: -0.1278, countryName: "United Kingdom", cityName: "London" };

  /** Bare IPs skip DNS entirely (see geo.test.ts), so only the provider is stubbed here. */
  function stubGeoProvider(): () => void {
    const original = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) =>
      String(input).includes("freeipapi.com")
        ? new Response(JSON.stringify(GEO), { status: 200, headers: { "content-type": "application/json" } })
        : new Response("not found", { status: 404 })) as unknown as typeof fetch;
    return () => { globalThis.fetch = original; };
  }

  function ipIndicator(id: string, value: string, threat_level = "high") {
    return { id, value, indicator_type: "ip-dst", threat_level, confidence: 0.8, source: "custom-feed", feed_source: null, region: null, first_seen: null, last_seen: null, ingested_at: null };
  }

  async function seed(env: Env, ...indicators: ReturnType<typeof ipIndicator>[]) {
    for (const indicator of indicators) {
      await app.request("/ingest/misp/indicator", { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-misp" }, body: JSON.stringify(indicator) }, env);
    }
  }

  // The trap this guards: Hono matches in declaration order, so if /indicators/:id is registered
  // first it swallows "geo" as an id and this 404s with "Indicator not found".
  it("routes /indicators/geo to the batch handler, not to /indicators/:id", async () => {
    const restore = stubGeoProvider();
    try {
      const env = await TEST_ENV(new FakeD1());
      const res = await app.request("/indicators/geo?ids=", { headers: AUTH }, env);
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ requested: 0, results: [] });
    } finally { restore(); }
  });

  it("resolves several indicators in one call, reporting hits and misses independently", async () => {
    const restore = stubGeoProvider();
    try {
      const db = new FakeD1();
      const env = await TEST_ENV(db);
      await seed(env, ipIndicator("geo-1", "8.8.8.8", "critical"), ipIndicator("geo-2", "1.1.1.1"));

      const body = await (await app.request("/indicators/geo?ids=geo-1,geo-2,does-not-exist", { headers: AUTH }, env)).json();
      expect(body.requested).toBe(3);
      expect(body.results).toHaveLength(3);
      expect(body.results[0]).toMatchObject({ located: true, indicator_id: "geo-1", lat: 51.5074, severity: "critical" });
      expect(body.results[1]).toMatchObject({ located: true, indicator_id: "geo-2" });
      // One unknown id degrades that entry only -- the batch still answers for the rest.
      expect(body.results[2]).toMatchObject({ located: false, indicator_id: "does-not-exist", detail: "Indicator not found" });
    } finally { restore(); }
  });

  it("caps the batch so one request can't fan out unbounded", async () => {
    const restore = stubGeoProvider();
    try {
      const env = await TEST_ENV(new FakeD1());
      const ids = Array.from({ length: 40 }, (_, i) => `id-${i}`).join(",");
      const body = await (await app.request(`/indicators/geo?ids=${ids}`, { headers: AUTH }, env)).json();
      expect(body.requested).toBe(MAX_GEO_BATCH);
      expect(body.results).toHaveLength(MAX_GEO_BATCH);
    } finally { restore(); }
  });

  // A tenant must not learn another tenant's indicator exists, let alone where it is hosted.
  it("will not locate another tenant's indicator, and says only 'not found'", async () => {
    const restore = stubGeoProvider();
    try {
      const db = new FakeD1();
      const env = await TEST_ENV(db);
      await seed(env, ipIndicator("geo-1", "8.8.8.8"));
      await app.request("/indicators/custom", { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ value: "9.9.9.9", indicator_type: "ip-dst", threat_level: "high" }) }, env);
      const mine = await (await app.request("/indicators", { headers: AUTH }, env)).json();
      const ownId = mine.find((i: { value: string }) => i.value === "9.9.9.9").id;

      const otherEnv = await TEST_ENV(db, { AUTH_DB: await seedOtherTenantAuthDb() });
      const body = await (await app.request(`/indicators/geo?ids=${ownId}`, { headers: { "X-Api-Key": OTHER_TENANT_KEY } }, otherEnv)).json();
      expect(body.results[0]).toMatchObject({ located: false, detail: "Indicator not found" });
      expect(body.results[0].lat).toBeUndefined();
    } finally { restore(); }
  });

  it("keeps the single-indicator route working, including its 404", async () => {
    const restore = stubGeoProvider();
    try {
      const db = new FakeD1();
      const env = await TEST_ENV(db);
      await seed(env, ipIndicator("geo-1", "8.8.8.8"));

      const ok = await app.request("/indicators/geo-1/geo", { headers: AUTH }, env);
      expect(ok.status).toBe(200);
      expect(await ok.json()).toMatchObject({ located: true, indicator_id: "geo-1", city: "London" });

      const missing = await app.request("/indicators/nope/geo", { headers: AUTH }, env);
      expect(missing.status).toBe(404);
      expect(await missing.json()).toEqual({ detail: "Indicator not found" });
    } finally { restore(); }
  });
});

/**
 * The cost controls. A deliberation is roughly 10 sequential live model calls and council-api has
 * no quota of its own, so these are the only thing between a map click and an unbounded bill.
 * Each test asserts the expensive path was *not* taken, not merely that the response looked right.
 */
describe("Council enrichment cost controls", () => {
  const indicator = { id: "ind-c1", value: "evil.example", indicator_type: "domain", threat_level: "high", confidence: 0.9, source: "custom-feed", feed_source: null, region: null, first_seen: null, last_seen: null, ingested_at: null };

  async function seeded(overrides: Partial<Env> = {}) {
    const db = new FakeD1();
    const env = await TEST_ENV(db, { COUNCIL_API_URL: "https://council.example.test", ...overrides });
    await app.request("/ingest/misp/indicator", { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-misp" }, body: JSON.stringify(indicator) }, env);
    return { db, env };
  }

  /** Counts dispatches so a test can prove council-api was never called. */
  function countingCouncil(calls: Request[], final_answer = "VERDICT: escalate\n\nActive C2 infrastructure.") {
    return { fetch: async (request: Request) => { calls.push(request); return new Response(JSON.stringify(councilResponse({ final_answer })), { status: 200, headers: { "content-type": "application/json" } }); } };
  }

  it("stores a verdict when the synthesis carries one", async () => {
    const calls: Request[] = [];
    const { env } = await seeded({ COUNCIL_API: countingCouncil(calls) } as Partial<Env>);
    const review = await (await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env)).json();
    expect(review.verdict).toBe("escalate");
    expect(review.synthesis).toContain("Active C2");
    expect(review.cached).toBe(false);
  });

  /**
   * The query must carry no output-format instruction. council-api feeds this same string to the
   * respond, rank, synthesize and verify stages, each demanding its own JSON shape, so anything
   * telling a model how to format its answer fights all four -- which is precisely what took
   * enrichment down in production (see VERDICT_NOT_REQUESTED in council-client.ts).
   */
  it("sends a query that asks for analysis only, never an output format", async () => {
    const calls: Request[] = [];
    const { env } = await seeded({ COUNCIL_API: countingCouncil(calls) } as Partial<Env>);
    await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
    const sent = JSON.parse(await calls[0].clone().text());
    expect(sent.query).toContain("Triage this threat indicator");
    for (const forbidden of ["VERDICT:", "JSON", "first line", "Formatting requirement"]) {
      expect(sent.query, `query must not instruct output format (${forbidden})`).not.toContain(forbidden);
    }
  });

  it("records no verdict rather than inventing one when the chairman omits it", async () => {
    const calls: Request[] = [];
    const { env } = await seeded({ COUNCIL_API: countingCouncil(calls, "This looks like commodity malware hosting.") } as Partial<Env>);
    const review = await (await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env)).json();
    expect(review.verdict).toBeNull();
    expect(review.synthesis).toContain("commodity malware");
  });

  it("serves a fresh review from cache without dispatching again", async () => {
    const calls: Request[] = [];
    const { env } = await seeded({ COUNCIL_API: countingCouncil(calls) } as Partial<Env>);
    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn();
    try {
      await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
      expect(calls).toHaveLength(1);

      const second = await (await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env)).json();
      expect(second.cached).toBe(true);
      expect(second.verdict).toBe("escalate");
      expect(calls, "a cached review must not re-dispatch").toHaveLength(1);
      expect(globalThis.fetch).not.toHaveBeenCalled();
    } finally { globalThis.fetch = originalFetch; }
  });

  it("re-dispatches when force is set, and when the TTL is zero", async () => {
    const calls: Request[] = [];
    const { env } = await seeded({ COUNCIL_API: countingCouncil(calls) } as Partial<Env>);
    await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
    const forced = await (await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ force: true }) }, env)).json();
    expect(forced.cached).toBe(false);
    expect(calls).toHaveLength(2);

    const noCacheCalls: Request[] = [];
    const { env: noCache } = await seeded({ COUNCIL_API: countingCouncil(noCacheCalls), COUNCIL_REVIEW_TTL_HOURS: "0" } as Partial<Env>);
    await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, noCache);
    await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, noCache);
    expect(noCacheCalls).toHaveLength(2);
  });

  it("refuses past the daily cap and dispatches nothing", async () => {
    const calls: Request[] = [];
    const { env } = await seeded({ COUNCIL_API: countingCouncil(calls), COUNCIL_DAILY_DELIBERATION_CAP: "2" } as Partial<Env>);
    const force = { method: "POST" as const, headers: JSON_AUTH, body: JSON.stringify({ force: true }) };

    expect((await app.request(`/indicators/${indicator.id}/council-review`, force, env)).status).toBe(200);
    expect((await app.request(`/indicators/${indicator.id}/council-review`, force, env)).status).toBe(200);
    const overCap = await app.request(`/indicators/${indicator.id}/council-review`, force, env);
    expect(overCap.status).toBe(429);
    expect((await overCap.json()).detail).toMatch(/daily council limit/i);
    expect(calls, "the over-cap request must not reach council-api").toHaveLength(2);
  });

  /**
   * Enrichment from the map and a deliberation started in the Council designer must use the same
   * models. They didn't: this path sent no members at all, so council-api fell back to its own
   * defaults and the panel chosen in Profile Settings governed only the designer.
   */
  it("dispatches with the council configured in Profile Settings", async () => {
    const calls: Request[] = [];
    const db = new FakeD1();
    const authDb = await seedAuthDb();
    await updateTenantSettings(authDb, {
      tenant_id: "tenant-a",
      updated_by: "test",
      settings: {
        council: {
          members: [
            { id: "m1", provider: "workers_ai", model: "@cf/nvidia/nemotron-3-120b-a12b" },
            { id: "m2", provider: "workers_ai", model: "@cf/qwen/qwen3-30b-a3b-fp8" },
          ],
          chairman: { id: "chairman", provider: "workers_ai", model: "@cf/google/gemma-4-26b-a4b-it" },
        },
      },
    });
    const env = await TEST_ENV(db, { AUTH_DB: authDb, COUNCIL_API: countingCouncil(calls) } as Partial<Env>);
    await app.request("/ingest/misp/indicator", { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-misp" }, body: JSON.stringify(indicator) }, env);
    await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);

    const sent = JSON.parse(await calls[0].clone().text());
    expect(sent.members.map((m: { model: string }) => m.model)).toEqual(["@cf/nvidia/nemotron-3-120b-a12b", "@cf/qwen/qwen3-30b-a3b-fp8"]);
    expect(sent.chairman.model).toBe("@cf/google/gemma-4-26b-a4b-it");
  });

  // A tenant that has never chosen must get council-api's defaults, not a broken partial council.
  it("sends no members when nothing is configured, letting council-api decide", async () => {
    const calls: Request[] = [];
    const { env } = await seeded({ COUNCIL_API: countingCouncil(calls) } as Partial<Env>);
    await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
    const sent = JSON.parse(await calls[0].clone().text());
    expect(sent.members).toBeUndefined();
    expect(sent.chairman).toBeUndefined();
  });

  it("returns cached reviews for a whole selection in one call", async () => {
    const calls: Request[] = [];
    const { env } = await seeded({ COUNCIL_API: countingCouncil(calls) } as Partial<Env>);
    const other = { ...indicator, id: "ind-c2", value: "other.example" };
    await app.request("/ingest/misp/indicator", { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-misp" }, body: JSON.stringify(other) }, env);
    await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);

    const body = await (await app.request(`/indicators/enrichment?ids=${indicator.id},${other.id}`, { headers: AUTH }, env)).json();
    expect(body.requested).toBe(2);
    expect(body.reviews[indicator.id].verdict).toBe("escalate");
    // The un-enriched one is simply absent -- that's the page's cue to offer a dispatch for it.
    expect(body.reviews[other.id]).toBeUndefined();
  });

  it("does not leak another tenant's reviews through the enrichment lookup", async () => {
    const calls: Request[] = [];
    const { db, env } = await seeded({ COUNCIL_API: countingCouncil(calls) } as Partial<Env>);
    await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);

    const otherEnv = await TEST_ENV(db, { AUTH_DB: await seedOtherTenantAuthDb() });
    const body = await (await app.request(`/indicators/enrichment?ids=${indicator.id}`, { headers: { "X-Api-Key": OTHER_TENANT_KEY } }, otherEnv)).json();
    expect(body.reviews[indicator.id]).toBeUndefined();
  });
});

describe("machine ingest auth is fail-closed", () => {
  const event = { event_id: "e-1", timestamp: "2026-01-01T00:00:00.000Z", customer_id: "c", category: "threat", title: "t", severity: "high", confidence: 0.9, source_systems: [], status: "open", summary: "s", linked_records: {} };

  async function post(env: Env, key: string) {
    return app.request("/ingest/torq/dashboard-event", { method: "POST", headers: { "content-type": "application/json", "x-api-key": key }, body: JSON.stringify(event) }, env);
  }

  // The whole point of this change: an unprovisioned deploy used to accept a key printed in the
  // source tree, which is the only guard in front of every ingest path.
  it("rejects the well-known dev key when no secret is configured", async () => {
    const env = await TEST_ENV(new FakeD1(), { TORQ_INGEST_API_KEY: undefined } as Partial<Env>);
    expect((await post(env, DEV_INGEST_KEY)).status).toBe(401);
    expect((await post(env, "anything-else")).status).toBe(401);
  });

  it("accepts the dev key only when ALLOW_DEV_INGEST_KEY is explicitly set", async () => {
    const env = await TEST_ENV(new FakeD1(), { TORQ_INGEST_API_KEY: undefined, ALLOW_DEV_INGEST_KEY: "1" } as Partial<Env>);
    expect((await post(env, DEV_INGEST_KEY)).status).toBe(200);
    expect((await post(env, "still-wrong")).status).toBe(401);
  });

  it("ignores the dev key entirely once a real secret is configured", async () => {
    const env = await TEST_ENV(new FakeD1(), { ALLOW_DEV_INGEST_KEY: "1" } as Partial<Env>);
    expect((await post(env, DEV_INGEST_KEY)).status).toBe(401);
    expect((await post(env, "secret-torq")).status).toBe(200);
  });

  it("rejects a missing or empty key", async () => {
    const env = await TEST_ENV(new FakeD1());
    expect((await post(env, "")).status).toBe(401);
    expect((await app.request("/ingest/torq/dashboard-event", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(event) }, env)).status).toBe(401);
  });
});

describe("ingest key rotation and verify", () => {
  const verify = (env: Env, key?: string) =>
    app.request("/ingest/torq/verify", { method: "POST", headers: key === undefined ? {} : { "x-api-key": key } }, env);
  const post = (env: Env, key: string) =>
    app.request("/ingest/torq/dashboard-event", { method: "POST", headers: { "content-type": "application/json", "x-api-key": key }, body: JSON.stringify({ event_id: "e-r", timestamp: "2026-01-01T00:00:00.000Z", customer_id: "c", category: "threat", title: "t", severity: "high", confidence: 0.9, source_systems: [], status: "open", summary: "s", linked_records: {} }) }, env);

  it("verify accepts the ingest key, rejects others, and writes nothing", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const ok = await verify(env, "secret-torq");
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ accepted: true });
    expect((await verify(env, "secret-torq-x")).status).toBe(401);
    expect((await verify(env, "secret-mis")).status).toBe(401);
    expect((await verify(env)).status).toBe(401);
    expect(db.dashboardEvents.length).toBe(0);
  });

  it("verify needs no session (machine path) and never takes the MISP key", async () => {
    const env = await TEST_ENV(new FakeD1());
    expect((await verify(env, "secret-misp")).status).toBe(401);
  });

  it("accepts both the current and the staged next key during a rotation", async () => {
    const env = await TEST_ENV(new FakeD1(), { TORQ_INGEST_API_KEY_NEXT: "next-key" } as Partial<Env>);
    expect((await verify(env, "secret-torq")).status).toBe(200);
    expect((await verify(env, "next-key")).status).toBe(200);
    expect((await post(env, "next-key")).status).toBe(200);
    expect((await verify(env, "neither")).status).toBe(401);
  });

  it("after promotion only the new key works", async () => {
    const env = await TEST_ENV(new FakeD1(), { TORQ_INGEST_API_KEY: "next-key" } as Partial<Env>);
    expect((await verify(env, "next-key")).status).toBe(200);
    expect((await verify(env, "secret-torq")).status).toBe(401);
  });

  it("a staged next key alone never re-enables the dev key", async () => {
    const env = await TEST_ENV(new FakeD1(), { TORQ_INGEST_API_KEY: undefined, TORQ_INGEST_API_KEY_NEXT: "next-key", ALLOW_DEV_INGEST_KEY: "1" } as Partial<Env>);
    expect((await verify(env, DEV_INGEST_KEY)).status).toBe(401);
    expect((await verify(env, "next-key")).status).toBe(200);
  });
});

describe("workers.dev hostname answers only the ingest key check", () => {
  const W = "https://secops-portal.basyrix.workers.dev";
  const at = (env: Env, path: string, init: RequestInit = {}) => app.request(`${W}${path}`, init, env);

  it("serves POST /ingest/torq/verify with the normal key semantics", async () => {
    const env = await TEST_ENV(new FakeD1());
    expect((await at(env, "/ingest/torq/verify", { method: "POST", headers: { "x-api-key": "secret-torq" } })).status).toBe(200);
    expect((await at(env, "/ingest/torq/verify", { method: "POST", headers: { "x-api-key": "wrong" } })).status).toBe(401);
  });

  it("404s every other path and method there, even with a valid key", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const key = { "x-api-key": "secret-torq", "content-type": "application/json" };
    for (const [path, init] of [
      ["/health", {}],
      ["/ingest/torq/verify", {}],
      ["/dashboard/summary", {}],
      ["/situations", {}],
      ["/ingest/torq/dashboard-event", { method: "POST", headers: key, body: JSON.stringify({ event_id: "x", customer_id: "c", category: "threat", title: "t", severity: "high", confidence: 1, source_systems: [], status: "open", summary: "s", linked_records: {} }) }],
      ["/ingest/torq/verify", { method: "OPTIONS" }],
    ] as [string, RequestInit][]) {
      expect((await at(env, path, init)).status, `${init.method ?? "GET"} ${path}`).toBe(404);
    }
    expect(db.dashboardEvents.length).toBe(0);
  });

  it("leaves the normal hostname untouched", async () => {
    const env = await TEST_ENV(new FakeD1());
    expect((await app.request("https://secops.basyrix.com/health", {}, env)).status).toBe(200);
  });
});

describe("POST /ingest/misp/indicator", () => {
  it("requires MISP_INGEST_API_KEY, not TORQ_INGEST_API_KEY", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const indicator = {
      id: "ind-1",
      value: "1.2.3.4",
      indicator_type: "ip-dst",
      threat_level: "medium",
      confidence: 0.8,
      source: "custom-feed",
      feed_source: null,
      region: null,
      first_seen: null,
      last_seen: null,
      ingested_at: null,
    };
    const wrongKey = await app.request(
      "/ingest/misp/indicator",
      { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-torq" }, body: JSON.stringify(indicator) },
      env
    );
    expect(wrongKey.status).toBe(401);

    const ok = await app.request(
      "/ingest/misp/indicator",
      { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-misp" }, body: JSON.stringify(indicator) },
      env
    );
    expect(ok.status).toBe(200);
  });
});

describe("POST /indicators/custom", () => {
  it("rejects a payload missing value/indicator_type", async () => {
    const env = await TEST_ENV(new FakeD1());
    const res = await app.request(
      "/indicators/custom",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ value: "1.2.3.4" }) },
      env
    );
    expect(res.status).toBe(400);
  });

  it("accepts a manual entry with no API key and it shows up in /indicators", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const res = await app.request(
      "/indicators/custom",
      {
        method: "POST",
        headers: JSON_AUTH,
        body: JSON.stringify({ value: "evil.example.test", indicator_type: "domain" }),
      },
      env
    );
    expect(res.status).toBe(200);

    // Read back as the same tenant that created it: a manually-added indicator is attributed to
    // its author's tenant (not the shared "system" pool), so it's only visible to that tenant.
    const indicators = await (await app.request("/indicators", { headers: AUTH }, env)).json();
    expect(indicators).toHaveLength(1);
    expect(indicators[0].source).toBe("manual");
    expect(indicators[0].value).toBe("evil.example.test");
    expect(indicators[0].tenant_id).toBe("tenant-a");
  });

  it("keeps a manual indicator out of another tenant's view, while shared feed IOCs stay visible", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    await app.request(
      "/indicators/custom",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ value: "tenant-a-only.test", indicator_type: "domain" }) },
      env
    );
    // A feed-sourced indicator lands under "system" and is shared with every tenant.
    await app.request("/ingest/misp/simulate", { method: "POST", headers: AUTH }, env);

    const otherTenantEnv = await TEST_ENV(db, { AUTH_DB: await seedOtherTenantAuthDb() });
    const visible = await (await app.request("/indicators", { headers: { "X-Api-Key": OTHER_TENANT_KEY } }, otherTenantEnv)).json();
    expect(visible.map((i: { value: string }) => i.value)).not.toContain("tenant-a-only.test");
    expect(visible.length).toBeGreaterThan(0); // the shared system IOC is still there
  });
});

describe("GET /integrations/feeds/status", () => {
  it("reports scheduler_enabled: true and no sync history when nothing has synced yet", async () => {
    const env = await TEST_ENV(new FakeD1());
    const status = await (await app.request("/integrations/feeds/status", { headers: AUTH }, env)).json();
    expect(status.scheduler_enabled).toBe(true);
    expect(status.interval_seconds).toBe(6 * 60 * 60);
    expect(status.last_sync_completed_at).toBeNull();
    expect(status.last_error).toBeNull();
  });

  it("reflects a real sync outcome recorded via POST /ingest/feeds/sync", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockResolvedValue(new Response("", { status: 503 }));
    try {
      await app.request("/ingest/feeds/sync", { method: "POST", headers: AUTH }, env);
    } finally {
      globalThis.fetch = originalFetch;
    }

    const status = await (await app.request("/integrations/feeds/status", { headers: AUTH }, env)).json();
    expect(status.last_sync_completed_at).not.toBeNull();
    expect(status.last_error).toMatch(/HTTP 503/);
  });
});

describe("POST /indicators/:id/council-review", () => {
  const indicator = {
    id: "ind-council-1",
    value: "evil.example.test",
    indicator_type: "domain",
    threat_level: "high",
    confidence: 0.85,
    source: "URLhaus",
    feed_source: "URLhaus",
    region: null,
    first_seen: null,
    last_seen: null,
    ingested_at: null,
  };

  it("404s for an unknown indicator", async () => {
    const env = await TEST_ENV(new FakeD1(), { COUNCIL_API_URL: "https://council.example.test" });
    const res = await app.request("/indicators/unknown/council-review", { method: "POST", headers: AUTH }, env);
    expect(res.status).toBe(404);
  });

  it("501s when COUNCIL_API_URL is not configured", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    await app.request("/ingest/misp/indicator", { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-misp" }, body: JSON.stringify(indicator) }, env);
    const res = await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: AUTH }, env);
    expect(res.status).toBe(501);
  });

  // The binding dispatches over Cloudflare's internal network; the URL fetch is only a fallback.
  // If this ever regressed to the public path it would still "work", just slower and dependent on
  // council-api staying publicly reachable -- so assert the binding is genuinely preferred.
  it("uses the COUNCIL_API service binding in preference to a public fetch", async () => {
    const db = new FakeD1();
    const bindingCalls: Request[] = [];
    const env = await TEST_ENV(db, {
      COUNCIL_API_URL: "https://council.example.test",
      COUNCIL_API: {
        fetch: async (request: Request) => {
          bindingCalls.push(request);
          return new Response(
            JSON.stringify(councilResponse({ session_id: "sess-bound", final_answer: "isolate the host" })),
            { status: 200, headers: { "content-type": "application/json" } }
          );
        },
      },
    } as Partial<Env>);
    await app.request("/ingest/misp/indicator", { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-misp" }, body: JSON.stringify(indicator) }, env);

    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn();
    try {
      const res = await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
      expect(res.status).toBe(200);
      expect(bindingCalls).toHaveLength(1);
      expect(bindingCalls[0].url).toBe("https://council.example.test/council/deliberate");
      expect(globalThis.fetch).not.toHaveBeenCalled(); // never went out to the public internet
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it("calls council-api, persists the review, and lists it back", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db, { COUNCIL_API_URL: "https://council.example.test" });
    await app.request("/ingest/misp/indicator", { method: "POST", headers: { "content-type": "application/json", "x-api-key": "secret-misp" }, body: JSON.stringify(indicator) }, env);

    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify(councilResponse({
          session_id: "session-1",
          final_answer: "This domain looks like an active malware C2 -- isolate and block.",
          consensus_score: 0.82,
        })),
        { status: 200, headers: JSON_AUTH }
      )
    );
    try {
      const res = await app.request(`/indicators/${indicator.id}/council-review`, { method: "POST", headers: AUTH }, env);
      expect(res.status).toBe(200);
      const review = await res.json();
      expect(review.indicator_id).toBe(indicator.id);
      expect(review.synthesis).toMatch(/isolate/i);
      expect(review.consensus_score).toBe(0.82);
      // Now called with a single Request rather than (url, init) -- the same object the service
      // binding takes, so both paths dispatch identically.
      const sent = (globalThis.fetch as unknown as { mock: { calls: [Request][] } }).mock.calls[0][0];
      expect(sent.url).toBe("https://council.example.test/council/deliberate");
      expect(sent.method).toBe("POST");
      expect(sent.headers.get("x-api-key")).toBe(CUSTOMER_KEY);
    } finally {
      globalThis.fetch = originalFetch;
    }

    const list = await (await app.request(`/indicators/${indicator.id}/council-review`, { headers: AUTH }, env)).json();
    expect(list).toHaveLength(1);
    expect(list[0].session_id).toBe("session-1");

    const all = await (await app.request("/council-reviews", { headers: AUTH }, env)).json();
    expect(all).toHaveLength(1);
  });
});

describe("stub routes ported as-is from the FastAPI backend", () => {
  it("findings, assets, cases are empty; customers has the one static row", async () => {
    const env = await TEST_ENV(new FakeD1());
    expect(await (await app.request("/findings", { headers: AUTH }, env)).json()).toEqual([]);
    expect(await (await app.request("/assets", { headers: AUTH }, env)).json()).toEqual([]);
    expect(await (await app.request("/cases", { headers: AUTH }, env)).json()).toEqual([]);
    expect(await (await app.request("/customers", { headers: AUTH }, env)).json()).toEqual([{ id: "customer-a", name: "Customer A" }]);
  });

  it("action stubs return queued without doing anything real", async () => {
    const env = await TEST_ENV(new FakeD1());
    for (const path of ["/actions/acknowledge", "/actions/escalate", "/actions/create-report"]) {
      const res = await app.request(path, { method: "POST", headers: AUTH }, env);
      expect(await res.json()).toEqual({ status: "queued" });
    }
  });
});
