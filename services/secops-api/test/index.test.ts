import { describe, expect, it } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../shared/auth";
import type { Env } from "../src/env";
import type { DeliberationRecord } from "../../council-api/src/council";

const SECRET = "test-signing-secret-at-least-32-chars-long";
const WRITER_KEY = "tenant-a-key";
const READER_KEY = "tenant-b-key";

/** A key whose ROLES allow writing but whose SCOPES do not -- the case that proves a scope is a
 * real restriction rather than a label. */
const SCOPED_READ_KEY = "tenant-a-scoped-read-key";

/** tenant-a can write, tenant-b is read-only -- enough to exercise both RBAC and tenant isolation. */
async function seedAuthDb(): Promise<D1Database> {
  const db = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(db, { tenant_id: "tenant-a", key_hash: await hashApiKey(WRITER_KEY), label: "alice", roles: ["customer"] });
  await createApiKey(db, { tenant_id: "tenant-b", key_hash: await hashApiKey(READER_KEY), label: "bob", roles: ["demo"] });
  await createApiKey(db, {
    tenant_id: "tenant-a",
    key_hash: await hashApiKey(SCOPED_READ_KEY),
    label: "scoped",
    roles: ["customer"],
    scopes: ["secops:read"],
  });
  return db;
}

/**
 * Async because seeding an API key hashes it. Every env carries a real AUTH_DB now -- since
 * authenticate() resolves an unauthenticated caller to the least-privileged `guest` identity
 * rather than a dev/admin one, write routes need a genuine credential even in tests.
 */
async function TEST_ENV(db: FakeD1, extra: Partial<Env> = {}): Promise<Env> {
  return {
    AUDIT_DB: db as unknown as D1Database,
    AUTH_DB: await seedAuthDb(),
    JWT_SIGNING_SECRET: SECRET,
    ...extra,
  } as Env;
}

const WRITER = { "Content-Type": "application/json", "X-Api-Key": WRITER_KEY };

function inlineWorkflow(overrides: Record<string, unknown> = {}) {
  return {
    id: "wf-http-test",
    name: "HTTP test workflow",
    engine_origin: "secops",
    version: "0.1",
    trigger: { type: "manual" },
    nodes: [
      { id: "triage", type: "reason", depends_on: [], prompt: "assess", output_schema: { decision: "a|b" } },
      { id: "gate", type: "gate", depends_on: ["triage"], policy_ref: "test.policy" },
      {
        id: "act",
        type: "action",
        depends_on: ["gate"],
        requires_gate: "gate",
        connector: { mode: "native", target: "svc", operation: "op" },
      },
      { id: "log", type: "audit", depends_on: ["act"], log_fields: [] },
    ],
    ...overrides,
  };
}

describe("POST /runs — inline workflow (not workflow_id)", () => {
  it("accepts the same {workflow: {...fields}} shape that /workflows/compile accepts", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: WRITER,
        body: JSON.stringify({
          workflow: inlineWorkflow(),
          trigger_event: {},
          reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
        }),
      },
      await TEST_ENV(db)
    );
    const body = await res.json();
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.workflow_id).toBe("wf-http-test");
  });

  it("rejects a malformed inline workflow with a CompileError, not a 500", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: WRITER,
        body: JSON.stringify({ workflow: { id: "bad" } }),
      },
      await TEST_ENV(db)
    );
    expect(res.status).toBe(422);
    const body = await res.json();
    expect(Array.isArray(body.detail.errors)).toBe(true);
  });
});

describe("SecOps default reasoner configuration", () => {
  it("serves the supported default in the list and detail endpoints", async () => {
    const env = await TEST_ENV(new FakeD1());
    const list = await app.request("/reasoners", { headers: WRITER }, env);
    expect(list.status).toBe(200);
    const rows = await list.json() as Array<{ policy_ref: string; provider: string; model: string }>;
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.every(r => r.provider === "workers_ai" && r.model === "@cf/ibm-granite/granite-4.0-h-micro")).toBe(true);
    const detail = await app.request("/reasoners/" + encodeURIComponent(rows[0].policy_ref), { headers: WRITER }, env);
    expect(detail.status).toBe(200);
    expect(await detail.json()).toMatchObject({ model: "@cf/ibm-granite/granite-4.0-h-micro" });
  });

  it("preserves an explicitly configured provider model", async () => {
    const model = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";
    const env = await TEST_ENV(new FakeD1(), { BASYRIX_LLM_MODEL: model });
    const res = await app.request("/reasoners/governance.identity.auto_isolate_v2", { headers: WRITER }, env);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ model });
  });
});

describe("SecOps API auth and tenant boundary", () => {
  it("denies an anonymous write instead of falling back to a privileged identity", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workflow: inlineWorkflow() }),
      },
      await TEST_ENV(db)
    );
    expect(res.status).toBe(401);
  });

  // Every backend Worker is published on its own *.workers.dev hostname with no route
  // restriction, so "anonymous" here means the open internet, not just a logged-out tab. These
  // routes return non-tenant-scoped config -- GET /reasoners spreads each reasoner's
  // system_prompt and model/provider settings -- which used to be world-readable because the
  // `guest` role held `read` on secops. Guard the fix, since every other test here authenticates
  // with an API key and would not notice a regression.
  // The key's roles (["customer"]) permit writing; its scopes don't. Both gates must pass, so the
  // narrower of the two wins -- otherwise a "scope" would be decoration.
  it("lets a read-scoped key read but refuses it a write, despite write-capable roles", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);

    const read = await app.request("/policies", { headers: { "X-Api-Key": SCOPED_READ_KEY } }, env);
    expect(read.status).toBe(200);

    const write = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Api-Key": SCOPED_READ_KEY },
        body: JSON.stringify({ workflow: inlineWorkflow() }),
      },
      env
    );
    expect(write.status).toBe(403);
    expect((await write.json()).detail).toMatch(/scope/i);

    // Same request with the unscoped key of the same tenant and roles succeeds -- proving the 403
    // above is the scope talking, not some unrelated validation failure.
    const unscoped = await app.request(
      "/runs",
      { method: "POST", headers: WRITER, body: JSON.stringify({ workflow: inlineWorkflow() }) },
      env
    );
    expect(unscoped.status).not.toBe(403);
  });

  it("denies anonymous reads of reasoner/policy/workflow config", async () => {
    const db = new FakeD1();
    const env = await TEST_ENV(db);
    for (const path of ["/reasoners", "/policies", "/workflows"]) {
      const res = await app.request(path, {}, env);
      expect(res.status, path).toBe(401);
    }
  });

  it("rejects cross-tenant trigger context before a workflow can run", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: WRITER,
        body: JSON.stringify({
          workflow: inlineWorkflow(),
          trigger_event: { id: "alert-1", tenant_id: "tenant-b" },
          reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
        }),
      },
      await TEST_ENV(db)
    );
    expect(res.status).toBe(403);
  });

  it("stamps allowed runs with authenticated tenant and caller correlation id", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { ...WRITER, "X-Correlation-Id": "corr-123" },
        body: JSON.stringify({
          workflow: inlineWorkflow(),
          trigger_event: { id: "alert-1", tenant_id: "tenant-a" },
          reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
        }),
      },
      await TEST_ENV(db)
    );
    const body = await res.json();
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.tenant_id).toBe("tenant-a");
    expect(body.correlation_id).toBe("corr-123");
  });

  it("enforces RBAC on write routes", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Api-Key": READER_KEY },
        body: JSON.stringify({ workflow: inlineWorkflow() }),
      },
      await TEST_ENV(db)
    );
    expect(res.status).toBe(403);
  });
});

describe("POST /runs — council escalation on halted workflows", () => {
  it("does not attach council_escalation when COUNCIL_API_URL is unset", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: WRITER,
        body: JSON.stringify({
          workflow: inlineWorkflow(),
          trigger_event: {},
          reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
        }),
      },
      await TEST_ENV(db)
    );
    const body = await res.json();
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.halted).toBe(true);
    expect(body.council_escalation).toBeUndefined();
  });

  it("escalates a halted run to council-api and attaches the deliberation result", async () => {
    const db = new FakeD1();
    const originalFetch = globalThis.fetch;
    const calls: Array<{ url: string; body: unknown; apiKey: string | null }> = [];
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      calls.push({ url: String(url), body: init?.body ? JSON.parse(init.body as string) : null, apiKey: new Headers(init?.headers).get("x-api-key") });
      // council-api's real record shape, typed so a rename over there breaks this file rather than
      // being silently mocked around. It used to emit `{id, synthesis:{answer}}` -- fields that
      // never existed -- which is why council_escalation.synthesis was always null in production
      // while this test passed.
      const record: DeliberationRecord = {
        session_id: "session-123",
        query: "escalation",
        members: [],
        chairman_id: "chairman",
        responses: [],
        rankings: [],
        synthesis: { chairman_id: "chairman", final_answer: "Authorize as a justified exception; risk is contained.", rationale: "contained blast radius" },
        consensus_score: 0.82,
        verifications: [],
        verification_score: 0.9,
        gate_decision: null,
        halted: false,
        created_at: "2026-01-01T00:00:00.000Z",
      };
      return new Response(JSON.stringify(record), { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof fetch;

    try {
      const res = await app.request(
        "/runs",
        {
          method: "POST",
          headers: WRITER,
          body: JSON.stringify({
            workflow: inlineWorkflow(),
            trigger_event: { alert_type: "test-alert", source: "unit-test" },
            reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
          }),
        },
        await TEST_ENV(db, { COUNCIL_API_URL: "https://council.example", COUNCIL_API_KEY: "test-council-key" } as Partial<Env>)
      );
      const body = await res.json();
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect(body.halted).toBe(true);
      expect(calls).toHaveLength(1);
      expect(calls[0].url).toBe("https://council.example/council/deliberate");
      expect(calls[0].apiKey).toBe("test-council-key");
      expect(body.council_escalation.session_id).toBe("session-123");
      expect(body.council_escalation.gate_authorized).toBe(true);
      expect(body.council_escalation.consensus_score).toBe(0.82);
      expect(body.council_escalation.synthesis).toContain("justified exception");
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it("skips escalation entirely when no council service key is configured", async () => {
    const db = new FakeD1();
    const originalFetch = globalThis.fetch;
    let called = false;
    globalThis.fetch = (async () => {
      called = true;
      return new Response("{}", { status: 200 });
    }) as typeof fetch;
    try {
      const res = await app.request(
        "/runs",
        { method: "POST", headers: WRITER, body: JSON.stringify({ workflow: inlineWorkflow(), trigger_event: {}, reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } } }) },
        await TEST_ENV(db, { COUNCIL_API_URL: "https://council.example" } as Partial<Env>)
      );
      const body = await res.json();
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect(body.halted).toBe(true);
      expect(body.council_escalation).toBeUndefined();
      expect(called).toBe(false);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it("prefers the COUNCIL_API service binding over public fetch and sends the service key", async () => {
    const db = new FakeD1();
    const originalFetch = globalThis.fetch;
    let publicFetches = 0;
    globalThis.fetch = (async () => {
      publicFetches += 1;
      return new Response("{}", { status: 200 });
    }) as typeof fetch;
    const seen: Array<{ url: string; apiKey: string | null }> = [];
    const binding = {
      fetch: async (request: Request) => {
        seen.push({ url: request.url, apiKey: request.headers.get("x-api-key") });
        return new Response(JSON.stringify({ session_id: "via-binding", synthesis: { final_answer: "ok" }, consensus_score: 0.5, verification_score: 0.5 }), { status: 200, headers: { "content-type": "application/json" } });
      },
    } as unknown as Fetcher;
    try {
      const res = await app.request(
        "/runs",
        { method: "POST", headers: WRITER, body: JSON.stringify({ workflow: inlineWorkflow(), trigger_event: {}, reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } } }) },
        await TEST_ENV(db, { COUNCIL_API: binding, COUNCIL_API_KEY: "test-council-key" } as Partial<Env>)
      );
      const body = await res.json();
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect(seen).toEqual([{ url: "https://council-api/council/deliberate", apiKey: "test-council-key" }]);
      expect(publicFetches).toBe(0);
      expect(body.council_escalation.session_id).toBe("via-binding");
      expect(body.council_escalation.gate_authorized).toBe(false);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it("keeps the run response intact when council-api is unreachable", async () => {
    const db = new FakeD1();
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async () => {
      throw new Error("network down");
    }) as typeof fetch;

    try {
      const res = await app.request(
        "/runs",
        {
          method: "POST",
          headers: WRITER,
          body: JSON.stringify({
            workflow: inlineWorkflow(),
            trigger_event: {},
            reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
          }),
        },
        await TEST_ENV(db, { COUNCIL_API_URL: "https://council.example", COUNCIL_API_KEY: "test-council-key" } as Partial<Env>)
      );
      const body = await res.json();
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect(body.halted).toBe(true);
      expect(body.council_escalation).toBeUndefined();
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
