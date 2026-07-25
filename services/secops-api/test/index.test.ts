import { describe, expect, it } from "vitest";
import app from "../src/index";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../shared/auth";
import type { Env } from "../src/env";

const TEST_ENV = (db: FakeD1): Env => ({ AUDIT_DB: db as unknown as D1Database }) as Env;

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
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workflow: inlineWorkflow(),
          trigger_event: {},
          reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
        }),
      },
      TEST_ENV(db)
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
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workflow: { id: "bad" } }),
      },
      TEST_ENV(db)
    );
    expect(res.status).toBe(422);
    const body = await res.json();
    expect(Array.isArray(body.detail.errors)).toBe(true);
  });
});

describe("SecOps API auth and tenant boundary", () => {
  const SECRET = "test-signing-secret";

  async function seedAuthDb() {
    const authDb = new FakeAuthD1();
    const db = authDb as unknown as D1Database;
    await createApiKey(db, { tenant_id: "tenant-a", key_hash: await hashApiKey("tenant-a-key"), label: "alice", roles: ["analyst"] });
    await createApiKey(db, { tenant_id: "tenant-b", key_hash: await hashApiKey("tenant-b-key"), label: "bob", roles: ["read_only"] });
    return authDb;
  }

  async function securedEnv(auditDb: FakeD1): Promise<Env> {
    return {
      ...TEST_ENV(auditDb),
      AUTH_DB: (await seedAuthDb()) as unknown as D1Database,
      JWT_SIGNING_SECRET: SECRET,
      AUTH_REQUIRED: "true",
    } as Env;
  }

  it("fails closed when AUTH_REQUIRED is true and no credential is supplied", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workflow: inlineWorkflow() }),
      },
      await securedEnv(db)
    );
    expect(res.status).toBe(401);
  });

  it("rejects cross-tenant trigger context before a workflow can run", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Api-Key": "tenant-a-key" },
        body: JSON.stringify({
          workflow: inlineWorkflow(),
          trigger_event: { id: "alert-1", tenant_id: "tenant-b" },
          reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
        }),
      },
      await securedEnv(db)
    );
    expect(res.status).toBe(403);
  });

  it("stamps allowed runs with authenticated tenant and caller correlation id", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Api-Key": "tenant-a-key", "X-Correlation-Id": "corr-123" },
        body: JSON.stringify({
          workflow: inlineWorkflow(),
          trigger_event: { id: "alert-1", tenant_id: "tenant-a" },
          reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
        }),
      },
      await securedEnv(db)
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
        headers: { "Content-Type": "application/json", "X-Api-Key": "tenant-b-key" },
        body: JSON.stringify({ workflow: inlineWorkflow() }),
      },
      await securedEnv(db)
    );
    expect(res.status).toBe(403);
  });

  it("still falls back to the local-dev identity when AUTH_REQUIRED is unset (today's default)", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workflow: inlineWorkflow(),
          trigger_event: {},
          reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
        }),
      },
      TEST_ENV(db)
    );
    const body = await res.json();
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.tenant_id).toBe("local-dev");
  });
});

describe("POST /runs — council escalation on halted workflows", () => {
  it("does not attach council_escalation when COUNCIL_API_URL is unset", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/runs",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workflow: inlineWorkflow(),
          trigger_event: {},
          reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
        }),
      },
      TEST_ENV(db)
    );
    const body = await res.json();
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(body.halted).toBe(true);
    expect(body.council_escalation).toBeUndefined();
  });

  it("escalates a halted run to council-api and attaches the deliberation result", async () => {
    const db = new FakeD1();
    const originalFetch = globalThis.fetch;
    const calls: Array<{ url: string; body: unknown }> = [];
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      calls.push({ url: String(url), body: init?.body ? JSON.parse(init.body as string) : null });
      return new Response(
        JSON.stringify({
          id: "session-123",
          synthesis: { answer: "Authorize as a justified exception; risk is contained." },
          consensus_score: 0.82,
          verification_score: 0.9,
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }) as typeof fetch;

    try {
      const res = await app.request(
        "/runs",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            workflow: inlineWorkflow(),
            trigger_event: { alert_type: "test-alert", source: "unit-test" },
            reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
          }),
        },
        { ...TEST_ENV(db), COUNCIL_API_URL: "https://council.example" } as Env
      );
      const body = await res.json();
      expect(res.status, JSON.stringify(body)).toBe(200);
      expect(body.halted).toBe(true);
      expect(calls).toHaveLength(1);
      expect(calls[0].url).toBe("https://council.example/council/deliberate");
      expect(body.council_escalation.session_id).toBe("session-123");
      expect(body.council_escalation.gate_authorized).toBe(true);
      expect(body.council_escalation.consensus_score).toBe(0.82);
      expect(body.council_escalation.synthesis).toContain("justified exception");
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
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            workflow: inlineWorkflow(),
            trigger_event: {},
            reason_outputs: { triage: { decision: "a", confidence: 0.9, rationale: "test" } },
          }),
        },
        { ...TEST_ENV(db), COUNCIL_API_URL: "https://council.example" } as Env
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
