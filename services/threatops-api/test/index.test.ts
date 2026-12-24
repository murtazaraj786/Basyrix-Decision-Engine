import { describe, expect, it } from "vitest";
import { app } from "../src/index";
import { FakeD1 } from "./fake-d1";
import type { Env } from "../src/env";

const TEST_ENV = (db: FakeD1): Env => ({ AUDIT_DB: db as unknown as D1Database }) as Env;

function inlineWorkflow(overrides: Record<string, unknown> = {}) {
  return {
    id: "wf-http-test",
    name: "HTTP test workflow",
    engine_origin: "threatops",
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

describe("GET /health", () => {
  it("identifies as threatops-api", async () => {
    const db = new FakeD1();
    const res = await app.request("/health", {}, TEST_ENV(db));
    const body = await res.json();
    expect(body).toEqual({ service: "threatops-api", status: "ok" });
  });
});

describe("asset inventory routes", () => {
  it("creates, lists, gets, and deletes an asset", async () => {
    const db = new FakeD1();
    const env = TEST_ENV(db);

    const createRes = await app.request(
      "/assets",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tenant_id: "tenant-a", type: "domain", value: "example.com", criticality: "high" }),
      },
      env
    );
    expect(createRes.status).toBe(201);
    const created = await createRes.json();
    expect(created.type).toBe("domain");

    const listRes = await app.request("/assets?tenant_id=tenant-a", {}, env);
    expect((await listRes.json())).toHaveLength(1);

    const getRes = await app.request(`/assets/${created.id}`, {}, env);
    expect(getRes.status).toBe(200);

    const deleteRes = await app.request(`/assets/${created.id}`, { method: "DELETE" }, env);
    expect(deleteRes.status).toBe(200);

    const getAfterDeleteRes = await app.request(`/assets/${created.id}`, {}, env);
    expect(getAfterDeleteRes.status).toBe(404);
  });

  it("rejects an unknown asset type", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/assets",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tenant_id: "tenant-a", type: "not_a_real_type", value: "x" }),
      },
      TEST_ENV(db)
    );
    expect(res.status).toBe(400);
  });
});

describe("findings routes", () => {
  const AI_ANALYSIS = {
    threat_category: "credential_leak",
    confidence: 0.92,
    severity: "critical",
    mitre_attack_techniques: ["T1589.001"],
    threat_actor: null,
    campaign: null,
    malware_family: null,
    credential_validity_likelihood: 0.8,
    business_impact: "Employee credential could grant email + SSO access if not rotated.",
    recommended_actions: ["Force password reset", "Revoke active sessions"],
  };

  it("ingests a finding, correlates it against matching assets, and scores its risk", async () => {
    const db = new FakeD1();
    const env = TEST_ENV(db);

    await app.request(
      "/assets",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tenant_id: "tenant-a", type: "email_domain", value: "acme.example", criticality: "high" }),
      },
      env
    );

    const ingestRes = await app.request(
      "/findings/ingest",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          tenant_id: "tenant-a",
          category: "credential_leak",
          source: { type: "breach_repository", name: "2026 stealer log dump" },
          raw_excerpt: "user@acme.example:hunter2",
          ai: AI_ANALYSIS,
          risk_factors: {
            exposure: 0.9,
            exploitability: 0.8,
            credential_sensitivity: 0.9,
            business_criticality: 0.7,
            attack_surface: 0.5,
            threat_actor_reputation: 0.6,
            known_exploitation: false,
            recency_days: 2,
          },
        }),
      },
      env
    );
    expect(ingestRes.status, JSON.stringify(await ingestRes.clone().json())).toBe(201);
    const finding = await ingestRes.json();
    expect(finding.matched_assets).toHaveLength(1);
    expect(finding.recommended_workflow_id).toBe("wf-001");
    expect(finding.risk.tier).not.toBe("low");

    const listRes = await app.request("/findings?tenant_id=tenant-a", {}, env);
    expect(await listRes.json()).toHaveLength(1);

    const summaryRes = await app.request("/risk-summary?tenant_id=tenant-a", {}, env);
    const summary = await summaryRes.json();
    expect(summary[finding.risk.tier]).toBe(1);
  });

  it("rejects an ingest missing ai/risk_factors rather than silently scoring", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/findings/ingest",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          tenant_id: "tenant-a",
          category: "credential_leak",
          source: { type: "breach_repository", name: "x" },
        }),
      },
      TEST_ENV(db)
    );
    expect(res.status).toBe(400);
  });
});

describe("connector routes", () => {
  it("GET /connectors lists the registered connectors", async () => {
    const db = new FakeD1();
    const res = await app.request("/connectors", {}, TEST_ENV(db));
    const body = await res.json();
    expect(body.map((c: { id: string }) => c.id).sort()).toEqual(
      ["dehashed_scan", "github_secret_scan", "gitlab_secret_scan", "leakcheck_scan", "pastebin_scan", "security_blog_rss"].sort()
    );
  });

  it("POST /connectors/run requires tenant_id", async () => {
    const db = new FakeD1();
    const res = await app.request("/connectors/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }, TEST_ENV(db));
    expect(res.status).toBe(400);
  });

  it("POST /connectors/:id/run 404s for an unknown connector", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/connectors/not_a_real_connector/run",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tenant_id: "tenant-a" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(404);
  });
});

describe("watchlist routes", () => {
  it("creates, lists, and deletes a watchlist term", async () => {
    const db = new FakeD1();
    const env = TEST_ENV(db);

    const createRes = await app.request(
      "/watchlist",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tenant_id: "tenant-a", term: "AcmeCorp" }) },
      env
    );
    expect(createRes.status).toBe(201);
    const created = await createRes.json();

    const listRes = await app.request("/watchlist?tenant_id=tenant-a", {}, env);
    expect(await listRes.json()).toHaveLength(1);

    const deleteRes = await app.request(`/watchlist/${created.id}`, { method: "DELETE" }, env);
    expect(deleteRes.status).toBe(200);
  });

  it("rejects a watchlist entry with no term", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/watchlist",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ tenant_id: "tenant-a" }) },
      TEST_ENV(db)
    );
    expect(res.status).toBe(400);
  });
});

describe("correlation + enrichment routes", () => {
  it("POST /correlate/entra-signin requires employee_email", async () => {
    const db = new FakeD1();
    const res = await app.request("/correlate/entra-signin", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }, TEST_ENV(db));
    expect(res.status).toBe(400);
  });

  it("POST /correlate/entra-signin returns checked:false when Azure Graph is not configured", async () => {
    const db = new FakeD1();
    const res = await app.request(
      "/correlate/entra-signin",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ employee_email: "jane@acme.example" }) },
      TEST_ENV(db)
    );
    const body = await res.json();
    expect(body.checked).toBe(false);
  });

  it("GET /enrich/cve/:id returns not-KEV-listed for an unlisted CVE", async () => {
    const db = new FakeD1();
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async () => new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200, headers: { "content-type": "application/json" } })) as typeof fetch;
    try {
      const res = await app.request("/enrich/cve/CVE-2024-00000", {}, TEST_ENV(db));
      const body = await res.json();
      expect(body.cisa_kev).toBe(false);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});

describe("supported Workers AI default", () => {
  const ACTIVE_MODEL = "@cf/ibm-granite/granite-4.0-h-micro";

  it("reports the active default in both reasoner routes and preserves explicit overrides", async () => {
    const env = TEST_ENV(new FakeD1());
    const list = await app.request("/reasoners", {}, env);
    expect(list.status).toBe(200);
    const reasoners = await list.json() as Array<{ model: string; provider: string }>;
    expect(reasoners.length).toBeGreaterThan(0);
    expect(reasoners.every((item) => item.model === ACTIVE_MODEL && item.provider === "workers_ai")).toBe(true);
    const single = await app.request("/reasoners/test.policy", {}, env);
    expect(single.status).toBe(200);
    expect(await single.json()).toMatchObject({ model: ACTIVE_MODEL, provider: "workers_ai" });
    const override = await app.request("/reasoners/test.policy", {}, {
      ...env, BASYRIX_LLM_PROVIDER: "self_hosted", BASYRIX_LLM_MODEL: "explicit-model",
    });
    expect(override.status).toBe(200);
    expect(await override.json()).toMatchObject({ model: "explicit-model", provider: "self_hosted" });
  });

  it.each(["legacy", "openai"])("calls the documented model with the %s response envelope (mock AI only)", async (envelope) => {
    const calls: Array<{ model: string; options: unknown }> = [];
    const env = {
      ...TEST_ENV(new FakeD1()),
      BASYRIX_REASONER_MODE: "live",
      AI: {
        async run(model: string, options: unknown) {
          calls.push({ model, options });
          const content = JSON.stringify({ decision: "a", confidence: 0.9, rationale: "synthetic evidence" });
          return envelope === "legacy" ? { response: content } : { choices: [{ message: { content } }] };
        },
      },
    } as unknown as Env;
    const res = await app.request("/runs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workflow: inlineWorkflow(), trigger_event: {} }),
    }, env);
    const body = await res.json();
    expect(res.status, JSON.stringify(body)).toBe(200);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({
      model: ACTIVE_MODEL,
      options: { messages: [{ role: "system" }, { role: "user" }], max_tokens: 2048, temperature: 0 },
    });
    expect(body.nodes.triage.output.reasoner).toMatchObject({ model: ACTIVE_MODEL, provider: "workers_ai", mode: "live" });
    expect(body.nodes.act.status).toBe("not_authorized");
  });

  it("rejects an unavailable explicit model without silently making a decision", async () => {
    const env = {
      ...TEST_ENV(new FakeD1()),
      BASYRIX_REASONER_MODE: "live",
      BASYRIX_LLM_MODEL: "unavailable-explicit-model",
      AI: { async run() { throw new Error("HTTP 410 Gone"); } },
    } as unknown as Env;
    const res = await app.request("/runs", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workflow: inlineWorkflow(), trigger_event: {} }),
    }, env);
    expect(res.status).toBe(422);
    expect(await res.json()).toMatchObject({ detail: expect.stringContaining("HTTP 410 Gone") });
  });
});
