import { describe, expect, it, vi } from "vitest";
import { app } from "../src/index";
import { toSandboxJob, type SandboxSubmission } from "../src/sandbox-bridge";
import { FakeD1 } from "./fake-d1";
import { FakeAuthD1 } from "./fake-auth-d1";
import { createApiKey, hashApiKey } from "../../../../services/shared/auth";
import type { Env } from "../src/env";

const CUSTOMER_KEY = "tenant-a-key";
const AUTH = { "X-Api-Key": CUSTOMER_KEY };
const JSON_AUTH = { "content-type": "application/json", "X-Api-Key": CUSTOMER_KEY };

async function seedAuthDb(): Promise<D1Database> {
  const db = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(db, { tenant_id: "tenant-a", key_hash: await hashApiKey(CUSTOMER_KEY), label: "customer", roles: ["customer"] });
  return db;
}

function submission(overrides: Partial<SandboxSubmission> = {}): SandboxSubmission {
  return {
    id: "sub1",
    tenant_id: "tenant-a",
    sampleName: "short.example",
    source: "analyst",
    artifact_type: "url",
    url: "https://short.example/x",
    fileName: null,
    source_case_id: "CASE-7",
    status: "analyzed",
    selected_engine: "browser",
    engine_status: "completed",
    verdict: "malicious",
    confidence: 85,
    riskScore: 85,
    evidence_refs: [{ storage_path: "/api/submissions/sub1/evidence/browser-1-screenshot" }],
    normalized_summary: null,
    createdUtc: "2026-09-15T10:00:00.000Z",
    ...overrides,
  };
}

/** A scripted sandbox-api behind the service binding. Records every request it sees. */
function fakeSandbox(handlers: Record<string, (req: Request) => Promise<Response> | Response>) {
  const seen: Request[] = [];
  const fetch = vi.fn(async (req: Request) => {
    seen.push(req);
    const key = `${req.method} ${new URL(req.url).pathname}`;
    const handler = handlers[key];
    if (!handler) return new Response(`no handler for ${key}`, { status: 500 });
    return handler(req);
  });
  return { binding: { fetch }, seen };
}

async function env(sandbox?: { fetch: (r: Request) => Promise<Response> }, overrides: Partial<Env> = {}): Promise<Env> {
  return {
    SOC_MONITOR_DB: new FakeD1() as unknown as D1Database,
    AUTH_DB: await seedAuthDb(),
    JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long",
    SANDBOX_API: sandbox,
    ...overrides,
  } as Env;
}

describe("toSandboxJob", () => {
  it("maps a browser-run submission onto the dashboard's job shape", () => {
    expect(toSandboxJob(submission())).toEqual({
      sandbox_job_id: "sub1",
      customer_id: "tenant-a",
      submitted_by: "analyst",
      submitted_at: "2026-09-15T10:00:00.000Z",
      artefact_type: "url",
      artefact_name: "short.example",
      url: "https://short.example/x",
      source_case_id: "CASE-7",
      status: "completed",
      verdict: "malicious",
      risk_score: 85,
      environment_profile: "browser-run",
      network_profile: null,
      report_url: "/api/submissions/sub1/evidence/browser-1-screenshot",
    });
  });

  it("reads queue states for a CAPE job and prefers the box's report_url", () => {
    const queued = toSandboxJob(submission({ selected_engine: "cape", engine_status: "submitted", verdict: null, riskScore: null, confidence: null, evidence_refs: [] }));
    expect(queued).toMatchObject({ status: "running", environment_profile: "windows-cape", verdict: null, risk_score: null, report_url: null });
    const done = toSandboxJob(submission({ selected_engine: "cape", engine_status: "completed", normalized_summary: { report_url: "http://lab/analysis/9" } }));
    expect(done.report_url).toBe("http://lab/analysis/9");
    expect(toSandboxJob(submission({ status: "queued", engine_status: null })).status).toBe("queued");
    expect(toSandboxJob(submission({ engine_status: "engine_error" })).status).toBe("failed");
  });
});

describe("/integrations/sandbox/status", () => {
  it("is an honest not-configured when neither binding nor URL is set", async () => {
    const res = await app.request("/integrations/sandbox/status", { headers: AUTH }, await env(undefined));
    expect(await res.json()).toMatchObject({ configured: false, provider: "sandbox-api", healthy: false });
  });

  it("reports which real engines are ready", async () => {
    const sandbox = fakeSandbox({
      "GET /api/engines/status": () => Response.json({ engines: [{ name: "localMockEngine", configured: true }, { name: "browser", configured: true }, { name: "cape", configured: false }] }),
    });
    const res = await app.request("/integrations/sandbox/status", { headers: AUTH }, await env(sandbox.binding));
    expect(await res.json()).toEqual({ configured: true, provider: "sandbox-api", base_url: null, healthy: true, detail: "engines ready: browser" });
    // The caller's credential travelled with the upstream call, so sandbox-api sees the same tenant.
    expect(sandbox.seen[0].headers.get("x-api-key")).toBe(CUSTOMER_KEY);
  });

  it("stays healthy:false rather than throwing when sandbox-api is down", async () => {
    const sandbox = { fetch: vi.fn(async () => { throw new Error("connect ECONNREFUSED"); }) };
    const res = await app.request("/integrations/sandbox/status", { headers: AUTH }, await env(sandbox));
    expect(await res.json()).toMatchObject({ configured: true, healthy: false, detail: "connect ECONNREFUSED" });
  });
});

describe("/integrations/sandbox/jobs and submit", () => {
  it("lists submissions as jobs", async () => {
    const sandbox = fakeSandbox({ "GET /api/submissions": () => Response.json([submission()]) });
    const res = await app.request("/integrations/sandbox/jobs", { headers: AUTH }, await env(sandbox.binding));
    const jobs = (await res.json()) as { sandbox_job_id: string; status: string }[];
    expect(jobs).toEqual([expect.objectContaining({ sandbox_job_id: "sub1", status: "completed" })]);
  });

  it("submit-url creates then analyses, marking the dashboard's sensitive flag", async () => {
    const sandbox = fakeSandbox({
      "POST /api/submissions": async (req) => {
        const body = (await req.json()) as Record<string, unknown>;
        expect(body).toMatchObject({ sampleName: "short.example", source: "m.raj", url: "https://short.example/x", artifact_type: "url", sensitive: true, source_case_id: "CASE-7" });
        return Response.json(submission({ status: "queued", engine_status: null, verdict: null }), { status: 201 });
      },
      "POST /api/submissions/sub1/analyze": () => Response.json(submission()),
    });
    const res = await app.request(
      "/integrations/sandbox/submit-url",
      { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ customer_id: "tenant-a", submitted_by: "m.raj", url: "https://short.example/x", source_case_id: "CASE-7", source_alert_id: "sensitive" }) },
      await env(sandbox.binding)
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as { accepted: boolean; job: { sandbox_job_id: string; verdict: string } };
    expect(body.accepted).toBe(true);
    expect(body.job).toMatchObject({ sandbox_job_id: "sub1", verdict: "malicious" });
    expect(sandbox.seen.map((r) => `${r.method} ${new URL(r.url).pathname}`)).toEqual(["POST /api/submissions", "POST /api/submissions/sub1/analyze"]);
  });

  it("submit-url rejects a missing or relative url before calling upstream", async () => {
    const sandbox = fakeSandbox({});
    const e = await env(sandbox.binding);
    expect((await app.request("/integrations/sandbox/submit-url", { method: "POST", headers: JSON_AUTH, body: "{}" }, e)).status).toBe(400);
    expect((await app.request("/integrations/sandbox/submit-url", { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ url: "not a url" }) }, e)).status).toBe(400);
    expect(sandbox.seen).toHaveLength(0);
  });

  it("submit-file forwards the upload as multipart with the file's name as sampleName", async () => {
    const sandbox = fakeSandbox({
      "POST /api/submissions": async (req) => {
        const form = await req.formData();
        expect(form.get("sampleName")).toBe("invoice.exe");
        expect(form.get("source")).toBe("analyst");
        expect(form.get("sensitive")).toBe("false");
        expect((form.get("file") as File).name).toBe("invoice.exe");
        return Response.json(submission({ id: "sub2", artifact_type: "exe", fileName: "invoice.exe", url: "" }), { status: 201 });
      },
      "POST /api/submissions/sub2/analyze": () => Response.json(submission({ id: "sub2", artifact_type: "exe", fileName: "invoice.exe", url: "", selected_engine: "cape", engine_status: "submitted", verdict: null })),
    });
    const form = new FormData();
    form.append("file", new File(["MZ"], "invoice.exe"));
    form.append("submitted_by", "analyst");
    const res = await app.request("/integrations/sandbox/submit-file", { method: "POST", headers: AUTH, body: form }, await env(sandbox.binding));
    expect(res.status).toBe(200);
    expect(((await res.json()) as { job: { status: string; artefact_name: string } }).job).toMatchObject({ status: "running", artefact_name: "invoice.exe" });
  });

  it("relays an upstream failure as 502 with the upstream detail", async () => {
    const sandbox = fakeSandbox({ "POST /api/submissions": () => new Response('{"error":"sampleName and source are required."}', { status: 400 }) });
    const res = await app.request("/integrations/sandbox/submit-url", { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ url: "https://x.example/" }) }, await env(sandbox.binding));
    expect(res.status).toBe(502);
    expect(((await res.json()) as { detail: string }).detail).toContain("sampleName");
  });

  it("cancel deletes the submission upstream", async () => {
    const sandbox = fakeSandbox({ "DELETE /api/submissions/sub1": () => Response.json({ deleted: true }) });
    const res = await app.request("/integrations/sandbox/jobs/sub1/cancel", { method: "POST", headers: AUTH }, await env(sandbox.binding));
    expect(await res.json()).toEqual({ cancelled: true, id: "sub1" });
  });

  it("falls back to SANDBOX_API_URL over public fetch when the binding is absent", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json([]));
    try {
      const res = await app.request("/integrations/sandbox/jobs", { headers: AUTH }, await env(undefined, { SANDBOX_API_URL: "https://sandbox-api.example.workers.dev/" }));
      expect(await res.json()).toEqual([]);
      const called = fetchSpy.mock.calls[0][0] as Request;
      expect(called.url).toBe("https://sandbox-api.example.workers.dev/api/submissions");
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
