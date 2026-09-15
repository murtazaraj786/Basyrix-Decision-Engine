import { beforeEach, describe, expect, it, vi } from "vitest";
import { app, JOB_LEASE_SECONDS, registryOptions, runMaintenance } from "../src/index";
import type { Env } from "../src/env";
import { _resetSchemaForTests } from "../src/store";
import { createApiKey, hashApiKey } from "../../../../services/shared/auth";
import { FakeAuthD1 } from "./fake-auth-d1";
import { FakeD1 } from "./fake-d1";
import type { BrowserLike, PageLike } from "../src/engines/browser";

const CUSTOMER_KEY = "tenant-a-key";
const AUTH = { "X-Api-Key": CUSTOMER_KEY };
const JSON_AUTH = { "content-type": "application/json", "X-Api-Key": CUSTOMER_KEY };
const POLLER = { "content-type": "application/json", "x-api-key": "poller-secret" };

async function seedAuthDb(): Promise<D1Database> {
  const db = new FakeAuthD1() as unknown as D1Database;
  await createApiKey(db, { tenant_id: "tenant-a", key_hash: await hashApiKey(CUSTOMER_KEY), label: "customer", roles: ["customer"] });
  return db;
}

async function testEnv(db: FakeD1, overrides: Partial<Env> = {}): Promise<Env> {
  return {
    SANDBOX_DB: db as unknown as D1Database,
    AUTH_DB: await seedAuthDb(),
    JWT_SIGNING_SECRET: "test-signing-secret-at-least-32-chars-long",
    SANDBOX_ENGINE_MODE: "real",
    ...overrides,
  } as Env;
}

/** A scripted stand-in for Browser Run so the analyze path can run end to end. */
function installFakeBrowser(script: { title?: string; finalUrl?: string; password?: boolean } = {}) {
  const page: PageLike = {
    on: vi.fn() as unknown as PageLike["on"],
    setUserAgent: async () => {},
    setViewport: async () => {},
    goto: async () => ({ status: () => 200 }),
    url: () => script.finalUrl ?? "https://landing.example/",
    title: async () => script.title ?? "Landing",
    evaluate: async () => (script.password ? [{ action: "", method: "post", inputs: [{ type: "password", name: "p" }] }] : []),
    screenshot: async () => "aGVsbG8=",
    cookies: async () => [],
  };
  const close = vi.fn(async () => {});
  const browser: BrowserLike = { newPage: async () => page, close };
  registryOptions.browserLauncher = async () => browser;
  return { close };
}

beforeEach(() => {
  _resetSchemaForTests();
  delete registryOptions.browserLauncher;
});

async function createSubmission(env: Env, body: Record<string, unknown>) {
  const res = await app.request("/api/submissions", { method: "POST", headers: JSON_AUTH, body: JSON.stringify(body) }, env);
  expect(res.status).toBe(201);
  return (await res.json()) as { id: string; artifact_type: string; sha256: string };
}

describe("health and status", () => {
  it("GET /health needs no auth", async () => {
    const res = await app.request("/health", {}, await testEnv(new FakeD1()));
    expect(await res.json()).toEqual({ status: "ok", service: "sandbox-api" });
  });

  it("GET /api/engines/status is secret-free and reflects config", async () => {
    const env = await testEnv(new FakeD1(), { BROWSER_ENABLED: "true", BROWSER: {} as Fetcher, CAPE_ENABLED: "true", CAPE_POLLER_KEY: "poller-secret" });
    const res = await app.request("/api/engines/status", { headers: AUTH }, env);
    const body = (await res.json()) as { engines: { name: string; configured: boolean }[] };
    expect(body.engines.map((e) => [e.name, e.configured])).toEqual([
      ["localMockEngine", true],
      ["browser", true],
      ["assemblyline", false],
      ["cape", true],
    ]);
    expect(JSON.stringify(body)).not.toContain("poller-secret");
  });

  it("rejects an unauthenticated write and a bad key", async () => {
    const env = await testEnv(new FakeD1());
    const anon = await app.request("/api/submissions", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }, env);
    expect(anon.status).toBe(401);
    const wrong = await app.request("/api/submissions", { headers: { "X-Api-Key": "nope" } }, env);
    expect(wrong.status).toBe(401);
  });
});

describe("submissions", () => {
  it("requires sampleName and source", async () => {
    const res = await app.request("/api/submissions", { method: "POST", headers: JSON_AUTH, body: JSON.stringify({ sampleName: "x" }) }, await testEnv(new FakeD1()));
    expect(res.status).toBe(400);
  });

  it("creates a URL submission and lists it for the tenant", async () => {
    const env = await testEnv(new FakeD1());
    const created = await createSubmission(env, { sampleName: "phish", source: "manual", url: "https://short.example/x" });
    expect(created.artifact_type).toBe("url");
    const list = await app.request("/api/submissions", { headers: AUTH }, env);
    const items = (await list.json()) as { id: string; tenant_id: string; status: string }[];
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ id: created.id, tenant_id: "tenant-a", status: "queued" });
  });

  it("hashes an uploaded file and keeps only its description, never the bytes", async () => {
    const db = new FakeD1();
    const env = await testEnv(db);
    const form = new FormData();
    form.append("sampleName", "invoice");
    form.append("source", "mail-gateway");
    form.append("file", new File(["MZ fake payload"], "invoice.exe", { type: "application/x-msdownload" }));
    const res = await app.request("/api/submissions", { method: "POST", headers: AUTH, body: form }, env);
    expect(res.status).toBe(201);
    const created = (await res.json()) as { artifact_type: string; sha256: string; fileName: string; fileSizeBytes: number };
    expect(created.artifact_type).toBe("exe");
    expect(created.fileName).toBe("invoice.exe");
    expect(created.fileSizeBytes).toBe(15);
    expect(created.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(db.submissions)).not.toContain("fake payload");
  });

  it("mock mode: analyze routes to localMockEngine and reports the documented shape", async () => {
    const env = await testEnv(new FakeD1(), { SANDBOX_ENGINE_MODE: "mock" });
    const created = await createSubmission(env, { sampleName: "t", source: "manual", url: "https://example.com" });
    const res = await app.request(`/api/submissions/${created.id}/analyze`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.selected_engine).toBe("localMockEngine");
    expect(body.routing_reason).toBe("sandbox_engine_mode_is_mock");
    expect(body.fallback_used).toBe(false);
    expect(body.verdict).toBe("suspicious");
    expect(body.confidence).toBe(55);
    expect(body.status).toBe("analyzed");
  });

  it("real mode with nothing configured falls back to mock with the reason recorded", async () => {
    const env = await testEnv(new FakeD1());
    const created = await createSubmission(env, { sampleName: "t", source: "manual", url: "https://example.com" });
    const res = await app.request(`/api/submissions/${created.id}/analyze`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.selected_engine).toBe("localMockEngine");
    expect(body.fallback_used).toBe(true);
    expect(body.blocked_reason).toBe("browser_not_configured");
  });

  it("sensitive URL never reaches the browser engine unless external submission is allowed", async () => {
    installFakeBrowser();
    const env = await testEnv(new FakeD1(), { BROWSER_ENABLED: "true", BROWSER: {} as Fetcher });
    const created = await createSubmission(env, { sampleName: "t", source: "manual", url: "https://example.com", sensitive: true });
    const res = await app.request(`/api/submissions/${created.id}/analyze`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.selected_engine).toBe("localMockEngine");
    expect(body.blocked_reason).toBe("sensitive_external_submission_disabled");
  });

  it("detonates a URL through the browser engine and serves the screenshot as evidence", async () => {
    const { close } = installFakeBrowser({ title: "Microsoft Office sign in", finalUrl: "https://evil.example/office", password: true });
    const env = await testEnv(new FakeD1(), { BROWSER_ENABLED: "true", BROWSER: {} as Fetcher });
    const created = await createSubmission(env, { sampleName: "phish", source: "manual", url: "https://short.example/x" });
    const res = await app.request(`/api/submissions/${created.id}/analyze`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
    const body = (await res.json()) as { selected_engine: string; engine_status: string; verdict: string; evidence_refs: { storage_path: string; content_type: string }[]; normalized_summary: Record<string, unknown> };
    expect(body.selected_engine).toBe("browser");
    expect(body.engine_status).toBe("completed");
    expect(body.verdict).toBe("malicious");
    expect(body.normalized_summary.final_url).toBe("https://evil.example/office");
    expect(close).toHaveBeenCalledTimes(1);

    const evidence = await app.request(body.evidence_refs[0].storage_path, { headers: AUTH }, env);
    expect(evidence.status).toBe(200);
    expect(evidence.headers.get("content-type")).toBe("image/jpeg");
    expect(new TextDecoder().decode(await evidence.arrayBuffer())).toBe("hello");

    const budget = await app.request("/api/browser/budget", { headers: AUTH }, env);
    expect(await budget.json()).toMatchObject({ captures: 1, inflight: 0, configured: true });
  });

  it("evidence is not served across submissions", async () => {
    installFakeBrowser();
    const env = await testEnv(new FakeD1(), { BROWSER_ENABLED: "true", BROWSER: {} as Fetcher });
    const a = await createSubmission(env, { sampleName: "a", source: "manual", url: "https://a.example/" });
    const b = await createSubmission(env, { sampleName: "b", source: "manual", url: "https://b.example/" });
    const analyzed = (await (await app.request(`/api/submissions/${a.id}/analyze`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env)).json()) as { evidence_refs: { evidence_id: string }[] };
    const cross = await app.request(`/api/submissions/${b.id}/evidence/${analyzed.evidence_refs[0].evidence_id}`, { headers: AUTH }, env);
    expect(cross.status).toBe(404);
  });

  it("DELETE purges engine-side results and the queue item", async () => {
    installFakeBrowser();
    const db = new FakeD1();
    const env = await testEnv(db, { BROWSER_ENABLED: "true", BROWSER: {} as Fetcher });
    const created = await createSubmission(env, { sampleName: "a", source: "manual", url: "https://a.example/" });
    await app.request(`/api/submissions/${created.id}/analyze`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
    expect(db.browserResults).toHaveLength(1);
    const res = await app.request(`/api/submissions/${created.id}`, { method: "DELETE", headers: AUTH }, env);
    expect((await res.json()) as object).toMatchObject({ deleted: true, id: created.id });
    expect(db.browserResults).toHaveLength(0);
    expect(db.evidence).toHaveLength(0);
    expect(db.submissions).toHaveLength(0);
  });
});

describe("CAPE poll queue", () => {
  const capeEnv = { CAPE_ENABLED: "true", CAPE_POLLER_KEY: "poller-secret" };

  it("an exe submission is queued; the poller claims it, reports, and task-status pulls the verdict in", async () => {
    const env = await testEnv(new FakeD1(), capeEnv);
    const created = await createSubmission(env, { sampleName: "dropper", source: "edr", artifact_type: "exe", sha256: "abc" });
    const analyzed = (await (await app.request(`/api/submissions/${created.id}/analyze`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env)).json()) as Record<string, unknown>;
    expect(analyzed.selected_engine).toBe("cape");
    expect(analyzed.engine_status).toBe("submitted");
    expect(analyzed.verdict).toBeNull();

    // Wrong key: nothing leaves the queue.
    expect((await app.request("/jobs/claim", { method: "POST", headers: { "content-type": "application/json", "x-api-key": "wrong" }, body: "{}" }, env)).status).toBe(401);

    const claim = await app.request("/jobs/claim", { method: "POST", headers: POLLER, body: JSON.stringify({ worker_id: "lab-box" }) }, env);
    expect(claim.status).toBe(200);
    const { job, lease_seconds } = (await claim.json()) as { job: { id: string; payload: { sha256: string } }; lease_seconds: number };
    expect(job.payload.sha256).toBe("abc");
    expect(lease_seconds).toBe(JOB_LEASE_SECONDS);

    // Nothing else pending.
    expect((await app.request("/jobs/claim", { method: "POST", headers: POLLER, body: "{}" }, env)).status).toBe(204);

    const status = (await (await app.request(`/api/submissions/${created.id}/task-status`, { headers: AUTH }, env)).json()) as Record<string, unknown>;
    expect(status.status).toBe("running");

    const report = await app.request(`/jobs/${job.id}/result`, { method: "POST", headers: POLLER, body: JSON.stringify({ status: "completed", result: { verdict: "malicious", confidence: 91, summary: "ransomware behaviour" } }) }, env);
    expect(report.status).toBe(200);
    // A second report for a job no longer leased is refused, not silently overwritten.
    expect((await app.request(`/jobs/${job.id}/result`, { method: "POST", headers: POLLER, body: JSON.stringify({ status: "completed", result: {} }) }, env)).status).toBe(409);

    const refreshed = (await (await app.request(`/api/submissions/${created.id}/task-status`, { headers: AUTH }, env)).json()) as Record<string, unknown>;
    expect(refreshed.status).toBe("completed");
    const sub = (await (await app.request(`/api/submissions/${created.id}`, { headers: AUTH }, env)).json()) as Record<string, unknown>;
    expect(sub.verdict).toBe("malicious");
    expect(sub.confidence).toBe(91);
    expect(sub.engine_status).toBe("completed");
  });

  it("maintenance requeues an expired lease and fails it after max attempts", async () => {
    const db = new FakeD1();
    const env = await testEnv(db, capeEnv);
    const created = await createSubmission(env, { sampleName: "x", source: "edr", artifact_type: "exe" });
    await app.request(`/api/submissions/${created.id}/analyze`, { method: "POST", headers: JSON_AUTH, body: "{}" }, env);
    await app.request("/jobs/claim", { method: "POST", headers: POLLER, body: "{}" }, env);
    db.jobs[0].lease_expires_at = "2000-01-01T00:00:00.000Z";
    expect(await runMaintenance(env)).toMatchObject({ requeued: 1, failed: 0 });
    expect(db.jobs[0].status).toBe("pending");
    db.jobs[0].attempts = 3;
    await app.request("/jobs/claim", { method: "POST", headers: POLLER, body: "{}" }, env);
    db.jobs[0].lease_expires_at = "2000-01-01T00:00:00.000Z";
    expect(await runMaintenance(env)).toMatchObject({ requeued: 0, failed: 1 });
    expect(db.jobs[0].status).toBe("failed");
  });
});
