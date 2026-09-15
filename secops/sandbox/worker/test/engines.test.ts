import { beforeEach, describe, expect, it } from "vitest";
import { getEngineConfig, type EngineEnv } from "../src/config";
import { AssemblylineEngine } from "../src/engines/assemblyline";
import { BrowserEngine } from "../src/engines/browser";
import { CapeEngine } from "../src/engines/cape";
import { getEngine, listEngines } from "../src/engines";
import { LocalMockEngine } from "../src/engines/mock";
import type { EngineContext } from "../src/engines/types";
import type { Env } from "../src/env";
import { _resetSchemaForTests, claimJob, completeJob, getJob } from "../src/store";
import { FakeD1 } from "./fake-d1";

/** Port of secops/sandbox/tests/engines.test.js (registry + mock lifecycle + disabled-engine
 * contract), plus the CAPE poll-queue behaviour that replaced the old REST adapter. */

function ctx(env: EngineEnv = {}, db = new FakeD1()): EngineContext {
  const full = { ...env, SANDBOX_DB: db as unknown as D1Database, AUTH_DB: {} as D1Database } as Env;
  return { env: full, db: full.SANDBOX_DB, cfg: getEngineConfig(full), tenantId: "tenant-a" };
}

beforeEach(() => _resetSchemaForTests());

describe("Engine registry", () => {
  it("returns localMockEngine for an unknown name", () => {
    expect(getEngine("nonexistent_engine", ctx()).name).toBe("localMockEngine");
  });
  it.each(["localMockEngine", "browser", "assemblyline", "cape"])("returns %s by name", (name) => {
    expect(getEngine(name, ctx()).name).toBe(name);
  });
  it("lists all four engines", () => {
    expect(listEngines()).toEqual(["localMockEngine", "browser", "assemblyline", "cape"]);
  });
});

describe("LocalMockEngine", () => {
  let engine: LocalMockEngine;
  beforeEach(() => {
    engine = new LocalMockEngine();
  });

  it("submit returns an engine_job_id and submitted status", async () => {
    const result = await engine.submit({ artifact_type: "url", url: "https://example.com" });
    expect(result.engine_job_id).toMatch(/^mock-/);
    expect(result.status).toBe("submitted");
    expect(result.engine).toBe("localMockEngine");
  });

  it("each submit returns a unique engine_job_id", async () => {
    const a = await engine.submit({ artifact_type: "url" });
    const b = await engine.submit({ artifact_type: "url" });
    expect(a.engine_job_id).not.toBe(b.engine_job_id);
  });

  it("getStatus returns a known status for a submitted job and not_found otherwise", async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: "url" });
    expect(["submitted", "running", "completed"]).toContain((await engine.getStatus(engine_job_id!)).status);
    expect((await engine.getStatus("nope")).status).toBe("not_found");
  });

  it("getSummary returns the normalized structure", async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: "hash", sha256: "deadbeef" });
    const summary = await engine.getSummary(engine_job_id!);
    expect(summary.engine).toBe("localMockEngine");
    expect(summary.status).toBe("completed");
    expect(summary.verdict).toBe("suspicious");
    expect(summary.confidence).toBe(55);
    expect(summary.evidence_refs[0]).toMatchObject({ evidence_id: "mock-screenshot-1", evidence_type: "screenshot" });
    expect((await engine.getSummary("nope")).error).toBe("job_not_found");
  });

  it("getEvidence, cancel and cleanup follow the mock contract", async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: "url" });
    expect((await engine.getEvidence(engine_job_id!)).length).toBeGreaterThan(0);
    expect(await engine.getEvidence("nope")).toEqual([]);
    expect((await engine.cancel(engine_job_id!)).cancelled).toBe(true);
    expect((await engine.getStatus(engine_job_id!)).status).toBe("not_found");
    expect((await engine.cancel("nope")).reason).toBe("job_not_found");
    expect((await engine.cleanup("anything")).cleaned).toBe(true);
  });

  it("capabilities report no real execution and no config", async () => {
    const caps = await engine.capabilities();
    expect(caps.real_execution).toBe(false);
    expect(caps.requires_config).toBe(false);
    expect(caps.supported_artifact_types).toEqual(expect.arrayContaining(["url", "exe"]));
  });
});

describe("Disabled engines return controlled errors", () => {
  const cases = [
    { label: "browser", make: () => new BrowserEngine(ctx()) },
    { label: "assemblyline", make: () => new AssemblylineEngine(ctx()) },
    { label: "cape", make: () => new CapeEngine(ctx()) },
  ];

  for (const { label, make } of cases) {
    describe(`${label} (disabled)`, () => {
      it("submit returns engine_not_configured", async () => {
        const result = await make().submit({ artifact_type: "url", url: "https://example.com" });
        expect(result.status).toBe("engine_not_configured");
        expect(result.engine_job_id).toBeNull();
      });
      it("getStatus / getSummary / getEvidence are controlled", async () => {
        const engine = make();
        expect((await engine.getStatus("any")).status).toBe("engine_not_configured");
        expect((await engine.getSummary("any")).error).toBe("engine_not_configured");
        expect(await engine.getEvidence("any")).toEqual([]);
      });
      it("capabilities reports enabled:false, configured:false", async () => {
        const caps = await make().capabilities();
        expect(caps.enabled).toBe(false);
        expect(caps.configured).toBe(false);
      });
    });
  }
});

describe("Enabled but incompletely configured engines", () => {
  it("browser enabled with no BROWSER binding is not configured", async () => {
    const engine = new BrowserEngine(ctx({ BROWSER_ENABLED: "true" }));
    expect((await engine.submit({ artifact_type: "url", url: "https://example.com" })).status).toBe("engine_not_configured");
    const caps = await engine.capabilities();
    expect(caps.enabled).toBe(true);
    expect(caps.configured).toBe(false);
  });

  it("CAPE enabled without a poller key is not configured", async () => {
    const engine = new CapeEngine(ctx({ CAPE_ENABLED: "true" }));
    expect((await engine.submit({ artifact_type: "exe" })).status).toBe("engine_not_configured");
  });

  it("Assemblyline enabled but missing user/api key is not configured", async () => {
    const engine = new AssemblylineEngine(ctx({ ASSEMBLYLINE_ENABLED: "true", ASSEMBLYLINE_BASE_URL: "https://al.internal" }));
    expect((await engine.submit({ artifact_type: "file" })).status).toBe("engine_not_configured");
  });
});

describe("CapeEngine poll queue", () => {
  const capeEnv: EngineEnv = { CAPE_ENABLED: "true", CAPE_POLLER_KEY: "poller-secret" };

  it("submit enqueues a pending job carrying hash and metadata, never bytes", async () => {
    const db = new FakeD1();
    const engine = new CapeEngine(ctx(capeEnv, db));
    const result = await engine.submit({ artifact_type: "exe", sha256: "abc123", fileName: "invoice.exe", fileSizeBytes: 42, submission_id: "sub-1" });
    expect(result.status).toBe("submitted");
    expect(result.engine_job_id).toMatch(/^cape-/);
    const job = await getJob(db as unknown as D1Database, result.engine_job_id!);
    expect(job?.status).toBe("pending");
    expect(job?.payload).toMatchObject({ artifact_type: "exe", sha256: "abc123", fileName: "invoice.exe", fileSizeBytes: 42 });
    expect(JSON.stringify(job)).not.toContain("body");
    expect((await engine.getStatus(result.engine_job_id!)).status).toBe("submitted");
  });

  it("a claimed job reads as running; a completed one yields the poller's verdict", async () => {
    const db = new FakeD1();
    const d1 = db as unknown as D1Database;
    const engine = new CapeEngine(ctx(capeEnv, db));
    const { engine_job_id } = await engine.submit({ artifact_type: "dll", sha256: "x" });
    const claimed = await claimJob(d1, "lab-box", 900);
    expect(claimed?.id).toBe(engine_job_id);
    expect((await engine.getStatus(engine_job_id!)).status).toBe("running");
    expect((await engine.getSummary(engine_job_id!)).error).toBe("not_completed");

    expect(await completeJob(d1, engine_job_id!, "completed", { verdict: "malicious", confidence: 97, malscore: 9.7, summary: "3 signature(s) matched", report_url: "http://lab/analysis/2" })).toBe(true);
    const summary = await engine.getSummary(engine_job_id!);
    expect(summary.verdict).toBe("malicious");
    expect(summary.confidence).toBe(97);
    expect(summary.malscore).toBe(9.7);
    expect(summary.report_url).toBe("http://lab/analysis/2");
  });

  it("cancel only works while pending; cleanup removes the job", async () => {
    const db = new FakeD1();
    const d1 = db as unknown as D1Database;
    const engine = new CapeEngine(ctx(capeEnv, db));
    const a = await engine.submit({ artifact_type: "exe" });
    expect((await engine.cancel(a.engine_job_id!)).cancelled).toBe(true);
    const b = await engine.submit({ artifact_type: "exe" });
    await claimJob(d1, "lab-box", 900);
    expect((await engine.cancel(b.engine_job_id!)).reason).toBe("job_not_pending");
    expect((await engine.cleanup(b.engine_job_id!)).cleaned).toBe(true);
    expect(await getJob(d1, b.engine_job_id!)).toBeNull();
  });
});
