import { beforeEach, describe, expect, it, vi } from "vitest";
import { getEngineConfig } from "../src/config";
import { assessCapture, BrowserEngine, captureUrl, type BrowserLike, type CaptureResult, type FormInfo, type PageLike } from "../src/engines/browser";
import type { EngineContext } from "../src/engines/types";
import type { Env } from "../src/env";
import { _resetSchemaForTests, getBrowserBudget, releaseBrowserSlot, reserveBrowserSlot, resetStaleInflight } from "../src/store";
import { FakeD1 } from "./fake-d1";

/**
 * The Browser Run engine without a browser. captureUrl() takes a launcher, so a scripted fake page
 * stands in for Chrome; assessCapture() is pure. What matters most here is the cost posture:
 * browser.close() on every path, and the budget gate refusing work before a launch ever happens.
 */

interface FakePageScript {
  finalUrl?: string;
  status?: number;
  title?: string;
  forms?: FormInfo[];
  hops?: { url: string; status: number }[];
  requests?: string[];
  cookies?: number;
  gotoThrows?: string;
}

function fakeBrowser(script: FakePageScript = {}) {
  const close = vi.fn(async () => {});
  const page: PageLike = {
    on: vi.fn((event: string, handler: (x: never) => void) => {
      if (event === "request") {
        for (const u of script.requests ?? []) handler({ url: () => u, isNavigationRequest: () => false } as never);
      }
      if (event === "response") {
        for (const hop of script.hops ?? []) {
          handler({ url: () => hop.url, status: () => hop.status, request: () => ({ url: () => hop.url, isNavigationRequest: () => true }) } as never);
        }
      }
    }) as unknown as PageLike["on"],
    setUserAgent: vi.fn(async () => {}),
    setViewport: vi.fn(async () => {}),
    goto: vi.fn(async () => {
      if (script.gotoThrows) throw new Error(script.gotoThrows);
      return { status: () => script.status ?? 200 };
    }),
    url: () => script.finalUrl ?? "https://example.com/",
    title: async () => script.title ?? "Example",
    evaluate: async () => script.forms ?? [],
    screenshot: vi.fn(async () => "aGVsbG8="),
    cookies: async () => new Array(script.cookies ?? 0).fill({}),
  };
  const browser: BrowserLike = { newPage: async () => page, close };
  return { browser, close, page, launch: vi.fn(async () => browser) };
}

const PASSWORD_FORM = [{ action: "https://evil.example/post", method: "post", inputs: [{ type: "email", name: "u" }, { type: "password", name: "p" }] }];

describe("captureUrl", () => {
  it("records the redirect chain, forms, hosts, cookies and a screenshot", async () => {
    const { launch, close } = fakeBrowser({
      finalUrl: "https://landing.example/login",
      hops: [{ url: "https://short.example/x", status: 302 }, { url: "https://landing.example/login", status: 200 }],
      requests: ["https://landing.example/login", "https://cdn.example/app.js"],
      forms: PASSWORD_FORM,
      cookies: 3,
      title: "Sign in",
    });
    const result = await captureUrl(launch, "https://short.example/x", { timeoutMs: 1000 });
    expect(result.error).toBeNull();
    expect(result.final_url).toBe("https://landing.example/login");
    expect(result.redirect_chain).toHaveLength(2);
    expect(result.contacted_hosts).toEqual(["cdn.example", "landing.example"]);
    expect(result.requests_count).toBe(2);
    expect(result.credential_field_detected).toBe(true);
    expect(result.cookies_set).toBe(3);
    expect(result.screenshot_b64).toBe("aGVsbG8=");
    expect(close).toHaveBeenCalledTimes(1);
  });

  it("closes the browser even when navigation throws, and reports the error", async () => {
    const { launch, close } = fakeBrowser({ gotoThrows: "Navigation timeout of 1000 ms exceeded" });
    const result = await captureUrl(launch, "https://slow.example/", { timeoutMs: 1000 });
    expect(result.error).toContain("timeout");
    expect(result.screenshot_b64).toBeNull();
    expect(close).toHaveBeenCalledTimes(1);
  });

  it("reports a launch failure without throwing", async () => {
    const launch = vi.fn(async () => {
      throw new Error("429 browser limit");
    });
    const result = await captureUrl(launch, "https://example.com/", { timeoutMs: 1000 });
    expect(result.error).toBe("429 browser limit");
  });
});

function capture(overrides: Partial<CaptureResult>): CaptureResult {
  return {
    input_url: "https://example.com/",
    final_url: "https://example.com/",
    http_status: 200,
    title: "Example",
    redirect_chain: [{ url: "https://example.com/", status: 200 }],
    contacted_hosts: ["example.com"],
    requests_count: 1,
    detected_forms: [],
    credential_field_detected: false,
    cookies_set: 0,
    screenshot_b64: null,
    duration_ms: 500,
    error: null,
    ...overrides,
  };
}

describe("assessCapture", () => {
  it("a plain page with no forms is clean", () => {
    const a = assessCapture(capture({}));
    expect(a.verdict).toBe("clean");
    expect(a.findings).toEqual([]);
  });

  it("a Microsoft-branded credential form on an unrelated host is malicious", () => {
    const a = assessCapture(
      capture({
        input_url: "https://bit.example/abc",
        final_url: "https://secure-login-verify.example/office",
        title: "Microsoft Office 365 - Sign in",
        detected_forms: PASSWORD_FORM,
        credential_field_detected: true,
        redirect_chain: [{ url: "https://bit.example/abc", status: 302 }, { url: "https://secure-login-verify.example/office", status: 200 }],
      })
    );
    expect(a.verdict).toBe("malicious");
    expect(a.findings).toEqual(expect.arrayContaining(["credential_form", "brand_impersonation:microsoft", "cross_host_redirect", "form_posts_offsite"]));
    expect(a.confidence).toBeGreaterThanOrEqual(70);
  });

  it("the same brand on its own domain is not impersonation", () => {
    const a = assessCapture(
      capture({
        input_url: "https://login.microsoftonline.com/",
        final_url: "https://login.microsoftonline.com/common/oauth2",
        title: "Sign in to your Microsoft account",
        detected_forms: [{ action: "https://login.microsoftonline.com/common/login", method: "post", inputs: [{ type: "password", name: "passwd" }] }],
        credential_field_detected: true,
      })
    );
    expect(a.findings).not.toContain("brand_impersonation:microsoft");
    expect(a.findings).not.toContain("form_posts_offsite");
    expect(a.verdict).toBe("suspicious"); // a credential form alone is worth a look, not an alarm
  });

  it("an IP-literal host with a credential form over http scores high", () => {
    const a = assessCapture(capture({ input_url: "http://203.0.113.9/l", final_url: "http://203.0.113.9/l", detected_forms: PASSWORD_FORM, credential_field_detected: true }));
    expect(a.findings).toEqual(expect.arrayContaining(["credential_form", "credential_form_over_http", "ip_literal_host"]));
    expect(a.verdict).toBe("malicious");
  });

  it("a failed capture with nothing rendered is unknown", () => {
    expect(assessCapture(capture({ final_url: "", error: "boom" })).verdict).toBe("unknown");
  });
});

describe("browser budget gate", () => {
  const limits = { dailyBudgetSeconds: 100, maxInflight: 2, captureTimeoutMs: 25_000 };
  let db: FakeD1;
  let d1: D1Database;
  beforeEach(() => {
    _resetSchemaForTests();
    db = new FakeD1();
    d1 = db as unknown as D1Database;
  });

  it("admits up to maxInflight and then refuses on concurrency", async () => {
    expect(await reserveBrowserSlot(d1, "2026-09-15", limits)).toEqual({ ok: true });
    expect(await reserveBrowserSlot(d1, "2026-09-15", limits)).toEqual({ ok: true });
    expect(await reserveBrowserSlot(d1, "2026-09-15", limits)).toEqual({ ok: false, reason: "browser_concurrency_limit" });
    await releaseBrowserSlot(d1, "2026-09-15", 12);
    expect(await reserveBrowserSlot(d1, "2026-09-15", limits)).toEqual({ ok: true });
  });

  it("charges a full-timeout reservation up front so the day's budget cannot be overrun", async () => {
    // 100 s budget, 25 s reservation: 4 sequential captures of 20 s each use 80 s; the 5th would
    // need 80 + 25 = 105 > 100 and is refused even though only 80 s were actually spent.
    for (let i = 0; i < 4; i += 1) {
      expect(await reserveBrowserSlot(d1, "2026-09-15", limits)).toEqual({ ok: true });
      await releaseBrowserSlot(d1, "2026-09-15", 20);
    }
    expect(await reserveBrowserSlot(d1, "2026-09-15", limits)).toEqual({ ok: false, reason: "browser_budget_exhausted" });
    const budget = await getBrowserBudget(d1, "2026-09-15", limits);
    expect(budget.seconds_used).toBe(80);
    expect(budget.captures).toBe(4);
    expect(budget.remaining_seconds).toBe(20);
  });

  it("a new UTC day starts from zero", async () => {
    for (let i = 0; i < 4; i += 1) {
      await reserveBrowserSlot(d1, "2026-09-15", limits);
      await releaseBrowserSlot(d1, "2026-09-15", 25);
    }
    expect(await reserveBrowserSlot(d1, "2026-09-15", limits)).toMatchObject({ ok: false });
    expect(await reserveBrowserSlot(d1, "2026-09-16", limits)).toEqual({ ok: true });
  });

  it("the cron resets an in-flight counter a crashed invocation left behind", async () => {
    await reserveBrowserSlot(d1, "2026-09-15", limits);
    db.budget[0].updated_at = "2026-09-15T00:00:00.000Z";
    expect(await resetStaleInflight(d1, "2026-09-15T01:00:00.000Z")).toBe(1);
    expect((await getBrowserBudget(d1, "2026-09-15", limits)).inflight).toBe(0);
  });
});

describe("BrowserEngine", () => {
  function engineWith(script: FakePageScript, env: Partial<Env> = {}) {
    _resetSchemaForTests();
    const db = new FakeD1();
    const fake = fakeBrowser(script);
    const full = { BROWSER_ENABLED: "true", BROWSER: {} as Fetcher, BROWSER_CAPTURE_TIMEOUT_MS: "1000", ...env, SANDBOX_DB: db as unknown as D1Database, AUTH_DB: {} as D1Database } as Env;
    const ctx: EngineContext = { env: full, db: full.SANDBOX_DB, cfg: getEngineConfig(full), tenantId: "tenant-a" };
    return { engine: new BrowserEngine(ctx, fake.launch), db, fake, d1: full.SANDBOX_DB };
  }

  it("completes synchronously, persists the summary and screenshot evidence, and releases the slot", async () => {
    const { engine, db, fake, d1 } = engineWith({ finalUrl: "https://evil.example/login", title: "Microsoft sign in", forms: PASSWORD_FORM });
    const submitted = await engine.submit({ artifact_type: "url", url: "https://short.example/q", submission_id: "sub-1" });
    expect(submitted.status).toBe("completed");
    expect(submitted.engine_job_id).toMatch(/^browser-/);
    expect(fake.launch).toHaveBeenCalledTimes(1);
    expect(fake.close).toHaveBeenCalledTimes(1);

    const summary = await engine.getSummary(submitted.engine_job_id!);
    expect(summary.verdict).toBe("malicious");
    expect(summary.final_url).toBe("https://evil.example/login");
    expect(summary).not.toHaveProperty("screenshot_b64"); // the image lives in evidence, not the summary
    const evidence = await engine.getEvidence(submitted.engine_job_id!, "sub-1");
    expect(evidence).toEqual([expect.objectContaining({ evidence_type: "screenshot", content_type: "image/jpeg", storage_path: `/api/submissions/sub-1/evidence/${submitted.engine_job_id}-screenshot` })]);
    expect(db.evidence[0].body_b64).toBe("aGVsbG8=");

    const budget = await getBrowserBudget(d1, new Date().toISOString().slice(0, 10), { dailyBudgetSeconds: 1080, maxInflight: 2 });
    expect(budget.inflight).toBe(0);
    expect(budget.captures).toBe(1);
  });

  it("rejects non-http(s) and malformed URLs before spending any browser time", async () => {
    const { engine, fake } = engineWith({});
    expect((await engine.submit({ artifact_type: "url", url: "javascript:alert(1)" })).status).toBe("invalid_url");
    expect((await engine.submit({ artifact_type: "url", url: "not a url" })).status).toBe("invalid_url");
    expect((await engine.submit({ artifact_type: "url" })).status).toBe("missing_url");
    expect((await engine.submit({ artifact_type: "exe" })).status).toBe("unsupported_artifact_type");
    expect(fake.launch).not.toHaveBeenCalled();
  });

  it("refuses to launch once the daily budget is exhausted", async () => {
    const { engine, fake } = engineWith({}, { BROWSER_DAILY_BUDGET_SECONDS: "1", BROWSER_CAPTURE_TIMEOUT_MS: "5000" });
    const result = await engine.submit({ artifact_type: "url", url: "https://example.com/" });
    expect(result.status).toBe("browser_budget_exhausted");
    expect(fake.launch).not.toHaveBeenCalled();
  });

  it("cleanup removes the result and its evidence", async () => {
    const { engine, db } = engineWith({});
    const { engine_job_id } = await engine.submit({ artifact_type: "url", url: "https://example.com/" });
    expect(db.browserResults).toHaveLength(1);
    expect((await engine.cleanup(engine_job_id!)).cleaned).toBe(true);
    expect(db.browserResults).toHaveLength(0);
    expect(db.evidence).toHaveLength(0);
    expect((await engine.getStatus(engine_job_id!)).status).toBe("not_found");
  });
});
