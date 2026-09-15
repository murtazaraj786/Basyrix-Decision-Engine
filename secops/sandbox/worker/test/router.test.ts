import { beforeEach, describe, expect, it } from "vitest";
import { getEngineConfig, type EngineEnv } from "../src/config";
import { route } from "../src/router";

/**
 * Port of secops/sandbox/tests/engineRouter.test.js. Every assertion on routing_reason,
 * blocked_reason and fallback_used is carried over verbatim; the one deliberate behavioural change
 * is that `url` now routes to the `browser` engine (Browser Run) instead of CAPE, so the URL cases
 * enable the browser engine where the originals enabled CAPE. Lookyloo is gone -- its role is the
 * browser engine's.
 */
let env: EngineEnv;

beforeEach(() => {
  // Default to real mode for routing tests; individual tests override.
  env = { SANDBOX_ENGINE_MODE: "real" };
});

const r = (params: Parameters<typeof route>[0]) => route(params, getEngineConfig(env));

function enableBrowser() {
  env.BROWSER_ENABLED = "true";
  env.BROWSER = {} as Fetcher;
}
function enableCape() {
  env.CAPE_ENABLED = "true";
  env.CAPE_POLLER_KEY = "poller-secret";
}
function enableAssemblyline() {
  env.ASSEMBLYLINE_ENABLED = "true";
  env.ASSEMBLYLINE_BASE_URL = "https://al.internal";
  env.ASSEMBLYLINE_USER = "al-user";
  env.ASSEMBLYLINE_API_KEY = "al-key";
}

describe("Mock mode (SANDBOX_ENGINE_MODE=mock)", () => {
  it("always routes to localMockEngine for URL artifact even if the browser engine is configured", () => {
    env.SANDBOX_ENGINE_MODE = "mock";
    enableBrowser();
    const result = r({ artifact_type: "url" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(false);
    expect(result.routing_reason).toBe("sandbox_engine_mode_is_mock");
  });

  it("always routes to localMockEngine for EXE artifact even if CAPE is configured", () => {
    env.SANDBOX_ENGINE_MODE = "mock";
    enableCape();
    const result = r({ artifact_type: "exe" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.routing_reason).toBe("sandbox_engine_mode_is_mock");
  });

  it("is the default when no mode is set", () => {
    env = {};
    expect(r({ artifact_type: "url" }).routing_reason).toBe("sandbox_engine_mode_is_mock");
  });
});

describe("URL routing (real mode)", () => {
  it("routes URL to the browser engine when enabled and bound", () => {
    enableBrowser();
    const result = r({ artifact_type: "url" });
    expect(result.selected_engine).toBe("browser");
    expect(result.fallback_used).toBe(false);
    expect(result.routing_reason).toBe("artifact_type:url");
  });

  it("falls back to localMockEngine when the browser engine is disabled", () => {
    const result = r({ artifact_type: "url" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe("browser_not_configured");
  });

  it("falls back to localMockEngine when enabled but the BROWSER binding is missing", () => {
    env.BROWSER_ENABLED = "true";
    const result = r({ artifact_type: "url" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe("browser_not_configured");
  });

  it("infers url artifact_type from url field when type is missing", () => {
    enableBrowser();
    expect(r({ url: "https://example.com" }).selected_engine).toBe("browser");
  });
});

describe("EXE / script routing (real mode)", () => {
  const exeTypes = ["exe", "dll", "msi", "docm", "xlsm", "ps1", "js", "vbs", "html", "htm"];

  it.each(exeTypes)("%s routes to CAPE when enabled and configured", (type) => {
    enableCape();
    const result = r({ artifact_type: type });
    expect(result.selected_engine).toBe("cape");
    expect(result.fallback_used).toBe(false);
    expect(result.routing_reason).toBe(`artifact_type:${type}`);
  });

  it("falls back to localMockEngine when CAPE is disabled", () => {
    const result = r({ artifact_type: "exe" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe("cape_not_configured");
  });

  it("CAPE enabled without a poller key is not configured", () => {
    env.CAPE_ENABLED = "true";
    const result = r({ artifact_type: "exe" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.blocked_reason).toBe("cape_not_configured");
  });

  it("infers exe artifact_type from fileName extension", () => {
    enableCape();
    expect(r({ fileName: "invoice.exe" }).selected_engine).toBe("cape");
  });
});

describe("File / hash routing (real mode)", () => {
  const fileTypes = ["file", "pdf", "zip", "hash", "sha256", "unknown"];

  it.each(fileTypes)("%s routes to Assemblyline when enabled and configured", (type) => {
    enableAssemblyline();
    const result = r({ artifact_type: type });
    expect(result.selected_engine).toBe("assemblyline");
    expect(result.fallback_used).toBe(false);
    expect(result.routing_reason).toBe(`artifact_type:${type}`);
  });

  it("falls back to localMockEngine when Assemblyline is disabled", () => {
    const result = r({ artifact_type: "file" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe("assemblyline_not_configured");
  });

  it("falls back when enabled but missing user/api key", () => {
    env.ASSEMBLYLINE_ENABLED = "true";
    env.ASSEMBLYLINE_BASE_URL = "https://al.internal";
    const result = r({ artifact_type: "pdf" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(true);
  });
});

describe("Sensitive artifact handling", () => {
  it("sensitive URL falls back to localMockEngine when ALLOW_EXTERNAL_SUBMISSION=false", () => {
    enableBrowser();
    env.ALLOW_EXTERNAL_SUBMISSION = "false";
    const result = r({ artifact_type: "url", sensitive: true });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe("sensitive_external_submission_disabled");
  });

  it("sensitive URL falls back when ALLOW_EXTERNAL_SUBMISSION is absent", () => {
    enableBrowser();
    const result = r({ artifact_type: "url", sensitive: true });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(true);
  });

  it("sensitive URL uses the browser engine when ALLOW_EXTERNAL_SUBMISSION=true", () => {
    enableBrowser();
    env.ALLOW_EXTERNAL_SUBMISSION = "true";
    const result = r({ artifact_type: "url", sensitive: true });
    expect(result.selected_engine).toBe("browser");
    expect(result.fallback_used).toBe(false);
  });

  it("non-sensitive URL uses the browser engine regardless of ALLOW_EXTERNAL_SUBMISSION", () => {
    enableBrowser();
    env.ALLOW_EXTERNAL_SUBMISSION = "false";
    expect(r({ artifact_type: "url", sensitive: false }).selected_engine).toBe("browser");
  });

  it('accepts sensitive as the string "true"', () => {
    enableBrowser();
    env.ALLOW_EXTERNAL_SUBMISSION = "false";
    const result = r({ artifact_type: "url", sensitive: "true" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(true);
  });
});

describe("requested_engine override (real mode)", () => {
  it("honours requested_engine when it is configured", () => {
    enableCape();
    const result = r({ artifact_type: "url", requested_engine: "cape" });
    expect(result.selected_engine).toBe("cape");
    expect(result.routing_reason).toBe("requested_engine:cape");
    expect(result.fallback_used).toBe(false);
  });

  it("requested but disabled engine falls back to localMockEngine", () => {
    const result = r({ artifact_type: "url", requested_engine: "cape" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe("cape_not_configured");
  });

  it("ignores invalid requested_engine and routes by artifact_type", () => {
    enableCape();
    const result = r({ artifact_type: "exe", requested_engine: "unknown_engine" });
    expect(result.selected_engine).toBe("cape");
    expect(result.routing_reason).toBe("artifact_type:exe");
  });

  it("can override to localMockEngine via requested_engine", () => {
    enableBrowser();
    const result = r({ artifact_type: "url", requested_engine: "localMockEngine" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.routing_reason).toBe("requested_engine:localMockEngine");
    expect(result.fallback_used).toBe(false);
  });
});

describe("Unknown artifact type handling (real mode)", () => {
  it("unrecognised artifact type defaults to DEFAULT_ENGINE when that is localMockEngine", () => {
    env.DEFAULT_ENGINE = "localMockEngine";
    const result = r({ artifact_type: "iso" });
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(false);
  });

  it("handles missing artifact_type gracefully (infers unknown -> assemblyline group)", () => {
    enableAssemblyline();
    expect(r({}).selected_engine).toBe("assemblyline");
  });

  it("missing artifact_type with no engines configured falls back to localMockEngine", () => {
    const result = r({});
    expect(result.selected_engine).toBe("localMockEngine");
    expect(result.fallback_used).toBe(true);
  });
});
