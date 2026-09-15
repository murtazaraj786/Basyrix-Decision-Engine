/**
 * Centralised, safely-parsed engine configuration -- a port of secops/sandbox/config/engineConfig.js
 * reading from the Worker's env bindings instead of process.env. Read on every call, never cached:
 * the routing tests flip flags between cases and expect the change to take effect immediately.
 *
 * Secrets are returned by getEngineConfig() for the adapters' use but MUST NOT be exposed through
 * any HTTP response -- buildEnginesStatus() is the public, secret-free view.
 */
import type { Env } from "./env";

export type EngineEnv = Omit<Env, "SANDBOX_DB" | "AUTH_DB">;

export function parseBool(value: string | undefined, defaultValue = false): boolean {
  if (value === undefined || value === null || String(value).trim() === "") return defaultValue;
  return ["true", "1", "yes", "on"].includes(String(value).trim().toLowerCase());
}

export function parseIntSafe(value: string | undefined, defaultValue: number): number {
  const n = parseInt(value ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : defaultValue;
}

function trimUrl(value: string | undefined): string {
  return (value ?? "").trim().replace(/\/$/, "");
}

export interface BrowserConfig {
  enabled: boolean;
  /** Whether the BROWSER binding is actually present -- enabled without a binding is not configured. */
  bindingPresent: boolean;
  dailyBudgetSeconds: number;
  maxInflight: number;
  captureTimeoutMs: number;
}

export interface EngineConfig {
  mode: string;
  defaultEngine: string;
  allowExternalSubmission: boolean;
  browser: BrowserConfig;
  assemblyline: { enabled: boolean; baseUrl: string; user: string; apiKey: string };
  cape: { enabled: boolean; pollerKeyPresent: boolean };
}

export const ENGINE_NAMES = ["localMockEngine", "browser", "assemblyline", "cape"] as const;
export type EngineName = (typeof ENGINE_NAMES)[number];

export function getEngineConfig(env: EngineEnv): EngineConfig {
  return {
    mode: (env.SANDBOX_ENGINE_MODE ?? "mock").trim().toLowerCase(),
    defaultEngine: env.DEFAULT_ENGINE ?? "localMockEngine",
    allowExternalSubmission: parseBool(env.ALLOW_EXTERNAL_SUBMISSION, false),
    browser: {
      enabled: parseBool(env.BROWSER_ENABLED, false),
      bindingPresent: Boolean(env.BROWSER),
      // 18 min/day x 31 days = 9.3 h -- under the 10 browser-hours/month the plan includes.
      dailyBudgetSeconds: parseIntSafe(env.BROWSER_DAILY_BUDGET_SECONDS, 1080),
      maxInflight: parseIntSafe(env.BROWSER_MAX_INFLIGHT, 2),
      captureTimeoutMs: parseIntSafe(env.BROWSER_CAPTURE_TIMEOUT_MS, 25000),
    },
    assemblyline: {
      enabled: parseBool(env.ASSEMBLYLINE_ENABLED, false),
      baseUrl: trimUrl(env.ASSEMBLYLINE_BASE_URL),
      user: env.ASSEMBLYLINE_USER ?? "",
      apiKey: env.ASSEMBLYLINE_API_KEY ?? "",
    },
    cape: {
      enabled: parseBool(env.CAPE_ENABLED, false),
      pollerKeyPresent: Boolean(env.CAPE_POLLER_KEY),
    },
  };
}

// An engine is only usable when it is BOTH enabled AND has the minimum it needs to do real work.

export function isBrowserConfigured(cfg: EngineConfig): boolean {
  return cfg.browser.enabled && cfg.browser.bindingPresent;
}

export function isAssemblylineConfigured(cfg: EngineConfig): boolean {
  return cfg.assemblyline.enabled && Boolean(cfg.assemblyline.baseUrl) && Boolean(cfg.assemblyline.user) && Boolean(cfg.assemblyline.apiKey);
}

export function isCapeConfigured(cfg: EngineConfig): boolean {
  return cfg.cape.enabled && cfg.cape.pollerKeyPresent;
}

export function isEngineConfigured(name: string, cfg: EngineConfig): boolean {
  switch (name) {
    case "localMockEngine":
      return true;
    case "browser":
      return isBrowserConfigured(cfg);
    case "assemblyline":
      return isAssemblylineConfigured(cfg);
    case "cape":
      return isCapeConfigured(cfg);
    default:
      return false;
  }
}

export interface EngineStatus {
  name: EngineName;
  enabled: boolean;
  configured: boolean;
  base_url_present: boolean;
}

/** Secret-free status view for GET /api/engines/status. Never includes keys or user names. */
export function buildEnginesStatus(cfg: EngineConfig): EngineStatus[] {
  return [
    { name: "localMockEngine", enabled: true, configured: true, base_url_present: false },
    { name: "browser", enabled: cfg.browser.enabled, configured: isBrowserConfigured(cfg), base_url_present: cfg.browser.bindingPresent },
    { name: "assemblyline", enabled: cfg.assemblyline.enabled, configured: isAssemblylineConfigured(cfg), base_url_present: Boolean(cfg.assemblyline.baseUrl) },
    { name: "cape", enabled: cfg.cape.enabled, configured: isCapeConfigured(cfg), base_url_present: cfg.cape.pollerKeyPresent },
  ];
}
