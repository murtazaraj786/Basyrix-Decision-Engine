/**
 * Engine registry. Engines are built per request from the request's context (env, D1, config,
 * tenant) -- constructors make no network calls, so this is cheap, and it is what lets the config
 * flags flip between requests (and between test cases) without a cache to invalidate.
 */
import { AssemblylineEngine } from "./assemblyline";
import { BrowserEngine, type Launcher } from "./browser";
import { CapeEngine } from "./cape";
import { LocalMockEngine } from "./mock";
import type { Engine, EngineContext } from "./types";
import { ENGINE_NAMES } from "../config";

// The mock keeps its jobs in memory, so it has to be the same instance across requests within an
// isolate for getStatus/getSummary to find what submit created.
const mock = new LocalMockEngine();

export interface RegistryOptions {
  /** Test seam: replaces the Browser Run launch with a fake browser. */
  browserLauncher?: Launcher;
}

export function getEngine(name: string, ctx: EngineContext, options: RegistryOptions = {}): Engine {
  switch (name) {
    case "browser":
      return new BrowserEngine(ctx, options.browserLauncher);
    case "assemblyline":
      return new AssemblylineEngine(ctx);
    case "cape":
      return new CapeEngine(ctx);
    case "localMockEngine":
    default:
      // Unknown names fall back to the mock, exactly as the Express registry did.
      return mock;
  }
}

export function listEngines(): string[] {
  return [...ENGINE_NAMES];
}

/** Whether an engine's submit() finishes the whole analysis before returning (mock, browser) or
 * hands off to something that completes later (cape's poll queue). */
export function completesSynchronously(engine: Engine): boolean {
  return Boolean((engine as { completesSynchronously?: boolean }).completesSynchronously) || engine.name === "localMockEngine";
}
