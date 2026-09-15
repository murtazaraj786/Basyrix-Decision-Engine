/**
 * engineRouter -- selects the sandbox engine for a submission. A port of
 * secops/sandbox/services/engineRouter.js with one deliberate change: `url` now routes to the
 * `browser` engine (Browser Run) rather than to CAPE. Everything else -- the rule order, every
 * routing_reason / blocked_reason string, the fallback semantics -- is preserved, because the
 * frontend and the ported tests key off them.
 *
 * Routing rules (evaluated in order):
 *  1. If mode=mock, always use localMockEngine.
 *  2. Determine the intended engine:
 *       requested_engine (if provided and allowed) takes priority, otherwise route by artifact_type:
 *         url                                       -> browser
 *         exe/dll/msi/docm/xlsm/ps1/js/vbs/html/htm -> cape
 *         file/pdf/zip/hash/sha256/unknown          -> assemblyline
 *       artifact_type is inferred from url/fileName/sha256 when not given.
 *  3. If sensitive=true and ALLOW_EXTERNAL_SUBMISSION is not true, fall back to localMockEngine.
 *  4. If the intended engine is disabled or not configured, fall back to localMockEngine.
 *
 * Every fallback is to localMockEngine so missing engine config never breaks a submission; the
 * result records whether a fallback was used and why (blocked_reason).
 */
import { ENGINE_NAMES, isEngineConfigured, type EngineConfig } from "./config";

const BROWSER_TYPES = new Set(["url"]);
const CAPE_TYPES = new Set(["exe", "dll", "msi", "docm", "xlsm", "ps1", "js", "vbs", "html", "htm"]);
const ASSEMBLYLINE_TYPES = new Set(["file", "pdf", "zip", "hash", "sha256", "unknown"]);
const ALLOWED_ENGINES = new Set<string>(ENGINE_NAMES);

export interface RouteParams {
  artifact_type?: string;
  url?: string;
  sha256?: string;
  fileName?: string | null;
  requested_engine?: string;
  sensitive?: boolean | string;
}

export interface RouteResult {
  selected_engine: string;
  routing_reason: string;
  fallback_used: boolean;
  blocked_reason: string | null;
}

/** Infer artifact_type from whatever fields are available. 'unknown' if undeterminable. */
export function inferArtifactType(params: RouteParams = {}): string {
  const explicit = (params.artifact_type ?? "").toLowerCase();
  if (explicit && explicit !== "unknown") return explicit;
  if (params.url) return "url";
  if (params.fileName) {
    const ext = String(params.fileName).split(".").pop()?.toLowerCase();
    if (ext) return ext;
  }
  if (params.sha256 && params.sha256 !== "unknown") return "sha256";
  return explicit || "unknown";
}

/** Map an artifact type to the engine that handles it, ignoring config state. */
export function engineForType(type: string): string | null {
  if (BROWSER_TYPES.has(type)) return "browser";
  if (CAPE_TYPES.has(type)) return "cape";
  if (ASSEMBLYLINE_TYPES.has(type)) return "assemblyline";
  return null;
}

export function route(params: RouteParams, cfg: EngineConfig): RouteResult {
  const sensitive = params.sensitive === true || params.sensitive === "true";
  const type = inferArtifactType(params);

  // 1. Mock mode short-circuits everything.
  if (cfg.mode === "mock") {
    return { selected_engine: "localMockEngine", routing_reason: "sandbox_engine_mode_is_mock", fallback_used: false, blocked_reason: null };
  }

  // 2. Determine the intended engine.
  let intended: string;
  let reason: string;
  const requested = params.requested_engine;
  if (requested && ALLOWED_ENGINES.has(requested)) {
    intended = requested;
    reason = `requested_engine:${requested}`;
  } else {
    intended = engineForType(type) ?? (ALLOWED_ENGINES.has(cfg.defaultEngine) ? cfg.defaultEngine : "localMockEngine");
    reason = `artifact_type:${type}`;
  }

  // localMockEngine intended -- no external concerns, no fallback needed.
  if (intended === "localMockEngine") {
    return { selected_engine: "localMockEngine", routing_reason: reason, fallback_used: false, blocked_reason: null };
  }

  // 3. Sensitive guard -- fall back to mock rather than submit externally.
  if (sensitive && !cfg.allowExternalSubmission) {
    return { selected_engine: "localMockEngine", routing_reason: reason, fallback_used: true, blocked_reason: "sensitive_external_submission_disabled" };
  }

  // 4. Engine disabled or not configured -- fall back to mock.
  if (!isEngineConfigured(intended, cfg)) {
    return { selected_engine: "localMockEngine", routing_reason: reason, fallback_used: true, blocked_reason: `${intended}_not_configured` };
  }

  return { selected_engine: intended, routing_reason: reason, fallback_used: false, blocked_reason: null };
}
