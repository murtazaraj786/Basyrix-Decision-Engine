'use strict';

const { getEngineConfig, isEngineConfigured } = require('../config/engineConfig');

/**
 * engineRouter — selects the appropriate sandbox engine for a submission.
 *
 * Routing rules (evaluated in order):
 *  1. If SANDBOX_ENGINE_MODE=mock, always use localMockEngine.
 *  2. Determine the intended engine:
 *       requested_engine (if provided and allowed) takes priority, otherwise
 *       route by artifact_type:
 *         url                               -> cape
 *         exe/dll/msi/docm/xlsm/ps1/js/vbs/html/htm -> cape
 *         file/pdf/zip/hash/sha256/unknown  -> assemblyline
 *       artifact_type is inferred from url/fileName/sha256 when not given.
 *  3. If sensitive=true and ALLOW_EXTERNAL_SUBMISSION is not true,
 *     fall back to localMockEngine (no external submission).
 *  4. If the intended engine is disabled or not configured,
 *     fall back to localMockEngine.
 *
 * Every fallback is to localMockEngine so that missing engine config never
 * crashes local development. The return value records whether a fallback was
 * used and why (blocked_reason).
 *
 * Configuration is read via config/engineConfig.js (dynamic, no caching).
 */

const CAPE_TYPES = new Set(['url', 'exe', 'dll', 'msi', 'docm', 'xlsm', 'ps1', 'js', 'vbs', 'html', 'htm']);
const ASSEMBLYLINE_TYPES = new Set(['file', 'pdf', 'zip', 'hash', 'sha256', 'unknown']);
const ALLOWED_ENGINES = new Set(['localMockEngine', 'lookyloo', 'assemblyline', 'cape']);

/**
 * Infer artifact_type from whatever fields are available on the submission.
 *
 * @param {object} params
 * @returns {string} lowercased artifact type ('unknown' if undeterminable)
 */
function inferArtifactType(params = {}) {
  const explicit = (params.artifact_type || '').toLowerCase();
  if (explicit && explicit !== 'unknown') {
    return explicit;
  }
  if (params.url) {
    return 'url';
  }
  if (params.fileName) {
    const ext = String(params.fileName).split('.').pop().toLowerCase();
    if (ext) return ext;
  }
  if (params.sha256 && params.sha256 !== 'unknown') {
    return 'sha256';
  }
  return explicit || 'unknown';
}

/**
 * Map an artifact type to the engine that handles it (ignoring config state).
 *
 * @param {string} type
 * @returns {string|null} engine name, or null if no specific mapping
 */
function engineForType(type) {
  if (CAPE_TYPES.has(type)) return 'cape';
  if (ASSEMBLYLINE_TYPES.has(type)) return 'assemblyline';
  return null;
}

/**
 * Select an engine for the given submission parameters.
 *
 * @param {object} params
 * @param {string} [params.artifact_type]
 * @param {string} [params.url]
 * @param {string} [params.sha256]
 * @param {string} [params.fileName]
 * @param {string} [params.requested_engine]
 * @param {boolean|string} [params.sensitive]
 * @returns {{ selected_engine: string, routing_reason: string, fallback_used: boolean, blocked_reason: string|null }}
 */
function route(params = {}) {
  const cfg = getEngineConfig();
  const sensitive = params.sensitive === true || params.sensitive === 'true';
  const allowExternal = cfg.allowExternalSubmission;
  const type = inferArtifactType(params);

  // 1. Mock mode short-circuits everything.
  if (cfg.mode === 'mock') {
    return {
      selected_engine: 'localMockEngine',
      routing_reason: 'sandbox_engine_mode_is_mock',
      fallback_used: false,
      blocked_reason: null
    };
  }

  // 2. Determine the intended engine.
  let intended;
  let reason;
  const requested = params.requested_engine;
  if (requested && ALLOWED_ENGINES.has(requested)) {
    intended = requested;
    reason = `requested_engine:${requested}`;
  } else {
    intended = engineForType(type)
      || (ALLOWED_ENGINES.has(cfg.defaultEngine) ? cfg.defaultEngine : 'localMockEngine');
    reason = `artifact_type:${type}`;
  }

  // localMockEngine intended — no external concerns, no fallback needed.
  if (intended === 'localMockEngine') {
    return {
      selected_engine: 'localMockEngine',
      routing_reason: reason,
      fallback_used: false,
      blocked_reason: null
    };
  }

  // 3. Sensitive guard — fall back to mock rather than submit externally.
  if (sensitive && !allowExternal) {
    return {
      selected_engine: 'localMockEngine',
      routing_reason: reason,
      fallback_used: true,
      blocked_reason: 'sensitive_external_submission_disabled'
    };
  }

  // 4. Engine disabled or not configured — fall back to mock.
  if (!isEngineConfigured(intended, cfg)) {
    return {
      selected_engine: 'localMockEngine',
      routing_reason: reason,
      fallback_used: true,
      blocked_reason: `${intended}_not_configured`
    };
  }

  // Use the intended, configured engine.
  return {
    selected_engine: intended,
    routing_reason: reason,
    fallback_used: false,
    blocked_reason: null
  };
}

module.exports = { route, inferArtifactType, engineForType };
