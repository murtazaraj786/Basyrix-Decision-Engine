'use strict';

/**
 * engineConfig — centralized, safely-parsed configuration for all sandbox
 * engine adapters.
 *
 * All values are read dynamically from process.env on every call so that
 * environment changes (including those made by tests) are always reflected.
 * Nothing is cached at module load time.
 *
 * Secrets (API keys, user names) are returned by getEngineConfig() for use by
 * the engine adapters, but MUST NOT be exposed through any HTTP response.
 * Use buildEnginesStatus() for the public, secret-free status view.
 */

/**
 * Parse a boolean from an environment string.
 * Accepts 'true'/'1'/'yes'/'on' (case-insensitive) as true; everything else
 * uses the provided default when the value is empty/undefined.
 *
 * @param {string|undefined} value
 * @param {boolean} [defaultValue=false]
 * @returns {boolean}
 */
function parseBool(value, defaultValue = false) {
  if (value === undefined || value === null || String(value).trim() === '') {
    return defaultValue;
  }
  const normalized = String(value).trim().toLowerCase();
  return ['true', '1', 'yes', 'on'].includes(normalized);
}

/**
 * Parse a positive integer with a fallback default.
 *
 * @param {string|undefined} value
 * @param {number} defaultValue
 * @returns {number}
 */
function parseIntSafe(value, defaultValue) {
  const n = parseInt(value, 10);
  return Number.isFinite(n) && n > 0 ? n : defaultValue;
}

/** Strip a single trailing slash from a base URL. */
function trimUrl(value) {
  return (value || '').trim().replace(/\/$/, '');
}

/**
 * Build the full engine configuration object from the current environment.
 *
 * @returns {{
 *   mode: string,
 *   defaultEngine: string,
 *   allowExternalSubmission: boolean,
 *   lookyloo: { enabled: boolean, baseUrl: string, apiKey: string, timeoutSeconds: number },
 *   assemblyline: { enabled: boolean, baseUrl: string, user: string, apiKey: string },
 *   cape: { enabled: boolean, baseUrl: string, apiKey: string }
 * }}
 */
function getEngineConfig() {
  return {
    mode: (process.env.SANDBOX_ENGINE_MODE || 'mock').trim().toLowerCase(),
    defaultEngine: process.env.DEFAULT_ENGINE || 'localMockEngine',
    allowExternalSubmission: parseBool(process.env.ALLOW_EXTERNAL_SUBMISSION, false),

    lookyloo: {
      enabled: parseBool(process.env.LOOKYLOO_ENABLED, false),
      baseUrl: trimUrl(process.env.LOOKYLOO_BASE_URL),
      apiKey: process.env.LOOKYLOO_API_KEY || '',
      timeoutSeconds: parseIntSafe(process.env.LOOKYLOO_TIMEOUT_SECONDS, 120)
    },

    assemblyline: {
      enabled: parseBool(process.env.ASSEMBLYLINE_ENABLED, false),
      baseUrl: trimUrl(process.env.ASSEMBLYLINE_BASE_URL),
      user: process.env.ASSEMBLYLINE_USER || '',
      apiKey: process.env.ASSEMBLYLINE_API_KEY || ''
    },

    cape: {
      enabled: parseBool(process.env.CAPE_ENABLED, false),
      baseUrl: trimUrl(process.env.CAPE_BASE_URL),
      apiKey: process.env.CAPE_API_KEY || ''
    }
  };
}

// ---------------------------------------------------------------------------
// "Configured" predicates — an engine is only usable when it is BOTH enabled
// AND has the minimum config it needs to talk to its backend.
// ---------------------------------------------------------------------------

function isLookylooConfigured(cfg = getEngineConfig()) {
  return cfg.lookyloo.enabled && Boolean(cfg.lookyloo.baseUrl);
}

function isAssemblylineConfigured(cfg = getEngineConfig()) {
  return (
    cfg.assemblyline.enabled &&
    Boolean(cfg.assemblyline.baseUrl) &&
    Boolean(cfg.assemblyline.user) &&
    Boolean(cfg.assemblyline.apiKey)
  );
}

function isCapeConfigured(cfg = getEngineConfig()) {
  return cfg.cape.enabled && Boolean(cfg.cape.baseUrl);
}

/**
 * Return whether a named engine is currently configured/usable.
 *
 * @param {string} name
 * @param {object} [cfg]
 * @returns {boolean}
 */
function isEngineConfigured(name, cfg = getEngineConfig()) {
  switch (name) {
    case 'localMockEngine':
      return true;
    case 'lookyloo':
      return isLookylooConfigured(cfg);
    case 'assemblyline':
      return isAssemblylineConfigured(cfg);
    case 'cape':
      return isCapeConfigured(cfg);
    default:
      return false;
  }
}

/**
 * Build a secret-free status view of all engines for GET /api/engines/status.
 * Never includes API keys, user names, or any other secret material.
 *
 * @returns {Array<{name: string, enabled: boolean, configured: boolean, base_url_present: boolean}>}
 */
function buildEnginesStatus() {
  const cfg = getEngineConfig();
  return [
    {
      name: 'localMockEngine',
      enabled: true,
      configured: true,
      base_url_present: false
    },
    {
      name: 'lookyloo',
      enabled: cfg.lookyloo.enabled,
      configured: isLookylooConfigured(cfg),
      base_url_present: Boolean(cfg.lookyloo.baseUrl)
    },
    {
      name: 'assemblyline',
      enabled: cfg.assemblyline.enabled,
      configured: isAssemblylineConfigured(cfg),
      base_url_present: Boolean(cfg.assemblyline.baseUrl)
    },
    {
      name: 'cape',
      enabled: cfg.cape.enabled,
      configured: isCapeConfigured(cfg),
      base_url_present: Boolean(cfg.cape.baseUrl)
    }
  ];
}

module.exports = {
  parseBool,
  parseIntSafe,
  getEngineConfig,
  isLookylooConfigured,
  isAssemblylineConfigured,
  isCapeConfigured,
  isEngineConfigured,
  buildEnginesStatus
};
