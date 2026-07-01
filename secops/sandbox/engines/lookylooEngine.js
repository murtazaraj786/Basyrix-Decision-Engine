'use strict';

const { nanoid } = require('nanoid');
const BaseEngine = require('./baseEngine');
const { getEngineConfig, isLookylooConfigured } = require('../config/engineConfig');
const { requestJson } = require('../services/httpClient');

/**
 * LookylooEngine — adapter for the Lookyloo phishing/URL analysis engine.
 *
 * Lookyloo renders URLs in a real browser and records all network activity,
 * redirect chains, contacted domains, loaded resources, and form fields.
 *
 * Analysts must never be given direct links to the Lookyloo UI.
 * All evidence access is brokered through this Sandbox API.
 *
 * Configuration (via config/engineConfig.js):
 *   LOOKYLOO_ENABLED          - must be true to use the engine
 *   LOOKYLOO_BASE_URL         - required (e.g. http://localhost:5100)
 *   LOOKYLOO_API_KEY          - optional API key sent as x-lookyloo-token header
 *   LOOKYLOO_TIMEOUT_SECONDS  - HTTP timeout in seconds (default: 120)
 *
 * If the engine is disabled or missing its base URL, every method returns a
 * controlled `engine_not_configured` result instead of throwing — local dev
 * is never broken by missing configuration.
 *
 * TODO references point to Lookyloo API specifics that should be verified
 * against the target Lookyloo version before enabling real mode.
 */
class LookylooEngine extends BaseEngine {
  get name() {
    return 'lookyloo';
  }

  // ---------------------------------------------------------------------------
  // Configuration helpers
  // ---------------------------------------------------------------------------

  _config() {
    return getEngineConfig().lookyloo;
  }

  _isConfigured() {
    return isLookylooConfigured();
  }

  _getBaseUrl() {
    return this._config().baseUrl;
  }

  _getTimeoutMs() {
    return this._config().timeoutSeconds * 1000;
  }

  _buildHeaders() {
    const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
    const { apiKey } = this._config();
    if (apiKey) {
      // TODO: Confirm header name against target Lookyloo version
      headers['x-lookyloo-token'] = apiKey;
    }
    return headers;
  }

  // ---------------------------------------------------------------------------
  // Interface implementation
  // ---------------------------------------------------------------------------

  async submit(input) {
    if (!this._isConfigured()) {
      return { engine_job_id: null, status: 'engine_not_configured', engine: 'lookyloo' };
    }

    if (input.artifact_type !== 'url') {
      return { engine_job_id: null, status: 'unsupported_artifact_type', engine: 'lookyloo' };
    }

    if (!input.url) {
      return { engine_job_id: null, status: 'missing_url', engine: 'lookyloo' };
    }

    const engineJobId = await this.submitCapture(input.url, input.lookyloo_options || {});
    return { engine_job_id: engineJobId, status: 'submitted', engine: 'lookyloo' };
  }

  async getStatus(engineJobId) {
    if (!this._isConfigured()) {
      return { engine_job_id: engineJobId, status: 'engine_not_configured' };
    }

    const raw = await this.fetchCaptureStatus(engineJobId);
    return {
      engine_job_id: engineJobId,
      status: this._normalizeStatus(raw),
      raw_status: raw
    };
  }

  async getSummary(engineJobId) {
    if (!this._isConfigured()) {
      return { error: 'engine_not_configured', engine: 'lookyloo', engine_job_id: engineJobId };
    }

    const raw = await this.fetchCaptureSummary(engineJobId);
    return this._normalizeSummary(engineJobId, raw);
  }

  async getEvidence(engineJobId) {
    if (!this._isConfigured()) {
      return [];
    }

    const baseUrl = this._getBaseUrl();

    // NOTE: these storage_path values point to engine-internal endpoints.
    //       They are for backend retrieval only — never expose them as
    //       analyst-facing links. Proxy all evidence access through
    //       the Sandbox API.
    //
    // TODO: Add HAR and rendered_html evidence endpoints once retrieval
    //       pipeline is wired up.
    return [
      {
        evidence_id: `lookyloo-screenshot-${engineJobId}`,
        evidence_type: 'screenshot',
        file_name: 'lookyloo-screenshot.png',
        content_type: 'image/png',
        // TODO: Verify screenshot endpoint path (GET /screenshot/<perma_uuid>)
        storage_path: `${baseUrl}/screenshot/${encodeURIComponent(engineJobId)}`
      },
      {
        evidence_id: `lookyloo-har-${engineJobId}`,
        evidence_type: 'har',
        file_name: 'lookyloo-capture.har',
        content_type: 'application/json',
        // TODO: Verify HAR endpoint path (GET /har/<perma_uuid>)
        storage_path: `${baseUrl}/har/${encodeURIComponent(engineJobId)}`
      }
    ];
  }

  async cancel(engineJobId) {
    // TODO: Lookyloo does not currently expose a cancel/abort endpoint.
    //       Implement if a future version adds one.
    return { engine_job_id: engineJobId, cancelled: false, reason: 'not_supported_by_engine' };
  }

  async cleanup(engineJobId) {
    // TODO: Implement if Lookyloo exposes a delete/purge endpoint.
    return { engine_job_id: engineJobId, cleaned: false, reason: 'not_implemented' };
  }

  async capabilities() {
    return {
      engine: 'lookyloo',
      description: 'Lookyloo phishing/URL analysis engine. Renders URLs in a real browser and records all network activity.',
      supported_artifact_types: ['url'],
      real_execution: true,
      requires_config: true,
      enabled: this._config().enabled,
      configured: this._isConfigured()
    };
  }

  // ---------------------------------------------------------------------------
  // Lookyloo HTTP helpers (each wraps a single Lookyloo endpoint).
  // These are isolated so they can be mocked individually in tests.
  // ---------------------------------------------------------------------------

  /**
   * Submit a URL capture to Lookyloo and return the engine job id (perma_uuid).
   *
   * @param {string} url
   * @param {object} [options]
   * @returns {Promise<string>}
   */
  async submitCapture(url, options = {}) {
    // TODO: Verify endpoint path against target Lookyloo version.
    //       Lookyloo typically uses POST /submit
    const endpoint = `${this._getBaseUrl()}/submit`;
    const body = {
      url,
      // TODO: Map additional Lookyloo submit options as needed:
      //   user_agent, referer, tags, listing, priority, depth, etc.
      ...options
    };

    const response = await requestJson(endpoint, {
      method: 'POST',
      headers: this._buildHeaders(),
      body,
      timeoutMs: this._getTimeoutMs()
    });

    return this._extractJobId(response);
  }

  /**
   * Fetch raw capture status from Lookyloo.
   *
   * @param {string} engineJobId
   * @returns {Promise<any>}
   */
  async fetchCaptureStatus(engineJobId) {
    // TODO: Verify endpoint path against target Lookyloo version.
    //       Lookyloo typically uses GET /status/<perma_uuid>
    const endpoint = `${this._getBaseUrl()}/status/${encodeURIComponent(engineJobId)}`;
    const response = await requestJson(endpoint, {
      headers: this._buildHeaders(),
      timeoutMs: this._getTimeoutMs()
    });
    return response;
  }

  /**
   * Fetch the raw capture result tree from Lookyloo.
   *
   * @param {string} engineJobId
   * @returns {Promise<any>}
   */
  async fetchCaptureSummary(engineJobId) {
    // TODO: Verify endpoint path against target Lookyloo version.
    //       Lookyloo typically uses GET /tree/<perma_uuid> for the full result tree
    const endpoint = `${this._getBaseUrl()}/tree/${encodeURIComponent(engineJobId)}`;
    const response = await requestJson(endpoint, {
      headers: this._buildHeaders(),
      timeoutMs: this._getTimeoutMs()
    });
    return response;
  }

  // ---------------------------------------------------------------------------
  // Private normalization helpers
  // ---------------------------------------------------------------------------

  _extractJobId(responseData) {
    if (!responseData) {
      return `lookyloo-${nanoid(8)}`;
    }
    // TODO: Verify field name against target Lookyloo version
    //       Observed field names: perma_uuid, uuid, capture_uuid
    return responseData.perma_uuid
      || responseData.uuid
      || responseData.capture_uuid
      || `lookyloo-${nanoid(8)}`;
  }

  _normalizeStatus(rawStatus) {
    if (!rawStatus) return 'unknown';
    // TODO: Map Lookyloo status strings to normalized statuses
    //       Observed values: done, ongoing, queued, error
    const STATUS_MAP = {
      done: 'completed',
      ongoing: 'running',
      queued: 'submitted',
      error: 'failed'
    };
    const key = (typeof rawStatus === 'string' ? rawStatus : (rawStatus.status || '')).toLowerCase();
    return STATUS_MAP[key] || 'running';
  }

  _normalizeSummary(engineJobId, rawData) {
    // TODO: Populate from actual Lookyloo tree response fields once API is confirmed.
    //       The tree structure varies between Lookyloo versions.
    const tree = rawData || {};

    return {
      engine: 'lookyloo',
      engine_job_id: engineJobId,
      status: 'completed',
      input_url: tree.url || '',
      final_url: tree.final_url || tree.url || '',
      redirect_chain: Array.isArray(tree.redirects) ? tree.redirects : [],
      screenshot_refs: tree.screenshot ? [tree.screenshot] : [],
      contacted_domains: Array.isArray(tree.domains) ? tree.domains : [],
      contacted_ips: Array.isArray(tree.ips) ? tree.ips : [],
      loaded_resources: Array.isArray(tree.resources) ? tree.resources : [],
      detected_forms: Array.isArray(tree.forms) ? tree.forms : [],
      credential_field_detected: Boolean(tree.credential_field_detected),
      reputation_hits: Array.isArray(tree.reputation_hits) ? tree.reputation_hits : [],
      verdict: this._deriveVerdict(tree),
      confidence: typeof tree.confidence === 'number' ? tree.confidence : 0,
      evidence_refs: [],
      raw_engine_refs: { engine_job_id: engineJobId }
    };
  }

  _deriveVerdict(tree) {
    // TODO: Implement real verdict logic from Lookyloo result flags.
    //       Relevant fields: malicious, suspicious, phishing_kit, etc.
    if (tree.malicious === true) return 'malicious';
    if (tree.suspicious === true) return 'suspicious';
    return 'clean';
  }
}

module.exports = LookylooEngine;
