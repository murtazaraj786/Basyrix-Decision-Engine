'use strict';

const BaseEngine = require('./baseEngine');
const { getEngineConfig, isAssemblylineConfigured } = require('../config/engineConfig');

/**
 * AssemblylineEngine — adapter scaffold for Assemblyline 4 malware analysis.
 *
 * Supports: file, PDF, ZIP, hash lookups, and unknown artifacts.
 *
 * Configuration (via config/engineConfig.js):
 *   ASSEMBLYLINE_ENABLED  - must be true to use the engine
 *   ASSEMBLYLINE_BASE_URL - required (e.g. https://al.internal)
 *   ASSEMBLYLINE_USER     - required Assemblyline username
 *   ASSEMBLYLINE_API_KEY  - required API key for authentication
 *
 * All methods return engine_not_configured if the engine is disabled or any
 * required setting is missing, so local development is never broken.
 *
 * TODO: Implement real API calls once Assemblyline endpoint is available.
 *       Assemblyline v4 REST API reference:
 *       https://cybercentrecanada.github.io/assemblyline4_docs/
 */
class AssemblylineEngine extends BaseEngine {
  get name() {
    return 'assemblyline';
  }

  _config() {
    return getEngineConfig().assemblyline;
  }

  _isConfigured() {
    return isAssemblylineConfigured();
  }

  async submit(input) { // eslint-disable-line no-unused-vars
    if (!this._isConfigured()) {
      return { engine_job_id: null, status: 'engine_not_configured', engine: 'assemblyline' };
    }

    // TODO: Implement Assemblyline submit
    //   POST /api/v4/submit/
    //   For file upload use multipart/form-data with the binary
    //   For hash lookup use the sha256 field in the JSON body
    return { engine_job_id: null, status: 'not_implemented', engine: 'assemblyline' };
  }

  async getStatus(engineJobId) {
    if (!this._isConfigured()) {
      return { engine_job_id: engineJobId, status: 'engine_not_configured' };
    }

    // TODO: GET /api/v4/submission/<sid>/
    //       Map Assemblyline states (queued, processing, completed, failed) to normalized statuses
    return { engine_job_id: engineJobId, status: 'not_implemented' };
  }

  async getSummary(engineJobId) {
    if (!this._isConfigured()) {
      return { error: 'engine_not_configured', engine: 'assemblyline', engine_job_id: engineJobId };
    }

    // TODO: GET /api/v4/submission/summary/<sid>/
    //       Map Assemblyline summary fields to normalized summary
    return this._normalizeSummary(engineJobId, {});
  }

  async getEvidence(engineJobId) { // eslint-disable-line no-unused-vars
    if (!this._isConfigured()) return [];

    // TODO: Retrieve evidence from Assemblyline
    //   File results:   GET /api/v4/file/result/<sha256>/
    //   Screenshots:    Not available by default; depends on service configuration
    //   Extracted files: GET /api/v4/submission/<sid>/file_list/
    return [];
  }

  async cancel(engineJobId) {
    if (!this._isConfigured()) {
      return { engine_job_id: engineJobId, cancelled: false, reason: 'engine_not_configured' };
    }

    // TODO: DELETE /api/v4/submission/<sid>/  (if available in target version)
    return { engine_job_id: engineJobId, cancelled: false, reason: 'not_implemented' };
  }

  async cleanup(engineJobId) {
    // TODO: Implement cleanup if Assemblyline exposes a purge endpoint
    return { engine_job_id: engineJobId, cleaned: false, reason: 'not_implemented' };
  }

  async capabilities() {
    return {
      engine: 'assemblyline',
      description: 'Assemblyline 4 malware analysis engine. Supports files, PDFs, ZIPs, and hash lookups.',
      supported_artifact_types: ['file', 'pdf', 'zip', 'hash', 'sha256', 'unknown'],
      real_execution: true,
      requires_config: true,
      enabled: this._config().enabled,
      configured: this._isConfigured()
    };
  }

  // ---------------------------------------------------------------------------
  // Private normalization helpers
  // ---------------------------------------------------------------------------

  _normalizeSummary(engineJobId, rawData) {
    // TODO: Map Assemblyline result fields to normalized summary.
    //       Key fields in Assemblyline response:
    //         max_score      -> confidence (0-1000 scale, normalize to 0-100)
    //         verdict        -> verdicts object per service
    //         results        -> per-service result sections
    //         tags           -> MITRE ATT&CK, network IOCs, etc.
    const result = rawData || {};

    return {
      engine: 'assemblyline',
      engine_job_id: engineJobId,
      status: 'completed',
      verdict: result.verdict || 'unknown',
      confidence: result.max_score ? Math.min(100, Math.round(result.max_score / 10)) : 0,
      service_results: Array.isArray(result.results) ? result.results : [],
      tags: Array.isArray(result.tags) ? result.tags : [],
      iocs: Array.isArray(result.iocs) ? result.iocs : [],
      evidence_refs: [],
      raw_engine_refs: { engine_job_id: engineJobId }
    };
  }
}

module.exports = AssemblylineEngine;
