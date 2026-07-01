'use strict';

/**
 * BaseEngine defines the required interface for all sandbox engine adapters.
 * Every concrete engine must extend this class and implement every method.
 *
 * Normalized return shapes are defined here as JSDoc so that adapters stay
 * consistent without needing a runtime schema validator.
 */
class BaseEngine {
  /**
   * Unique engine identifier string.
   * @returns {string}
   */
  get name() {
    throw new Error(`${this.constructor.name} must implement get name()`);
  }

  /**
   * Submit a sample to the engine.
   *
   * @param {object} input
   * @param {string} input.artifact_type  - 'url' | 'exe' | 'dll' | 'file' | 'hash' | ...
   * @param {string} [input.url]          - required when artifact_type === 'url'
   * @param {string} [input.sha256]
   * @param {string} [input.sampleName]
   * @param {string} [input.source]
   * @returns {Promise<{engine_job_id: string|null, status: string, engine: string}>}
   */
  async submit(input) { // eslint-disable-line no-unused-vars
    throw new Error(`${this.constructor.name} must implement submit()`);
  }

  /**
   * Poll the current job status.
   *
   * @param {string} engineJobId
   * @returns {Promise<{engine_job_id: string, status: string}>}
   *   status is one of: submitted | running | completed | failed | not_found | engine_not_configured
   */
  async getStatus(engineJobId) { // eslint-disable-line no-unused-vars
    throw new Error(`${this.constructor.name} must implement getStatus()`);
  }

  /**
   * Retrieve the normalized analysis summary.
   *
   * @param {string} engineJobId
   * @returns {Promise<object>}  Normalized summary with at minimum: engine, verdict, confidence
   */
  async getSummary(engineJobId) { // eslint-disable-line no-unused-vars
    throw new Error(`${this.constructor.name} must implement getSummary()`);
  }

  /**
   * Retrieve evidence references for the job.
   *
   * @param {string} engineJobId
   * @returns {Promise<Array<{evidence_id, evidence_type, file_name, content_type, storage_path}>>}
   */
  async getEvidence(engineJobId) { // eslint-disable-line no-unused-vars
    throw new Error(`${this.constructor.name} must implement getEvidence()`);
  }

  /**
   * Cancel a running job.
   *
   * @param {string} engineJobId
   * @returns {Promise<{engine_job_id: string, cancelled: boolean, reason?: string}>}
   */
  async cancel(engineJobId) { // eslint-disable-line no-unused-vars
    throw new Error(`${this.constructor.name} must implement cancel()`);
  }

  /**
   * Clean up resources associated with a completed or failed job.
   *
   * @param {string} engineJobId
   * @returns {Promise<{engine_job_id: string, cleaned: boolean, reason?: string}>}
   */
  async cleanup(engineJobId) { // eslint-disable-line no-unused-vars
    throw new Error(`${this.constructor.name} must implement cleanup()`);
  }

  /**
   * Return static capability metadata for this engine.
   *
   * @returns {Promise<{engine, description, supported_artifact_types, real_execution, requires_config, configured?}>}
   */
  async capabilities() {
    throw new Error(`${this.constructor.name} must implement capabilities()`);
  }
}

module.exports = BaseEngine;
