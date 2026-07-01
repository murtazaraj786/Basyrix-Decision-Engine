'use strict';

const { nanoid } = require('nanoid');
const BaseEngine = require('./baseEngine');

/**
 * LocalMockEngine — a fully functional in-process mock engine for local
 * development and CI testing.
 *
 * Safety contract:
 *  - Never fetches URLs.
 *  - Never executes submitted files.
 *  - All results are deterministic fakes.
 *  - Requires zero external configuration.
 */
class LocalMockEngine extends BaseEngine {
  constructor() {
    super();
    /** @type {Map<string, {engineJobId, input, createdAt}>} */
    this._jobs = new Map();
  }

  get name() {
    return 'localMockEngine';
  }

  async submit(input) {
    const engineJobId = `mock-${nanoid(8)}`;
    this._jobs.set(engineJobId, {
      engineJobId,
      input,
      createdAt: Date.now()
    });
    return { engine_job_id: engineJobId, status: 'submitted', engine: 'localMockEngine' };
  }

  async getStatus(engineJobId) {
    const job = this._jobs.get(engineJobId);
    if (!job) {
      return { engine_job_id: engineJobId, status: 'not_found' };
    }

    // Simulate time-based progression: submitted -> running (1 s) -> completed (3 s)
    const ageMs = Date.now() - job.createdAt;
    let status = 'submitted';
    if (ageMs >= 3000) {
      status = 'completed';
    } else if (ageMs >= 1000) {
      status = 'running';
    }

    return { engine_job_id: engineJobId, status };
  }

  async getSummary(engineJobId) {
    const job = this._jobs.get(engineJobId);
    if (!job) {
      return { error: 'job_not_found', engine_job_id: engineJobId };
    }

    return {
      engine: 'localMockEngine',
      engine_job_id: engineJobId,
      status: 'completed',
      verdict: 'suspicious',
      confidence: 55,
      summary: 'Mock analysis completed. No real sandbox engine was used.',
      iocs: [],
      evidence_refs: [
        {
          evidence_id: 'mock-screenshot-1',
          evidence_type: 'screenshot',
          file_name: 'mock-screenshot.png',
          content_type: 'image/png',
          storage_path: 'mock://evidence/mock-screenshot.png'
        }
      ]
    };
  }

  async getEvidence(engineJobId) {
    const job = this._jobs.get(engineJobId);
    if (!job) {
      return [];
    }

    return [
      {
        evidence_id: 'mock-screenshot-1',
        evidence_type: 'screenshot',
        file_name: 'mock-screenshot.png',
        content_type: 'image/png',
        storage_path: 'mock://evidence/mock-screenshot.png'
      },
      {
        evidence_id: 'mock-pcap-1',
        evidence_type: 'network_capture',
        file_name: 'mock-capture.pcap',
        content_type: 'application/vnd.tcpdump.pcap',
        storage_path: 'mock://evidence/mock-capture.pcap'
      }
    ];
  }

  async cancel(engineJobId) {
    const existed = this._jobs.has(engineJobId);
    if (!existed) {
      return { engine_job_id: engineJobId, cancelled: false, reason: 'job_not_found' };
    }
    this._jobs.delete(engineJobId);
    return { engine_job_id: engineJobId, cancelled: true };
  }

  async cleanup(engineJobId) {
    this._jobs.delete(engineJobId);
    return { engine_job_id: engineJobId, cleaned: true };
  }

  async capabilities() {
    return {
      engine: 'localMockEngine',
      description: 'Local mock engine for development and testing. Does not fetch URLs or execute files.',
      supported_artifact_types: ['url', 'file', 'exe', 'dll', 'msi', 'docm', 'xlsm', 'ps1', 'js', 'vbs', 'pdf', 'zip', 'hash', 'sha256', 'unknown'],
      real_execution: false,
      requires_config: false
    };
  }
}

module.exports = LocalMockEngine;
