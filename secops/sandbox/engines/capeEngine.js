'use strict';

const BaseEngine = require('./baseEngine');
const { getEngineConfig, isCapeConfigured } = require('../config/engineConfig');

/**
 * CapeEngine â€” adapter scaffold for CAPE sandbox (executable analysis).
 *
 * Supports: EXE, DLL, MSI, DOCM, XLSM, PS1, JS, VBS.
 *
 * Configuration (via config/engineConfig.js):
 *   CAPE_ENABLED   - must be true to use the engine
 *   CAPE_BASE_URL  - required (e.g. http://cape.internal)
 *   CAPE_API_KEY   - optional API key or authentication token
 *
 * All methods return engine_not_configured if the engine is disabled or its
 * base URL is missing, so local development is never broken by missing config.
 *
 * TODO: Implement real API calls once CAPE endpoint is available.
 *       CAPE REST API reference:
 *       https://capev2.readthedocs.io/en/latest/usage/api.html
 */
class CapeEngine extends BaseEngine {
  get name() {
    return 'cape';
  }

  _config() {
    return getEngineConfig().cape;
  }

  _isConfigured() {
    return isCapeConfigured();
  }

  _getBaseUrl() {
    return this._config().baseUrl;
  }

  async submit(input) {
    if (!this._isConfigured()) {
      return { engine_job_id: null, status: 'engine_not_configured', engine: 'cape' };
    }

    try {
      const baseUrl = this._getBaseUrl();
      const form = new FormData();
      const headers = {};
      if (this._config().apiKey) {
        headers['Authorization'] = `Bearer ${this._config().apiKey}`;
      }

      let endpoint;
      if (input.artifact_type === 'url' && input.url) {
        // URL/phishing analysis â€” CAPE opens the URL in Chrome on the Windows worker
        endpoint = `${baseUrl}/apiv2/tasks/create/url/`;
        form.append('url', input.url);
        form.append('package', 'chrome');
      } else if (input.fileBuffer && Buffer.isBuffer(input.fileBuffer)) {
        endpoint = `${baseUrl}/apiv2/tasks/create/file/`;
        const blob = new Blob([input.fileBuffer], { type: input.fileMimeType || 'application/octet-stream' });
        form.append('file', blob, input.fileName || 'sample');
        if (['html', 'htm'].includes(input.artifact_type)) {
          form.append('package', 'chrome');
        }
      } else {
        return { engine_job_id: null, status: 'file_not_found', engine: 'cape' };
      }

      if (input.machine) form.append('machine', input.machine);
      if (input.package && input.artifact_type !== 'url' && !['html', 'htm'].includes(input.artifact_type)) form.append('package', input.package);
      if (input.timeout) form.append('timeout', String(input.timeout));
      if (input.memory) form.append('memory', String(input.memory));

      if (input.options) {
        form.append('options', input.options);
      }

      const response = await fetch(endpoint, {
        method: 'POST',
        headers,
        body: form
      });

      if (!response.ok) {
        const text = await response.text().catch(() => '');
        return { engine_job_id: null, status: 'submit_failed', engine: 'cape', detail: text || `HTTP ${response.status}` };
      }

      const result = await response.json();
      // CAPE v2 returns: { data: { task_ids: [N], message: "..." }, ... }
      const taskId = result.task_id
        || result.data?.id
        || (Array.isArray(result.data?.task_ids) && result.data.task_ids[0])
        || null;
      return {
        engine_job_id: taskId ? String(taskId) : null,
        status: taskId ? 'submitted' : 'submit_failed',
        engine: 'cape'
      };
    } catch (err) {
      return { engine_job_id: null, status: 'error', engine: 'cape', error: err.message };
    }
  }

  async getStatus(engineJobId) {
    if (!this._isConfigured()) {
      return { engine_job_id: engineJobId, status: 'engine_not_configured' };
    }

    try {
      const baseUrl = this._getBaseUrl();
      // fetch is available natively in Node 24

      const headers = {};
      if (this._config().apiKey) {
        headers['Authorization'] = `Bearer ${this._config().apiKey}`;
      }

      const response = await fetch(`${baseUrl}/apiv2/tasks/view/${engineJobId}/`, {
        headers
      });

      if (!response.ok) {
        return { engine_job_id: engineJobId, status: 'not_found' };
      }

      const result = await response.json();
      if (result && result.error) {
        return { engine_job_id: engineJobId, status: 'not_found', cape_status: 'not_found', reason: result.error_value || result.failed || 'not_found' };
      }
      const task = result.task || result.data || {};
      const capeStatus = task.status || task.state || 'unknown';

      // Map CAPE status to normalized status
      let normalizedStatus = 'unknown';
      if (['pending', 'scheduled'].includes(capeStatus)) normalizedStatus = 'pending';
      else if (['running', 'processing'].includes(capeStatus)) normalizedStatus = 'running';
      else if (['reported', 'completed', 'success'].includes(capeStatus)) normalizedStatus = 'completed';
      else if (capeStatus.includes('failed')) normalizedStatus = 'failed';

      return { engine_job_id: engineJobId, status: normalizedStatus, cape_status: capeStatus };
    } catch (err) {
      return { engine_job_id: engineJobId, status: 'error', error: err.message };
    }
  }

  async getSummary(engineJobId) {
    if (!this._isConfigured()) {
      return { error: 'engine_not_configured', engine: 'cape', engine_job_id: engineJobId };
    }

    try {
      const baseUrl = this._getBaseUrl();
      // fetch is available natively in Node 24

      const headers = {};
      if (this._config().apiKey) {
        headers['Authorization'] = `Bearer ${this._config().apiKey}`;
      }

      const response = await fetch(`${baseUrl}/apiv2/tasks/get/report/${engineJobId}/?format=json`, {
        headers
      });

      if (!response.ok) {
        return { error: 'report_not_found', engine: 'cape', engine_job_id: engineJobId };
      }

      const report = await response.json();
      return this._normalizeSummary(engineJobId, report);
    } catch (err) {
      return { error: err.message, engine: 'cape', engine_job_id: engineJobId };
    }
  }

  // submissionId is the webapp's own submission ID (used for proxy URLs the browser can reach)
  async getEvidence(engineJobId, submissionId) {
    if (!this._isConfigured()) return [];

    try {
      const baseUrl = this._getBaseUrl();

      const headers = {};
      if (this._config().apiKey) {
        headers['Authorization'] = `Bearer ${this._config().apiKey}`;
      }

      const evidence = [];

      // Individual screenshot JPGs â€” CAPE uses 1-based indices (0001.jpg, 0002.jpg â€¦)
      // Probe frames 1-20, stop on first frame that isn't a real image. CAPE returns
      // JSON ({"error":true,...}) with HTTP 200 when no screenshot exists, so we must
      // check the content-type â€” otherwise non-detonating samples (e.g. EICAR) produce
      // phantom screenshot entries that render as broken images.
      if (submissionId) {
        for (let i = 1; i <= 20; i++) {
          try {
            const r = await fetch(`${baseUrl}/apiv2/tasks/get/screenshot/${engineJobId}/${i}/`, { headers });
            if (!r.ok) break;
            const ct = r.headers.get('content-type') || '';
            if (!ct.includes('image')) break;
            evidence.push({
              evidence_type: 'screenshot',
              name: `screenshot-${i}.jpg`,
              url: `/api/submissions/${submissionId}/screenshot/${i}`
            });
          } catch { break; }
        }
      }

      // Screenshots ZIP â€” only offer it when at least one screenshot frame exists
      const hasShots = evidence.some(e => e.evidence_type === 'screenshot');
      if (hasShots && submissionId) {
        evidence.push({
          evidence_type: 'shots',
          name: 'Screenshots.zip',
          url: `/api/submissions/${submissionId}/evidence/shots`
        });
      }

      // PCAP â€” proxy URL so browser download works
      try {
        const pcapRes = await fetch(`${baseUrl}/apiv2/tasks/get/pcap/${engineJobId}/`, { headers });
        if (pcapRes.ok) {
          evidence.push({
            evidence_type: 'pcap',
            name: 'Traffic.pcap',
            url: submissionId ? `/api/submissions/${submissionId}/evidence/pcap` : null
          });
        }
      } catch { /* skip */ }

      // Dropped files
      try {
        const droppedRes = await fetch(`${baseUrl}/apiv2/tasks/get/dropped/${engineJobId}/`, { headers });
        if (droppedRes.ok) {
          evidence.push({
            evidence_type: 'dropped',
            name: 'DroppedFiles.zip',
            url: submissionId ? `/api/submissions/${submissionId}/evidence/dropped` : null
          });
        }
      } catch { /* skip */ }

      return evidence;
    } catch (err) {
      return [];
    }
  }

  async cancel(engineJobId) {
    if (!this._isConfigured()) {
      return { engine_job_id: engineJobId, cancelled: false, reason: 'engine_not_configured' };
    }

    try {
      const baseUrl = this._getBaseUrl();
      // fetch is available natively in Node 24

      const headers = { 'Content-Type': 'application/json' };
      if (this._config().apiKey) {
        headers['Authorization'] = `Bearer ${this._config().apiKey}`;
      }

      const response = await fetch(`${baseUrl}/apiv2/tasks/delete/${engineJobId}/`, {
        method: 'POST',
        headers
      });

      return {
        engine_job_id: engineJobId,
        cancelled: response.ok,
        reason: response.ok ? 'cancelled' : 'cancel_failed'
      };
    } catch (err) {
      return { engine_job_id: engineJobId, cancelled: false, reason: err.message };
    }
  }

  async cleanup(engineJobId) {
    if (!this._isConfigured()) {
      return { engine_job_id: engineJobId, cleaned: false, reason: 'engine_not_configured' };
    }

    try {
      const baseUrl = this._getBaseUrl();
      // fetch is available natively in Node 24

      const headers = {};
      if (this._config().apiKey) {
        headers['Authorization'] = `Bearer ${this._config().apiKey}`;
      }

      const deleteTask = async (status) => {
        const suffix = status ? `${engineJobId}/${status}/` : `${engineJobId}/`;
        const response = await fetch(`${baseUrl}/apiv2/tasks/delete/${suffix}`, {
          method: 'GET',
          headers
        });
        const result = await response.json().catch(() => null);
        const apiFailed = Boolean(result && (result.error || result.failed));
        return { response, result, apiFailed };
      };

      let cleanupResult = await deleteTask();
      if (cleanupResult.apiFailed) {
        const status = await this.getStatus(engineJobId);
        const capeStatus = status.cape_status || status.status;
        if (capeStatus === 'not_found') {
          return {
            engine_job_id: engineJobId,
            cleaned: true,
            reason: 'already_absent'
          };
        }
        if (capeStatus && !['not_found', 'error', 'unknown'].includes(capeStatus)) {
          cleanupResult = await deleteTask(capeStatus);
        }
      }

      return {
        engine_job_id: engineJobId,
        cleaned: cleanupResult.response.ok && !cleanupResult.apiFailed,
        reason: cleanupResult.response.ok && !cleanupResult.apiFailed
          ? 'cleaned'
          : (cleanupResult.result?.failed || cleanupResult.result?.error || 'cleanup_failed')
      };
    } catch (err) {
      return { engine_job_id: engineJobId, cleaned: false, reason: err.message };
    }
  }

  async capabilities() {
    return {
      engine: 'cape',
      description: 'CAPE sandbox engine. Supports dynamic analysis of executables and scripts.',
      supported_artifact_types: ['url', 'exe', 'dll', 'msi', 'docm', 'xlsm', 'ps1', 'js', 'vbs', 'html', 'htm'],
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
    const result = rawData || {};
    const network = result.network || {};
    const malscore = typeof result.malscore === 'number' ? result.malscore : null;

    const rawSigs = Array.isArray(result.signatures) ? result.signatures : [];
    let verdict = 'unknown';
    let confidence = malscore !== null ? Math.min(100, Math.round(malscore * 10)) : 0;
    if (rawSigs.length > 0) {
      if (malscore !== null) {
        if (malscore >= 7) verdict = 'malicious';
        else if (malscore >= 3) verdict = 'suspicious';
        else if (malscore > 0) verdict = 'clean';
      } else {
        verdict = 'suspicious';
      }
    } else if (malscore !== null && malscore > 0) {
      if (malscore >= 7) verdict = 'malicious';
      else if (malscore >= 3) verdict = 'suspicious';
      else verdict = 'clean';
    }

    const processes = result.behavior && Array.isArray(result.behavior.processes)
      ? result.behavior.processes.map(p => ({ name: p.process_name || p.name, pid: p.process_id || p.pid }))
      : [];

    const allHostIps = Array.isArray(network.hosts)
      ? network.hosts.map(h => (typeof h === 'string' ? h : h.ip)).filter(Boolean)
      : [];

    const topSig = rawSigs[0];
    let summary;
    if (rawSigs.length > 0) {
      summary = `${rawSigs.length} signature(s) matched. Top: ${topSig.name}. Malscore: ${malscore ?? 'n/a'}.`;
    } else {
      summary = `Malscore: ${malscore ?? 'n/a'}. No signatures triggered.`;
    }

    return {
      engine: 'cape',
      engine_job_id: engineJobId,
      status: 'completed',
      verdict,
      malscore,
      confidence,
      summary,
      signatures: rawSigs.map(s => ({
        name: s.name || '',
        description: s.description || '',
        severity: s.severity || 1
      })),
      process_tree: result.behavior && Array.isArray(result.behavior.processtree)
        ? result.behavior.processtree
        : [],
      processes,
      network: {
        hosts: allHostIps,
        domains: Array.isArray(network.domains)
          ? network.domains.map(d => (typeof d === 'string' ? d : d.domain || d.hostname)).filter(Boolean)
          : []
      },
      dropped_files: Array.isArray(result.dropped) ? result.dropped : [],
      yara_hits: Array.isArray(result.yara) ? result.yara : [],
      pcap_refs: network.pcap_sha256 ? [network.pcap_sha256] : [],
      evidence_refs: [],
      raw_engine_refs: { engine_job_id: engineJobId }
    };
  }
}

module.exports = CapeEngine;
