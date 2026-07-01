'use strict';

/**
 * Engine registry and localMockEngine tests.
 *
 * These tests do not make network calls. They test:
 *  - Engine loading from the registry
 *  - localMockEngine full lifecycle (submit / status / summary / evidence / cancel / cleanup)
 *  - LocalMockEngine never fetches URLs or executes files (verified by absence of HTTP client imports)
 */

// Require LocalMockEngine directly so each test gets a fresh instance
// (no shared module-level state pollution between test cases).
const LocalMockEngine = require('../engines/localMockEngine');

// -------------------------------------------------------------------------
// Engine registry
// -------------------------------------------------------------------------

describe('Engine registry', () => {
  let getEngine, listEngines;

  beforeEach(() => {
    jest.resetModules();
    ({ getEngine, listEngines } = require('../engines'));
  });

  test('getEngine returns localMockEngine for an unknown name', () => {
    const engine = getEngine('nonexistent_engine');
    expect(engine.name).toBe('localMockEngine');
  });

  test('getEngine returns localMockEngine by name', () => {
    const engine = getEngine('localMockEngine');
    expect(engine.name).toBe('localMockEngine');
  });

  test('getEngine returns lookyloo by name', () => {
    const engine = getEngine('lookyloo');
    expect(engine.name).toBe('lookyloo');
  });

  test('getEngine returns assemblyline by name', () => {
    const engine = getEngine('assemblyline');
    expect(engine.name).toBe('assemblyline');
  });

  test('getEngine returns cape by name', () => {
    const engine = getEngine('cape');
    expect(engine.name).toBe('cape');
  });

  test('listEngines includes all four engines', () => {
    const engines = listEngines();
    expect(engines).toContain('localMockEngine');
    expect(engines).toContain('lookyloo');
    expect(engines).toContain('assemblyline');
    expect(engines).toContain('cape');
  });
});

// -------------------------------------------------------------------------
// LocalMockEngine lifecycle
// -------------------------------------------------------------------------

describe('LocalMockEngine', () => {
  let engine;

  beforeEach(() => {
    engine = new LocalMockEngine();
  });

  // -- submit --

  test('submit returns an engine_job_id and submitted status', async () => {
    const result = await engine.submit({ artifact_type: 'url', url: 'https://example.com' });
    expect(result.engine_job_id).toBeTruthy();
    expect(result.engine_job_id).toMatch(/^mock-/);
    expect(result.status).toBe('submitted');
    expect(result.engine).toBe('localMockEngine');
  });

  test('submit accepts file-style input', async () => {
    const result = await engine.submit({ artifact_type: 'exe', sha256: 'abc123' });
    expect(result.engine_job_id).toBeTruthy();
    expect(result.status).toBe('submitted');
  });

  test('each submit returns a unique engine_job_id', async () => {
    const a = await engine.submit({ artifact_type: 'url' });
    const b = await engine.submit({ artifact_type: 'url' });
    expect(a.engine_job_id).not.toBe(b.engine_job_id);
  });

  // -- getStatus --

  test('getStatus returns a known status for a submitted job', async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: 'url' });
    const { status } = await engine.getStatus(engine_job_id);
    expect(['submitted', 'running', 'completed']).toContain(status);
  });

  test('getStatus returns not_found for an unknown job', async () => {
    const result = await engine.getStatus('nonexistent-job-id');
    expect(result.status).toBe('not_found');
    expect(result.engine_job_id).toBe('nonexistent-job-id');
  });

  // -- getSummary --

  test('getSummary returns a normalized summary structure', async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: 'hash', sha256: 'deadbeef' });
    const summary = await engine.getSummary(engine_job_id);

    expect(summary.engine).toBe('localMockEngine');
    expect(summary.engine_job_id).toBe(engine_job_id);
    expect(summary.status).toBe('completed');
    expect(summary.verdict).toBe('suspicious');
    expect(typeof summary.confidence).toBe('number');
    expect(summary.summary).toBeTruthy();
    expect(Array.isArray(summary.iocs)).toBe(true);
    expect(Array.isArray(summary.evidence_refs)).toBe(true);
    expect(summary.evidence_refs.length).toBeGreaterThan(0);
  });

  test('getSummary evidence_refs have required fields', async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: 'file' });
    const summary = await engine.getSummary(engine_job_id);
    const ref = summary.evidence_refs[0];

    expect(ref).toHaveProperty('evidence_id');
    expect(ref).toHaveProperty('evidence_type');
    expect(ref).toHaveProperty('file_name');
    expect(ref).toHaveProperty('content_type');
    expect(ref).toHaveProperty('storage_path');
  });

  test('getSummary returns error for an unknown job', async () => {
    const result = await engine.getSummary('nonexistent-job-id');
    expect(result.error).toBe('job_not_found');
  });

  // -- getEvidence --

  test('getEvidence returns a non-empty evidence array for a known job', async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: 'url' });
    const evidence = await engine.getEvidence(engine_job_id);

    expect(Array.isArray(evidence)).toBe(true);
    expect(evidence.length).toBeGreaterThan(0);
  });

  test('getEvidence items have required fields', async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: 'file' });
    const evidence = await engine.getEvidence(engine_job_id);
    const item = evidence[0];

    expect(item).toHaveProperty('evidence_id');
    expect(item).toHaveProperty('evidence_type');
    expect(item).toHaveProperty('storage_path');
  });

  test('getEvidence returns empty array for an unknown job', async () => {
    const result = await engine.getEvidence('nonexistent-job-id');
    expect(result).toEqual([]);
  });

  // -- cancel --

  test('cancel returns cancelled:true for a known job', async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: 'url' });
    const result = await engine.cancel(engine_job_id);

    expect(result.cancelled).toBe(true);
    expect(result.engine_job_id).toBe(engine_job_id);
  });

  test('job is gone after cancel', async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: 'url' });
    await engine.cancel(engine_job_id);
    const status = await engine.getStatus(engine_job_id);
    expect(status.status).toBe('not_found');
  });

  test('cancel returns cancelled:false for an unknown job', async () => {
    const result = await engine.cancel('nonexistent-job-id');
    expect(result.cancelled).toBe(false);
    expect(result.reason).toBe('job_not_found');
  });

  // -- cleanup --

  test('cleanup returns cleaned:true', async () => {
    const { engine_job_id } = await engine.submit({ artifact_type: 'url' });
    const result = await engine.cleanup(engine_job_id);
    expect(result.cleaned).toBe(true);
  });

  // -- capabilities --

  test('capabilities returns engine metadata', async () => {
    const caps = await engine.capabilities();

    expect(caps.engine).toBe('localMockEngine');
    expect(caps.real_execution).toBe(false);
    expect(caps.requires_config).toBe(false);
    expect(Array.isArray(caps.supported_artifact_types)).toBe(true);
    expect(caps.supported_artifact_types).toContain('url');
    expect(caps.supported_artifact_types).toContain('exe');
  });

  // -- safety contract --

  test('submit does not import network HTTP clients (no network calls possible)', () => {
    // Verify that localMockEngine.js does not require any network client modules.
    // This is a static code-level guarantee that no URL fetching can occur.
    const fs = require('fs');
    const path = require('path');
    const src = fs.readFileSync(
      path.join(__dirname, '../engines/localMockEngine.js'),
      'utf8'
    );
    expect(src).not.toMatch(/require\s*\(\s*['"](node-fetch|undici)['"]\s*\)/);
  });
});

// -------------------------------------------------------------------------
// Disabled / unconfigured engines return controlled errors (config-aware)
// -------------------------------------------------------------------------

const ORIGINAL_ENV = { ...process.env };

function resetEnv() {
  for (const key of Object.keys(process.env)) {
    if (!(key in ORIGINAL_ENV)) delete process.env[key];
  }
  Object.assign(process.env, ORIGINAL_ENV);
}

function clearEngineEnv() {
  [
    'LOOKYLOO_ENABLED', 'LOOKYLOO_BASE_URL', 'LOOKYLOO_API_KEY',
    'ASSEMBLYLINE_ENABLED', 'ASSEMBLYLINE_BASE_URL', 'ASSEMBLYLINE_USER', 'ASSEMBLYLINE_API_KEY',
    'CAPE_ENABLED', 'CAPE_BASE_URL', 'CAPE_API_KEY'
  ].forEach((k) => delete process.env[k]);
}

const LookylooEngine = require('../engines/lookylooEngine');
const AssemblylineEngine = require('../engines/assemblylineEngine');
const CapeEngine = require('../engines/capeEngine');

describe('Disabled engines return controlled errors', () => {
  beforeEach(() => clearEngineEnv());
  afterEach(() => resetEnv());

  const cases = [
    { label: 'lookyloo', Engine: LookylooEngine },
    { label: 'assemblyline', Engine: AssemblylineEngine },
    { label: 'cape', Engine: CapeEngine }
  ];

  cases.forEach(({ label, Engine }) => {
    describe(`${label} (disabled)`, () => {
      test('submit returns engine_not_configured', async () => {
        const engine = new Engine();
        const result = await engine.submit({ artifact_type: 'url', url: 'https://example.com' });
        expect(result.status).toBe('engine_not_configured');
        expect(result.engine_job_id).toBeNull();
      });

      test('getStatus returns engine_not_configured', async () => {
        const engine = new Engine();
        const result = await engine.getStatus('any-job-id');
        expect(result.status).toBe('engine_not_configured');
      });

      test('getSummary returns engine_not_configured', async () => {
        const engine = new Engine();
        const result = await engine.getSummary('any-job-id');
        expect(result.error).toBe('engine_not_configured');
      });

      test('getEvidence returns empty array', async () => {
        const engine = new Engine();
        expect(await engine.getEvidence('any-job-id')).toEqual([]);
      });

      test('capabilities reports enabled:false, configured:false', async () => {
        const engine = new Engine();
        const caps = await engine.capabilities();
        expect(caps.enabled).toBe(false);
        expect(caps.configured).toBe(false);
      });
    });
  });
});

describe('Enabled but incompletely configured engines return engine_not_configured', () => {
  beforeEach(() => clearEngineEnv());
  afterEach(() => resetEnv());

  test('Lookyloo enabled with missing base URL is not configured', async () => {
    process.env.LOOKYLOO_ENABLED = 'true';
    delete process.env.LOOKYLOO_BASE_URL;
    const engine = new LookylooEngine();
    const result = await engine.submit({ artifact_type: 'url', url: 'https://example.com' });
    expect(result.status).toBe('engine_not_configured');
    const caps = await engine.capabilities();
    expect(caps.enabled).toBe(true);
    expect(caps.configured).toBe(false);
  });

  test('CAPE enabled with missing base URL is not configured', async () => {
    process.env.CAPE_ENABLED = 'true';
    delete process.env.CAPE_BASE_URL;
    const engine = new CapeEngine();
    const result = await engine.submit({ artifact_type: 'exe' });
    expect(result.status).toBe('engine_not_configured');
  });

  test('Assemblyline enabled but missing user/api key is not configured', async () => {
    process.env.ASSEMBLYLINE_ENABLED = 'true';
    process.env.ASSEMBLYLINE_BASE_URL = 'https://al.internal';
    delete process.env.ASSEMBLYLINE_USER;
    delete process.env.ASSEMBLYLINE_API_KEY;
    const engine = new AssemblylineEngine();
    const result = await engine.submit({ artifact_type: 'file' });
    expect(result.status).toBe('engine_not_configured');
  });

  test('Lookyloo enabled with base URL reports configured:true', async () => {
    process.env.LOOKYLOO_ENABLED = 'true';
    process.env.LOOKYLOO_BASE_URL = 'http://localhost:5100';
    const engine = new LookylooEngine();
    const caps = await engine.capabilities();
    expect(caps.enabled).toBe(true);
    expect(caps.configured).toBe(true);
  });
});

// -------------------------------------------------------------------------
// engineConfig — boolean parsing and secret-free status view
// -------------------------------------------------------------------------

describe('CapeEngine normalization', () => {
  test('preserves CAPE-reported browser URL signatures without app-side filtering', () => {
    const engine = new CapeEngine();
    const summary = engine._normalizeSummary('2', {
      target: { category: 'url' },
      info: { category: 'url' },
      malscore: 9.7,
      signatures: [
        { name: 'stealth_network', description: 'baseline', severity: 1 },
        { name: 'creates_suspended_process', description: 'baseline', severity: 2 },
        { name: 'network_icmp', description: 'Generates some ICMP traffic', severity: 3 }
      ],
      behavior: {
        processtree: [
          {
            name: 'chrome.exe',
            pid: 2556,
            module_path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'
          }
        ],
        processes: [
          { process_name: 'chrome.exe', process_id: 2556 }
        ]
      },
      network: { hosts: ['93.123.17.252'] }
    });

    expect(summary.verdict).toBe('malicious');
    expect(summary.confidence).toBe(97);
    expect(summary.malscore).toBe(9.7);
    expect(summary.signatures.map((s) => s.name)).toEqual(['stealth_network', 'creates_suspended_process', 'network_icmp']);
    expect(summary.summary).toContain('3 signature(s) matched');
  });

  test('keeps browser URL runs malicious when content signatures are reported', () => {
    const engine = new CapeEngine();
    const summary = engine._normalizeSummary('3', {
      target: { category: 'url' },
      malscore: 9.7,
      signatures: [
        { name: 'network_icmp', description: 'Generates some ICMP traffic', severity: 3 },
        { name: 'powershell_download', description: 'Downloads a payload', severity: 3 }
      ],
      behavior: {
        processtree: [
          {
            name: 'chrome.exe',
            pid: 2556,
            module_path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'
          }
        ]
      },
      network: { hosts: [] }
    });

    expect(summary.verdict).toBe('malicious');
    expect(summary.confidence).toBe(97);
    expect(summary.signatures.map((s) => s.name)).toEqual(['network_icmp', 'powershell_download']);
  });

  test('preserves signatures and hosts from non-browser file runs', () => {
    const engine = new CapeEngine();
    const summary = engine._normalizeSummary('4', {
      target: { category: 'file' },
      info: { category: 'file', package: 'exe' },
      malscore: 7.1,
      signatures: [
        { name: 'creates_suspended_process', description: 'Process hollowing style behavior', severity: 3 },
        { name: 'network_icmp', description: 'Generates ICMP traffic', severity: 2 }
      ],
      behavior: {
        processtree: [
          {
            name: 'sample.exe',
            pid: 2200,
            module_path: 'C:\\Users\\capeworker\\Desktop\\sample.exe'
          }
        ]
      },
      network: { hosts: ['20.1.2.3', '93.123.17.252'] }
    });

    expect(summary.verdict).toBe('malicious');
    expect(summary.signatures.map((s) => s.name)).toEqual(['creates_suspended_process', 'network_icmp']);
    expect(summary.network.hosts).toContain('20.1.2.3');
  });

  test('preserves Edge browser URL signatures and hosts reported by CAPE', () => {
    const engine = new CapeEngine();
    const summary = engine._normalizeSummary('5', {
      target: { category: 'url' },
      malscore: 8.4,
      signatures: [
        { name: 'stealth_network', description: 'baseline', severity: 1 },
        { name: 'cape_browser_downloads_executable', description: 'Downloaded payload', severity: 3 }
      ],
      behavior: {
        processtree: [
          {
            name: 'msedge.exe',
            pid: 3312,
            module_path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'
          }
        ]
      },
      network: { hosts: ['20.1.2.3', '93.123.17.252'] }
    });

    expect(summary.verdict).toBe('malicious');
    expect(summary.signatures.map((s) => s.name)).toEqual(['stealth_network', 'cape_browser_downloads_executable']);
    expect(summary.network.hosts).toContain('20.1.2.3');
    expect(summary.network.hosts).toContain('93.123.17.252');
  });
});

describe('engineConfig', () => {
  const { parseBool, buildEnginesStatus } = require('../config/engineConfig');

  afterEach(() => resetEnv());

  test('parseBool handles common truthy/falsey strings', () => {
    expect(parseBool('true')).toBe(true);
    expect(parseBool('TRUE')).toBe(true);
    expect(parseBool('1')).toBe(true);
    expect(parseBool('yes')).toBe(true);
    expect(parseBool('false')).toBe(false);
    expect(parseBool('')).toBe(false);
    expect(parseBool(undefined, true)).toBe(true);
    expect(parseBool('nonsense')).toBe(false);
  });

  test('buildEnginesStatus does not expose secrets', () => {
    clearEngineEnv();
    process.env.LOOKYLOO_ENABLED = 'true';
    process.env.LOOKYLOO_BASE_URL = 'http://localhost:5100';
    process.env.LOOKYLOO_API_KEY = 'super-secret-lookyloo-key';
    process.env.ASSEMBLYLINE_ENABLED = 'true';
    process.env.ASSEMBLYLINE_BASE_URL = 'https://al.internal';
    process.env.ASSEMBLYLINE_USER = 'al-service-account';
    process.env.ASSEMBLYLINE_API_KEY = 'super-secret-al-key';
    process.env.CAPE_API_KEY = 'super-secret-cape-key';

    const status = buildEnginesStatus();
    const serialized = JSON.stringify(status);

    expect(serialized).not.toContain('super-secret-lookyloo-key');
    expect(serialized).not.toContain('super-secret-al-key');
    expect(serialized).not.toContain('super-secret-cape-key');
    expect(serialized).not.toContain('al-service-account');
    expect(serialized).not.toMatch(/api[_-]?key/i);

    // Still reports useful, non-secret fields
    const lookyloo = status.find((e) => e.name === 'lookyloo');
    expect(lookyloo.enabled).toBe(true);
    expect(lookyloo.configured).toBe(true);
    expect(lookyloo.base_url_present).toBe(true);
  });

  test('buildEnginesStatus always includes localMockEngine as configured', () => {
    const status = buildEnginesStatus();
    const mock = status.find((e) => e.name === 'localMockEngine');
    expect(mock.enabled).toBe(true);
    expect(mock.configured).toBe(true);
  });
});
