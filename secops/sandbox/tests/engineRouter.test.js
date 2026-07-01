'use strict';

/**
 * Engine router tests.
 *
 * Tests cover all routing rules from services/engineRouter.js using the
 * config/engineConfig.js *_ENABLED flags. The router reads config
 * dynamically, so no module-cache reset is required between tests.
 *
 * No network calls are made.
 */

const { route } = require('../services/engineRouter');

// Snapshot of env vars to restore after each test.
const ORIGINAL_ENV = { ...process.env };

function clearEngineEnv() {
  [
    'SANDBOX_ENGINE_MODE', 'DEFAULT_ENGINE', 'ALLOW_EXTERNAL_SUBMISSION',
    'LOOKYLOO_ENABLED', 'LOOKYLOO_BASE_URL',
    'ASSEMBLYLINE_ENABLED', 'ASSEMBLYLINE_BASE_URL', 'ASSEMBLYLINE_USER', 'ASSEMBLYLINE_API_KEY',
    'CAPE_ENABLED', 'CAPE_BASE_URL'
  ].forEach((k) => delete process.env[k]);
}

beforeEach(() => {
  clearEngineEnv();
  // Default to real mode for routing tests; individual tests override.
  process.env.SANDBOX_ENGINE_MODE = 'real';
});

afterEach(() => {
  for (const key of Object.keys(process.env)) {
    if (!(key in ORIGINAL_ENV)) delete process.env[key];
  }
  Object.assign(process.env, ORIGINAL_ENV);
});

// Helpers to fully configure an engine in one call.
function enableLookyloo() {
  process.env.LOOKYLOO_ENABLED = 'true';
  process.env.LOOKYLOO_BASE_URL = 'http://localhost:5100';
}
function enableCape() {
  process.env.CAPE_ENABLED = 'true';
  process.env.CAPE_BASE_URL = 'http://cape.internal';
}
function enableAssemblyline() {
  process.env.ASSEMBLYLINE_ENABLED = 'true';
  process.env.ASSEMBLYLINE_BASE_URL = 'https://al.internal';
  process.env.ASSEMBLYLINE_USER = 'al-user';
  process.env.ASSEMBLYLINE_API_KEY = 'al-key';
}

// -------------------------------------------------------------------------
// Mock mode
// -------------------------------------------------------------------------

describe('Mock mode (SANDBOX_ENGINE_MODE=mock)', () => {
  test('always routes to localMockEngine for URL artifact even if Lookyloo is configured', () => {
    process.env.SANDBOX_ENGINE_MODE = 'mock';
    enableLookyloo();

    const result = route({ artifact_type: 'url' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(false);
    expect(result.routing_reason).toBe('sandbox_engine_mode_is_mock');
  });

  test('always routes to localMockEngine for EXE artifact even if CAPE is configured', () => {
    process.env.SANDBOX_ENGINE_MODE = 'mock';
    enableCape();

    const result = route({ artifact_type: 'exe' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.routing_reason).toBe('sandbox_engine_mode_is_mock');
  });
});

// -------------------------------------------------------------------------
// URL routing
// -------------------------------------------------------------------------

describe('URL routing (real mode)', () => {
  test('routes URL to CAPE when enabled and configured', () => {
    enableCape();
    const result = route({ artifact_type: 'url' });
    expect(result.selected_engine).toBe('cape');
    expect(result.fallback_used).toBe(false);
    expect(result.routing_reason).toBe('artifact_type:url');
  });

  test('falls back to localMockEngine when CAPE is disabled', () => {
    // CAPE_ENABLED not set
    const result = route({ artifact_type: 'url' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe('cape_not_configured');
  });

  test('falls back to localMockEngine when enabled but missing base URL', () => {
    process.env.CAPE_ENABLED = 'true';
    // no CAPE_BASE_URL
    const result = route({ artifact_type: 'url' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(true);
  });

  test('infers url artifact_type from url field when type is missing', () => {
    enableCape();
    const result = route({ url: 'https://example.com' });
    expect(result.selected_engine).toBe('cape');
  });
});

// -------------------------------------------------------------------------
// EXE / script routing
// -------------------------------------------------------------------------

describe('EXE / script routing (real mode)', () => {
  const exeTypes = ['exe', 'dll', 'msi', 'docm', 'xlsm', 'ps1', 'js', 'vbs', 'html', 'htm'];

  test.each(exeTypes)('%s routes to CAPE when enabled and configured', (type) => {
    enableCape();
    const result = route({ artifact_type: type });
    expect(result.selected_engine).toBe('cape');
    expect(result.fallback_used).toBe(false);
    expect(result.routing_reason).toBe(`artifact_type:${type}`);
  });

  test('falls back to localMockEngine when CAPE is disabled', () => {
    const result = route({ artifact_type: 'exe' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe('cape_not_configured');
  });

  test('infers exe artifact_type from fileName extension', () => {
    enableCape();
    const result = route({ fileName: 'invoice.exe' });
    expect(result.selected_engine).toBe('cape');
  });
});

// -------------------------------------------------------------------------
// File / hash routing
// -------------------------------------------------------------------------

describe('File / hash routing (real mode)', () => {
  const fileTypes = ['file', 'pdf', 'zip', 'hash', 'sha256', 'unknown'];

  test.each(fileTypes)('%s routes to Assemblyline when enabled and configured', (type) => {
    enableAssemblyline();
    const result = route({ artifact_type: type });
    expect(result.selected_engine).toBe('assemblyline');
    expect(result.fallback_used).toBe(false);
    expect(result.routing_reason).toBe(`artifact_type:${type}`);
  });

  test('falls back to localMockEngine when Assemblyline is disabled', () => {
    const result = route({ artifact_type: 'file' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe('assemblyline_not_configured');
  });

  test('falls back when enabled but missing user/api key', () => {
    process.env.ASSEMBLYLINE_ENABLED = 'true';
    process.env.ASSEMBLYLINE_BASE_URL = 'https://al.internal';
    // no user / api key
    const result = route({ artifact_type: 'pdf' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(true);
  });
});

// -------------------------------------------------------------------------
// Sensitive artifact falls back (no external submission)
// -------------------------------------------------------------------------

describe('Sensitive artifact handling', () => {
  test('sensitive URL falls back to localMockEngine when ALLOW_EXTERNAL_SUBMISSION=false', () => {
    enableCape();
    process.env.ALLOW_EXTERNAL_SUBMISSION = 'false';

    const result = route({ artifact_type: 'url', sensitive: true });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe('sensitive_external_submission_disabled');
  });

  test('sensitive URL falls back when ALLOW_EXTERNAL_SUBMISSION is absent', () => {
    enableCape();
    // ALLOW_EXTERNAL_SUBMISSION not set (defaults false)
    const result = route({ artifact_type: 'url', sensitive: true });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(true);
  });

  test('sensitive URL uses CAPE when ALLOW_EXTERNAL_SUBMISSION=true', () => {
    enableCape();
    process.env.ALLOW_EXTERNAL_SUBMISSION = 'true';

    const result = route({ artifact_type: 'url', sensitive: true });
    expect(result.selected_engine).toBe('cape');
    expect(result.fallback_used).toBe(false);
  });

  test('non-sensitive URL uses CAPE regardless of ALLOW_EXTERNAL_SUBMISSION', () => {
    enableCape();
    process.env.ALLOW_EXTERNAL_SUBMISSION = 'false';

    const result = route({ artifact_type: 'url', sensitive: false });
    expect(result.selected_engine).toBe('cape');
  });

  test('accepts sensitive as the string "true"', () => {
    enableCape();
    process.env.ALLOW_EXTERNAL_SUBMISSION = 'false';

    const result = route({ artifact_type: 'url', sensitive: 'true' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(true);
  });
});

// -------------------------------------------------------------------------
// requested_engine override
// -------------------------------------------------------------------------

describe('requested_engine override (real mode)', () => {
  test('honours requested_engine when it is configured', () => {
    enableCape();
    // Ask for CAPE even though artifact_type is URL
    const result = route({ artifact_type: 'url', requested_engine: 'cape' });
    expect(result.selected_engine).toBe('cape');
    expect(result.routing_reason).toBe('requested_engine:cape');
    expect(result.fallback_used).toBe(false);
  });

  test('requested but disabled engine falls back to localMockEngine', () => {
    // CAPE not enabled
    const result = route({ artifact_type: 'url', requested_engine: 'cape' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(true);
    expect(result.blocked_reason).toBe('cape_not_configured');
  });

  test('ignores invalid requested_engine and routes by artifact_type', () => {
    enableCape();
    const result = route({ artifact_type: 'exe', requested_engine: 'unknown_engine' });
    expect(result.selected_engine).toBe('cape');
    expect(result.routing_reason).toBe('artifact_type:exe');
  });

  test('can override to localMockEngine via requested_engine', () => {
    enableLookyloo();
    const result = route({ artifact_type: 'url', requested_engine: 'localMockEngine' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.routing_reason).toBe('requested_engine:localMockEngine');
    expect(result.fallback_used).toBe(false);
  });
});

// -------------------------------------------------------------------------
// Unknown artifact type fallback
// -------------------------------------------------------------------------

describe('Unknown artifact type handling (real mode)', () => {
  test('unrecognised artifact type routes to assemblyline group is bypassed; defaults to localMockEngine when unconfigured', () => {
    // 'iso' is not in any set; engineForType returns null -> DEFAULT_ENGINE
    process.env.DEFAULT_ENGINE = 'localMockEngine';
    const result = route({ artifact_type: 'iso' });
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(false);
  });

  test('handles missing artifact_type gracefully (infers unknown -> assemblyline group)', () => {
    enableAssemblyline();
    const result = route({});
    // inferArtifactType returns 'unknown' which maps to assemblyline
    expect(result.selected_engine).toBe('assemblyline');
  });

  test('missing artifact_type with no engines configured falls back to localMockEngine', () => {
    const result = route({});
    expect(result.selected_engine).toBe('localMockEngine');
    expect(result.fallback_used).toBe(true);
  });
});
