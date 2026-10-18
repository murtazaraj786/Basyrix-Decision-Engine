import { test } from 'node:test';
import assert from 'node:assert/strict';
import { auditAuthentication, bindingSummary, discoverAuthWorkers, policySummary } from '../cloudflare-auth-audit.mjs';

test('checks binding types without emitting secret or arbitrary configuration values', () => {
  const result = bindingSummary({ bindings: [{ type: 'secret_text', name: 'JWT_SIGNING_SECRET', text: 'NEVER-LOG' }, { type: 'd1', name: 'AUTH_DB', id: 'PRIVATE-ID' }, { type: 'plain_text', name: 'DEBUG_RETURN_PASSWORD_RESET_TOKEN', text: 'true' }] });
  assert.equal(result.signingSecretBindingPresent, true);
  assert.equal(result.authDatabaseBindingPresent, true);
  assert.equal(result.debugResetTokenEnabled, true);
  assert.ok(!JSON.stringify(result).includes('NEVER-LOG'));
  assert.ok(!JSON.stringify(result).includes('PRIVATE-ID'));
});
test('does not claim OTP or a general allow policy is MFA', () => {
  const result = policySummary({ decision: 'allow', include: [{ email: { email: 'PRIVATE-EMAIL' } }], require: [] });
  assert.equal(result.explicitMfaRequirement, false);
  assert.ok(!JSON.stringify(result).includes('PRIVATE-EMAIL'));
  assert.equal(policySummary({ decision: 'bypass', include: [{ everyone: {} }] }).includesEveryone, true);
});
test('discovers every source Worker that uses AUTH_DB', () => {
  const workers = discoverAuthWorkers();
  assert.equal(new Set(workers.map(w => w.name)).size, workers.length);
  assert.ok(workers.some(w => w.name === 'auth-api'));
  assert.ok(workers.some(w => w.name === 'secops-portal'));
});
test('does not interpret denied reads as missing production bindings', async () => {
  const report = await auditAuthentication({ accountId: 'test', workers: [{ name: 'auth-api' }], request: async () => ({ ok: false, status: 403, data: {} }) });
  assert.equal(report.workers[0].status, 'unknown');
  assert.equal(report.workers[0].signingSecretBindingPresent, undefined);
  assert.equal(report.legacyAccess.appInventory.status, 'unknown');
});

test('recognizes legacy issuer bindings even when secret-typed, without disclosing values', () => {
  const result = bindingSummary({ bindings: [{ name: 'ACCESS_TEAM_DOMAIN', type: 'secret_text', text: 'NEVER-LOG' }] });
  assert.deepEqual(result.legacyAccessBindingNames, ['ACCESS_TEAM_DOMAIN']);
  assert.ok(!JSON.stringify(result).includes('NEVER-LOG'));
});
test('completes the legacy inventory on an explicitly empty provider page', async () => {
  const report = await auditAuthentication({ accountId: 'test', workers: [], request: async () => ({ ok: true, status: 200, data: { result: [] } }) });
  assert.equal(report.legacyAccess.appInventory.complete, true);
  assert.deepEqual(report.legacyAccess.appInventory.matchingApps, []);
});
