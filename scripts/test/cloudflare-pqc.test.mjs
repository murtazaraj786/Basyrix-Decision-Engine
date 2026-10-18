import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { auditCloudflare, certificateMetadata, safeSettings, safeErrorReasons } from '../cloudflare-pqc.mjs';
import { requiredHybridOptions } from '../cloudflare-tls-probe.mjs';

test('distinguishes actual ML-DSA keys and certificate signatures from classical EC', () => {
  const pq = certificateMetadata(readFileSync(new URL('./fixtures/mldsa44-public.crt', import.meta.url), 'utf8'));
  const classical = certificateMetadata(readFileSync(new URL('./fixtures/ec-public.crt', import.meta.url), 'utf8'));
  assert.equal(pq.keyAlgorithm, 'ml-dsa-44');
  assert.equal(pq.fips204Key, true);
  assert.equal(pq.signatureAlgorithmOid, '2.16.840.1.101.3.4.3.17');
  assert.equal(classical.keyAlgorithm, 'ec');
  assert.equal(classical.fips204Key, false);
});

test('TLS probe requires authenticated TLS 1.3 hybrid key exchange on Basyrix hosts', () => {
  const options = requiredHybridOptions('mail.basyrix.com');
  assert.equal(options.rejectUnauthorized, true);
  assert.equal(options.minVersion, 'TLSv1.3');
  assert.equal(options.maxVersion, 'TLSv1.3');
  assert.equal(options.ecdhCurve, 'X25519MLKEM768');
  assert.throws(() => requiredHybridOptions('basyrix.com.attacker.test'));
  assert.throws(() => requiredHybridOptions('127.0.0.1'));
});

test('never treats absent or unparseable certificates as FIPS 204 evidence', () => {
  assert.equal(certificateMetadata(undefined).keyAlgorithm, 'unknown');
  assert.equal(certificateMetadata('-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----').keyAlgorithm, 'unknown');
});
test('filters unrelated settings', () => {
  assert.deepEqual(safeSettings([{ id: 'secret', value: 'hidden' }, { id: 'tls_1_3', value: 'on' }]), [{ id: 'tls_1_3', value: 'on', editable: undefined }]);
});
test('distinguishes an ACM feature requirement from permission errors without disclosing response text', () => {
  assert.deepEqual(safeErrorReasons([{ message: 'Advanced Certificate Manager must be enabled for account private-fixture' }]), ['advanced-certificate-manager-required']);
  assert.deepEqual(safeErrorReasons([{ message: 'Authentication error for private-fixture' }]), ['access-restricted']);
  assert.deepEqual(safeErrorReasons([{ message: 'Permission denied for Advanced Certificate Manager' }]), ['access-restricted']);
  assert.deepEqual(safeErrorReasons([{ message: 'Advanced Certificate Manager request rejected' }]), ['advanced-certificate-manager-access-unresolved']);
  assert.deepEqual(safeErrorReasons([{ message: 'private-fixture' }]), ['provider-error-unclassified']);
});
test('reports permission gaps and strips key material and DNS contents', async () => {
  const paths = [];
  const report = await auditCloudflare({ zoneId: 'test', request: async path => {
    paths.push(path);
    if (path.includes('custom_trust_store')) return { ok: false, status: 403, data: { errors: [{ code: 10000, message: 'sensitive response' }] } };
    return { ok: true, status: 200, data: { result: [{ id: 'cert', private_key: 'NEVER-LOG', certificate: 'not a PEM', name: 'example.test', type: 'A', content: 'hidden-origin', proxied: true }] } };
  } });
  assert.equal(report.endpoints.customTrustStore.status, 'unknown');
  assert.equal(report.endpoints.aopCertificates.fips204KeyEvidence, false);
  assert.equal(report.endpoints.dns.complete, false);
  assert.ok(paths.every(p => p.startsWith('/zones/test/')));
  assert.ok(!JSON.stringify(report).includes('NEVER-LOG'));
  assert.ok(!JSON.stringify(report).includes('hidden-origin'));
  assert.ok(!JSON.stringify(report).includes('sensitive response'));
});
