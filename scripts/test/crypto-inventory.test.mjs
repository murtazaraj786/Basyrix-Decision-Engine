import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanSources, compareBaseline, renderReport } from '../crypto-inventory.mjs';

test('detects cryptographic operations and TLS bypasses without disclosing literals', () => {
  const secret = 'private-fixture-value';
  const findings = scanSources([{ path: 'service.ts', text: `crypto.subtle.encrypt({name:"AES-GCM"}, key, data);\nfetch("https://example.test/?token=${secret}", {rejectUnauthorized:false});` }]);
  assert.deepEqual(findings.map(f => f.rule).sort(), ['tls-bypass', 'transport', 'webcrypto']);
  assert.equal(findings.find(f => f.rule === 'webcrypto').lines[0], 1);
  assert.ok(!JSON.stringify(findings).includes(secret));
});
test('blocks additions, removals and changed operations, but tolerates line shifts', () => {
  const scan = text => scanSources([{ path: 'a.ts', text }]);
  const baseline = scan('crypto.subtle.sign("HMAC", key, data)');
  assert.ok(compareBaseline(scan('\ncrypto.subtle.sign("HMAC", key, data)'), baseline));
  assert.ok(!compareBaseline(scan('crypto.subtle.sign("RSA", key, data)'), baseline));
  assert.ok(!compareBaseline([], baseline));
  assert.ok(!compareBaseline(scan('crypto.subtle.sign("HMAC", key, data)\nfetch(url)'), baseline));
});
test('covers native hashes, randomness, classical algorithms and storage bindings', () => {
  const f = scanSources([{ path: 'a.ts', text: 'createHash("sha256"); crypto.getRandomValues(bytes); // RS256\nstore: D1Database' }]);
  assert.deepEqual(f.map(x => x.rule).sort(), ['classical-public-key', 'native-crypto', 'platform-storage', 'random']);
});
test('HTML output escapes metadata and makes the evidence limitation visible', () => {
  const report = renderReport([{ path: '<script>bad</script>', rule: 'transport', lines: [1], risk: 'unknown' }], [], '');
  assert.ok(!report.includes('<script>bad</script>'));
  assert.ok(report.includes('&lt;script&gt;'));
  assert.ok(report.includes('not verified quantum-safe'));
  assert.ok(report.includes("default-src 'none'"));
});
