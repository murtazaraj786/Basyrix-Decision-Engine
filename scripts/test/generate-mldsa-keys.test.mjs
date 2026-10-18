import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, statSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
test('generates an issuer-only private file, matched public configuration and refuses overwrite', async () => {
 const dir=mkdtempSync(join(tmpdir(),'mldsa-keygen-test-'));
 const target=join(dir,'keys');
 try {
  const output=execFileSync(process.execPath,['scripts/generate-mldsa-keys.mjs','--out-dir',target],{encoding:'utf8'});
  const raw=readFileSync(join(target,'issuer-secrets.json'),'utf8');
  const issuer=JSON.parse(raw);
  const verifier=JSON.parse(readFileSync(join(target,'verifier-bindings.json'),'utf8'));
  assert.equal(issuer.AUTH_TOKEN_PROFILE,'ML-DSA-87');
  assert.equal(verifier.MLDSA_PRIVATE_KEY,undefined);
  assert.equal(verifier.MLDSA_PUBLIC_KEY,issuer.MLDSA_PUBLIC_KEY);
  assert.equal(statSync(join(target,'issuer-secrets.json')).mode & 0o777,0o600);
  assert.equal(statSync(target).mode & 0o777,0o700);
  assert.ok(!output.includes(issuer.MLDSA_PRIVATE_KEY));
  const pub=await crypto.subtle.importKey('spki',Buffer.from(verifier.MLDSA_PUBLIC_KEY,'base64'),'ML-DSA-87',false,['verify']);
  const priv=await crypto.subtle.importKey('pkcs8',Buffer.from(issuer.MLDSA_PRIVATE_KEY,'base64'),'ML-DSA-87',false,['sign']);
  const message=new TextEncoder().encode('test-only provisioning check');
  assert.ok(await crypto.subtle.verify('ML-DSA-87',pub,await crypto.subtle.sign('ML-DSA-87',priv,message),message));
  assert.notEqual(spawnSync(process.execPath,['scripts/generate-mldsa-keys.mjs','--out-dir',target]).status,0);
  assert.equal(readFileSync(join(target,'issuer-secrets.json'),'utf8'),raw);
 } finally {rmSync(dir,{recursive:true,force:true});}
});
