import { createRequire } from 'node:module';
import { mkdtemp, readFile, writeFile, mkdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createPublicKey, generateKeyPairSync, decapsulate, createHash, verify } from 'node:crypto';
import { canonical } from '../services/mail-api/client/crypto.mjs';
const require = createRequire(resolve('services/mail-api/package.json'));
const { build } = require('esbuild');
const { Miniflare, convertV4MiniflareOptions } = require('miniflare');
const dir = await mkdtemp(join(tmpdir(), 'basyrix-mail-pqc-proof-'));
let mf;
try {
  const file = join(dir, 'worker.mjs');
  await build({ entryPoints: ['scripts/canaries/mail-pqc.mjs'], outfile: file, bundle: true, format: 'esm', platform: 'browser', target: 'es2022', logLevel: 'silent' });
  mf = new Miniflare(convertV4MiniflareOptions({ modules: true, script: await readFile(file, 'utf8'), compatibilityDate: '2025-04-01', compatibilityFlags: ['nodejs_compat', 'webcrypto_modern_algorithms'] }));
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-1024');
  const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-1568);
  const response = await mf.dispatchFetch('https://mail-proof.invalid/', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ publicKey: raw.toString('base64') }) });
  const proof = await response.json();
  if (!response.ok || !proof.passed) throw new Error('workerd mail proof failed');
  const prefix = Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex');
  const signer = createPublicKey({ key: Buffer.concat([prefix, Buffer.from(proof.interop.publicKey, 'base64')]), type: 'spki', format: 'der' });
  const signature = Buffer.from(proof.interop.signature, 'base64'), message = Buffer.from(canonical(proof.interop.message));
  if (!verify(null, message, signer, signature)) throw new Error('OpenSSL rejected workerd browser-code signature');
  signature[0] ^= 1;
  if (verify(null, message, signer, signature)) throw new Error('OpenSSL accepted a modified signature');
  const shared = decapsulate(privateKey, Buffer.from(proof.interop.kemCiphertext, 'base64'));
  if (createHash('sha512').update(shared).digest('base64') !== proof.interop.sharedSecretHash) throw new Error('OpenSSL KEM interop failed');
  delete proof.interop;
  const evidence = { observedAt: new Date().toISOString(), ...proof, sourceCommit: process.env.GITHUB_SHA ?? 'working-tree',
    runtime: { node: process.version, openssl: process.versions.openssl, workerd: require('workerd/package.json').version, compatibilityDate: '2025-04-01' },
    independentVerification: { opensslSignature: true, corruptSignatureRejected: true, opensslKem: true },
    limits: ['Ephemeral local runtime only; no production mail or stored keys.', 'Not independent protocol review, browser side-channel assurance, CAVP or FIPS 140-3 module validation.'] };
  await mkdir('security-reports', { recursive: true });
  await writeFile('security-reports/mail-pqc-runtime.json', JSON.stringify(evidence, null, 2) + '\n');
  console.log(JSON.stringify(evidence));
} finally { await mf?.dispose(); await rm(dir, { recursive: true, force: true }); }
