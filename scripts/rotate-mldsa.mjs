#!/usr/bin/env node
// Three-phase ML-DSA-87 session key rotation across every auth-consuming Worker. Cloudflare secrets
// are write-only, so no phase reads a value back: slot A uses the original MLDSA_* names, slot B uses
// MLDSA_B_*, and exactly one slot signs (MLDSA_ACTIVE_SLOT). Every configured slot verifies, so a
// rotation never signs anyone out until the old slot is retired.
//
//   stage            new keypair into the empty slot: private on auth-api, public on every consumer
//   activate <slot>  flip signing to that slot on every consumer, auth-api last
//   retire <slot>    delete the old slot (after old sessions expire); irreversible
//
// Public-only checkpoint written to security-reports/mldsa-rotation-<phase>.json. See docs/key-rotation.md.
import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { discoverAuthWorkers } from './cloudflare-auth-audit.mjs';

const NAMES = { A: { pub: 'MLDSA_PUBLIC_KEY', priv: 'MLDSA_PRIVATE_KEY', kid: 'MLDSA_KEY_ID' }, B: { pub: 'MLDSA_B_PUBLIC_KEY', priv: 'MLDSA_B_PRIVATE_KEY', kid: 'MLDSA_B_KEY_ID' } };
const other = slot => (slot === 'A' ? 'B' : 'A');
const secret = (name, text) => ({ method: 'PUT', body: { name, type: 'secret_text', text } });

async function inventory({ workers, request }) {
  if (workers.length !== 8 || workers.filter(w => w.name === 'auth-api').length !== 1) throw new Error('unexpected auth-consumer inventory');
  const state = [];
  for (const worker of workers) {
    const settings = await request(`/workers/scripts/${worker.name}/settings`);
    const names = new Set((settings.settings?.bindings ?? settings.bindings ?? []).map(b => b.name));
    if (!names.has('AUTH_DB')) throw new Error(`missing auth DB on ${worker.name}`);
    const slots = Object.fromEntries(['A', 'B'].map(s => [s, { pub: names.has(NAMES[s].pub), kid: names.has(NAMES[s].kid), priv: names.has(NAMES[s].priv) }]));
    state.push({ name: worker.name, slots, hasActive: names.has('MLDSA_ACTIVE_SLOT') });
  }
  return state;
}
const everywhere = (state, slot) => state.every(w => w.slots[slot].pub && w.slots[slot].kid);
const nowhere = (state, slot) => state.every(w => !w.slots[slot].pub && !w.slots[slot].kid && !w.slots[slot].priv);
const issuer = state => state.find(w => w.name === 'auth-api');
const order = state => [...state.filter(w => w.name !== 'auth-api'), issuer(state)]; // issuer last

export async function rotate({ phase, slot, workers, request, generate, mask, record }) {
  const state = await inventory({ workers, request });
  const report = { schemaVersion: 1, observedAt: new Date().toISOString(), phase, profile: 'ML-DSA-87' };
  if (phase === 'stage') {
    const present = ['A', 'B'].filter(s => everywhere(state, s));
    if (present.length !== 1) throw new Error('stage needs exactly one fully-installed slot; a rotation is already in progress or keys are missing');
    const active = present[0], target = other(active);
    if (!nowhere(state, target)) throw new Error(`slot ${target} is not empty; refusing to overwrite`);
    const pair = await generate();
    report.slot = target; report.keyId = createHash('sha256').update(Buffer.from(pair.publicKey, 'base64')).digest('hex'); report.publicSpki = pair.publicKey;
    await mask(pair.privateKey); await record(report);
    await request('/workers/scripts/auth-api/secrets', secret(NAMES[target].priv, pair.privateKey));
    for (const w of state) {
      await request(`/workers/scripts/${w.name}/secrets`, secret(NAMES[target].pub, pair.publicKey));
      await request(`/workers/scripts/${w.name}/secrets`, secret(NAMES[target].kid, report.keyId));
    }
    report.staged = true; await record(report); return report;
  }
  if (!['A', 'B'].includes(slot)) throw new Error('slot must be A or B');
  if (!everywhere(state, 'A') || !everywhere(state, 'B')) throw new Error(`${phase} needs both slots installed on every Worker`);
  if (!issuer(state).slots[slot].priv || !issuer(state).slots[other(slot)].priv) throw new Error(`${phase} needs both private keys on auth-api`);
  if (phase === 'activate') {
    for (const w of order(state)) await request(`/workers/scripts/${w.name}/secrets`, secret('MLDSA_ACTIVE_SLOT', slot));
    report.activeSlot = slot; report.activated = true; await record(report); return report;
  }
  if (phase === 'retire') {
    if (!state.every(w => w.hasActive)) throw new Error('retire refused: no Worker has an explicit active slot, so activation has not happened');
    // `slot` is the slot being RETIRED. Activation must already have moved signing to the other one.
    for (const w of order(state)) {
      await request(`/workers/scripts/${w.name}/secrets/${NAMES[slot].pub}`, { method: 'DELETE' });
      await request(`/workers/scripts/${w.name}/secrets/${NAMES[slot].kid}`, { method: 'DELETE' });
    }
    await request(`/workers/scripts/auth-api/secrets/${NAMES[slot].priv}`, { method: 'DELETE' });
    report.retiredSlot = slot; report.retired = true; await record(report); return report;
  }
  throw new Error('phase must be stage, activate or retire');
}

async function main() {
  const [phase, slot] = process.argv.slice(2);
  const account = process.env.CLOUDFLARE_ACCOUNT_ID, token = process.env.CLOUDFLARE_API_TOKEN;
  if (!account || !token || process.env.PRODUCTION_MLDSA_ROTATE !== 'true') throw new Error('explicit production rotation context required');
  await mkdir('security-reports', { recursive: true });
  const record = report => writeFile(`security-reports/mldsa-rotation-${phase}.json`, JSON.stringify(report, null, 2) + '\n');
  const result = await rotate({ phase, slot, workers: discoverAuthWorkers(), record,
    mask: async value => { process.stdout.write(`::add-mask::${value}\n`); },
    generate: async () => {
      const pair = await crypto.subtle.generateKey('ML-DSA-87', true, ['sign', 'verify']);
      const input = new TextEncoder().encode('Basyrix production issuer pairwise consistency test v1');
      if (!await crypto.subtle.verify('ML-DSA-87', pair.publicKey, await crypto.subtle.sign('ML-DSA-87', pair.privateKey, input), input)) throw new Error('pairwise consistency test failed');
      return { privateKey: Buffer.from(await crypto.subtle.exportKey('pkcs8', pair.privateKey)).toString('base64'), publicKey: Buffer.from(await crypto.subtle.exportKey('spki', pair.publicKey)).toString('base64') };
    },
    request: async (path, options = {}) => {
      const response = await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}${path}`, { method: options.method ?? 'GET', signal: AbortSignal.timeout(20000), headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: options.body ? JSON.stringify(options.body) : undefined });
      const json = await response.json();
      if (!response.ok || json.success !== true) throw new Error(`rotation API failed (${response.status}); no raw response logged`);
      return json.result;
    } });
  console.log(`ML-DSA rotation phase "${phase}" complete${result.keyId ? `. Public key ID: ${result.keyId}` : ''}`);
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main().catch(error => { console.error(`ML-DSA rotation did not complete: ${error.message}. Inspect the public-only checkpoint; do not re-run a later phase until the state is understood.`); process.exitCode = 1; });
