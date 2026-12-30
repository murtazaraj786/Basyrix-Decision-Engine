import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rotate } from '../rotate-mldsa.mjs';

const workers = ['auth-api', 'mail-api', 'secops-api', 'council-api', 'automations-api', 'operate-api', 'spyshield-api', 'secops-portal'].map(name => ({ name }));
// A fake account: tracks binding names per Worker and logs every write, in order. Secrets are write-only.
function account(initial) {
  const bindings = Object.fromEntries(workers.map(w => [w.name, new Set(['AUTH_DB', ...initial.all, ...(w.name === 'auth-api' ? initial.issuer : [])])]));
  const log = [];
  let n = 0;
  const request = async (path, options) => {
    const m = path.match(/^\/workers\/scripts\/([a-z-]+)\/(settings|secrets)(?:\/(\w+))?$/);
    if (!options?.method) return { bindings: [...bindings[m[1]]].map(name => ({ name, type: name === 'AUTH_DB' ? 'd1' : 'secret_text' })) };
    if (options.method === 'PUT') { bindings[m[1]].add(options.body.name); log.push(['PUT', m[1], options.body.name]); }
    else { bindings[m[1]].delete(m[3]); log.push(['DELETE', m[1], m[3]]); }
    return {};
  };
  const generate = async () => ({ privateKey: `PRIVATE-${++n}`, publicKey: Buffer.from(`public-${n}`).toString('base64') });
  return { bindings, log, request, generate };
}
const slotA = ['MLDSA_PUBLIC_KEY', 'MLDSA_KEY_ID'];
const run = (acct, phase, slot) => { const records = []; return rotate({ phase, slot, workers, request: acct.request, generate: acct.generate, mask: async () => {}, record: async r => records.push(JSON.stringify(r)) }).then(report => ({ report, records })); };

test('full cycle A -> B -> A: never touches a secret it cannot rewrite, issuer private key only on auth-api', async () => {
  const acct = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] });
  const staged = await run(acct, 'stage');
  assert.equal(staged.report.slot, 'B');
  assert.ok(staged.records.every(r => !r.includes('PRIVATE-')), 'checkpoint holds public values only');
  assert.deepEqual(acct.log.filter(l => l[2] === 'MLDSA_B_PRIVATE_KEY'), [['PUT', 'auth-api', 'MLDSA_B_PRIVATE_KEY']]);
  assert.ok(workers.every(w => acct.bindings[w.name].has('MLDSA_B_PUBLIC_KEY') && acct.bindings[w.name].has('MLDSA_B_KEY_ID')));
  assert.ok(workers.every(w => acct.bindings[w.name].has('MLDSA_PUBLIC_KEY')), 'old key still verifies after staging');
  assert.ok(!acct.log.some(l => l[2] === 'MLDSA_ACTIVE_SLOT'), 'staging never changes the signer');

  acct.log.length = 0;
  await run(acct, 'activate', 'B');
  const writes = acct.log.filter(l => l[2] === 'MLDSA_ACTIVE_SLOT').map(l => l[1]);
  assert.equal(writes.at(-1), 'auth-api', 'issuer flips last, after every consumer can already verify B');
  assert.equal(writes.length, 8);

  acct.log.length = 0;
  await run(acct, 'retire', 'A');
  assert.ok(workers.every(w => !acct.bindings[w.name].has('MLDSA_PUBLIC_KEY') && !acct.bindings[w.name].has('MLDSA_KEY_ID')));
  assert.ok(!acct.bindings['auth-api'].has('MLDSA_PRIVATE_KEY'));
  assert.ok(workers.every(w => acct.bindings[w.name].has('MLDSA_B_PUBLIC_KEY')), 'new key survives');
  assert.ok(acct.log.every(l => l[0] === 'DELETE' && ['MLDSA_PUBLIC_KEY', 'MLDSA_KEY_ID', 'MLDSA_PRIVATE_KEY'].includes(l[2])), 'only the retired slot is deleted');

  // the next rotation stages into the vacated slot A
  const again = await run(acct, 'stage');
  assert.equal(again.report.slot, 'A');
});

test('refuses to stage while a rotation is in progress or when nothing is installed', async () => {
  const both = account({ all: [...slotA, 'MLDSA_B_PUBLIC_KEY', 'MLDSA_B_KEY_ID', 'MLDSA_ACTIVE_SLOT'], issuer: ['MLDSA_PRIVATE_KEY', 'MLDSA_B_PRIVATE_KEY'] });
  await assert.rejects(run(both, 'stage'), /exactly one fully-installed slot/);
  const none = account({ all: [], issuer: [] });
  await assert.rejects(run(none, 'stage'), /exactly one fully-installed slot/);
  assert.equal(both.log.length + none.log.length, 0, 'no writes on refusal');
});

test('refuses to overwrite a half-installed target slot', async () => {
  const acct = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY', 'MLDSA_B_PRIVATE_KEY'] });
  await assert.rejects(run(acct, 'stage'), /not empty/);
  assert.equal(acct.log.length, 0);
});

test('activate and retire refuse unless both slots are fully staged', async () => {
  const single = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] });
  await assert.rejects(run(single, 'activate', 'B'), /both slots/);
  await assert.rejects(run(single, 'retire', 'A'), /both slots/);
  await assert.rejects(run(single, 'activate', 'C'), /slot must be A or B/);
  assert.equal(single.log.length, 0);
  const noPrivate = account({ all: [...slotA, 'MLDSA_B_PUBLIC_KEY', 'MLDSA_B_KEY_ID'], issuer: ['MLDSA_PRIVATE_KEY'] });
  await assert.rejects(run(noPrivate, 'activate', 'B'), /both private keys/);
});

test('retire refuses before activation has happened', async () => {
  const staged = account({ all: [...slotA, 'MLDSA_B_PUBLIC_KEY', 'MLDSA_B_KEY_ID'], issuer: ['MLDSA_PRIVATE_KEY', 'MLDSA_B_PRIVATE_KEY'] });
  await assert.rejects(run(staged, 'retire', 'A'), /activation has not happened/);
  assert.equal(staged.log.length, 0);
});

test('refuses an unexpected Worker inventory', async () => {
  const acct = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] });
  await assert.rejects(rotate({ phase: 'stage', workers: workers.slice(1), request: acct.request, generate: acct.generate, mask: async () => {}, record: async () => {} }), /unexpected auth-consumer inventory/);
});
