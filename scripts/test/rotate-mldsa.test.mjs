import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rotate, EXPECTED_AUTH_WORKERS } from '../rotate-mldsa.mjs';
import { discoverAuthWorkers } from '../cloudflare-auth-audit.mjs';

const workers = EXPECTED_AUTH_WORKERS.map(name => ({ name }));
// A fake account: tracks binding names per Worker and logs every write, in order. Secrets are write-only.
function account(initial, extras = {}) {
  const bindings = Object.fromEntries(workers.map(w => [w.name, new Set(['AUTH_DB', ...initial.all, ...(w.name === 'auth-api' ? initial.issuer : [])])]));
  const log = [];
  let n = 0;
  const tokens = { verify: { id: 'tok1', status: 'active', expires_on: '2027-06-01T00:00:00Z' }, policies: [{ permission_groups: [{ name: 'Workers Scripts Write' }, { name: 'Workers Scripts Read' }] }], ...extras.tokens };
  const denied = status => new Error(`rotation API failed (${status}); no raw response logged`);
  const request = async (path, options) => {
    if (path === '/tokens/verify') { if (tokens.verifyDenied) throw denied(401); return tokens.verify; }
    if (path.startsWith('/tokens/')) { if (tokens.policiesDenied) throw denied(403); return { policies: tokens.policies }; }
    if (options?.method && extras.denyWrites) throw denied(403);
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
const run = (acct, phase, slot, extra = {}) => { const records = []; return rotate({ phase, slot, ...extra, workers, request: acct.request, generate: acct.generate, mask: async () => {}, record: async r => records.push(JSON.stringify(r)) }).then(report => ({ report, records })); };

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
  assert.equal(writes.length, 9);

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

test('preflight is read-only: it reports the token, the permissions and whether stage would run, and writes nothing', async () => {
  const acct = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] });
  const { report, records } = await run(acct, 'preflight');
  assert.equal(acct.log.length, 0, 'no write of any kind');
  assert.equal(report.ok, true);
  assert.deepEqual(report.checks.token, { ok: true, required: true, status: 'active', expiresOn: '2027-06-01T00:00:00Z' });
  assert.equal(report.checks.permissions.holdsWorkersScriptsWrite, true);
  assert.equal(report.checks.workers.readable.length, 9);
  assert.deepEqual(report.checks.stage, { ok: true, required: false, wouldRun: true, activeSlot: 'A', stagesInto: 'B' });
  assert.equal(report.checks.writeProbe, undefined, 'no probe unless asked');
  assert.ok(records.length === 1 && !/PRIVATE|secret_text/.test(records[0]), 'the checkpoint holds no key material');
});

test('preflight fails the run when the token is not usable, and still records why', async () => {
  const dead = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] }, { tokens: { verifyDenied: true } });
  const attempt = run(dead, 'preflight');
  await assert.rejects(attempt, /preflight failed: token \(rotation API failed \(401\)/);
  const expired = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] }, { tokens: { verify: { id: 't', status: 'expired' } } });
  await assert.rejects(run(expired, 'preflight'), /token status is expired/);
  assert.equal(dead.log.length + expired.log.length, 0);
});

test('preflight treats an unreadable permission list as information, not a failure', async () => {
  const acct = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] }, { tokens: { policiesDenied: true } });
  const { report } = await run(acct, 'preflight');
  assert.equal(report.ok, true);
  assert.equal(report.checks.permissions.ok, false);
  assert.match(report.checks.permissions.error, /403/);
});

test('preflight says plainly when stage would refuse, without failing', async () => {
  const mid = account({ all: [...slotA, 'MLDSA_B_PUBLIC_KEY', 'MLDSA_B_KEY_ID'], issuer: ['MLDSA_PRIVATE_KEY', 'MLDSA_B_PRIVATE_KEY'] });
  const { report } = await run(mid, 'preflight');
  assert.equal(report.ok, true);
  assert.equal(report.checks.stage.wouldRun, false);
  assert.match(report.checks.stage.reason, /in progress/);
});

test('the write probe writes and removes one throwaway secret on one consumer, never the issuer, and leaves no key behind', async () => {
  const acct = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] });
  const before = Object.fromEntries(workers.map(w => [w.name, [...acct.bindings[w.name]].sort()]));
  const { report } = await run(acct, 'preflight', undefined, { probeWrite: true });
  assert.deepEqual(acct.log, [['PUT', 'council-api', 'ROTATION_PREFLIGHT'], ['DELETE', 'council-api', 'ROTATION_PREFLIGHT']]);
  assert.deepEqual(report.checks.writeProbe, { ok: true, required: true, worker: 'council-api', wrote: true, removed: true });
  for (const w of workers) assert.deepEqual([...acct.bindings[w.name]].sort(), before[w.name], `${w.name} is unchanged`);
});

test('a token that cannot write fails the probe before anything changes', async () => {
  const acct = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] }, { denyWrites: true });
  await assert.rejects(run(acct, 'preflight', undefined, { probeWrite: true }), /preflight failed: writeProbe \(rotation API failed \(403\)/);
  assert.equal(acct.log.length, 0);
});

test('only the preflight phase can probe', async () => {
  const acct = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] });
  await run(acct, 'stage', undefined, { probeWrite: true });
  assert.ok(!acct.log.some(l => l[2] === 'ROTATION_PREFLIGHT'));
});

test('the expected Worker list is exactly what the repo discovers, so the scheduled run cannot meet a surprise', () => {
  // The 1 Jan 2027 scheduled run failed because the script hard-coded eight Workers and the repo has nine.
  // This runs the real discovery on the real wrangler.toml files, which the fixture above never did.
  assert.deepEqual(discoverAuthWorkers().map(w => w.name).sort(), [...EXPECTED_AUTH_WORKERS].sort());
});

test('an inventory mismatch names the Worker, and nothing is written', async () => {
  const acct = account({ all: slotA, issuer: ['MLDSA_PRIVATE_KEY'] });
  const fewer = workers.filter(w => w.name !== 'spyshield-business-api');
  await assert.rejects(rotate({ phase: 'stage', workers: fewer, request: acct.request, generate: acct.generate, mask: async () => {}, record: async () => {} }), /missing: spyshield-business-api/);
  const more = [...workers, { name: 'brand-new-api' }];
  await assert.rejects(rotate({ phase: 'stage', workers: more, request: acct.request, generate: acct.generate, mask: async () => {}, record: async () => {} }), /unexpected: brand-new-api/);
  assert.equal(acct.log.length, 0);
});
