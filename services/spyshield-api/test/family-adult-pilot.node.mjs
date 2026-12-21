import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FAMILY_SCHEMA } from '../src/family-schema.ts';
import { LEASE_SCHEMA } from '../src/family-location-lease.ts';
import { handleFamilyAdultPilot } from '../src/family-adult-pilot.ts';
import { createFamilyPilotFixClient } from '../../../app/spyshield-web/family-pilot-fixes.mjs';
import { familyPilotPresentation } from '../../../app/spyshield-web/family-map-assets.mjs';

test('disabled-by-default adult pilot handles fake sender and viewer end to end', async () => {
  const sql = new DatabaseSync(':memory:');
  for (const stmt of [...FAMILY_SCHEMA, LEASE_SCHEMA]) sql.exec(stmt);
  sql.exec(`INSERT INTO family_circles VALUES ('one','One','a','now'),('two','Two','b','now');
    INSERT INTO family_members (id,circle_id,subject,display_name,role,joined_at) VALUES
    ('m','one','a','A','member','now'),('n','one','b','B','member','now'),
    ('r','two','c','C','member','now')`);
  sql.exec(`CREATE TABLE users(id TEXT,tenant_id TEXT,status TEXT);
    CREATE TABLE sessions(id TEXT,user_id TEXT,tenant_id TEXT,expires_at TEXT,revoked_at TEXT);
    INSERT INTO users VALUES ('a','t','active'),('b','t','active'),('c','t','active');
    INSERT INTO sessions VALUES ('a1','a','t','2099-01-01T00:00:00.000Z',NULL),
    ('a2','a','t','2099-01-01T00:00:00.000Z',NULL),('b1','b','t','2099-01-01T00:00:00.000Z',NULL),
    ('c1','c','t','2099-01-01T00:00:00.000Z',NULL)`);
  let revokeDuringStatement = false;
  const db = { prepare: stmt => ({ bind: (...values) => {
    const args = Object.fromEntries(values.map((v, i) => [String(i + 1), v]));
    const prep = sql.prepare(stmt);
    return { run: async () => {
      // Models logout after request authentication and cleanup, but before SQL write.
      if (revokeDuringStatement && stmt.includes('SET lat = ?6')) {
        sql.exec("UPDATE sessions SET revoked_at = 'now' WHERE id = 'a1'");
      }
      return { meta: { changes: Number(prep.run(args).changes) } };
    },
      first: async () => prep.get(args) ?? null, all: async () => ({ results: prep.all(args) }) };
  } }) };
  const base = 'https://fixture.invalid/spyshield/family/pilot/circles/one/leases';
  let authCalls = 0;
  const deps = { db, verifyPersonalSession: async r => {
    authCalls++;
    const name = r.headers.get('fixture');
    return name && name !== 'key' ? { subject: name[0], sessionKey: name } : null;
  }, allowMutation: async r => r.headers.get('fixture-csrf') === 'allowed' };
  const send = (method, path = '', body, who = 'a1', csrf = true) => handleFamilyAdultPilot(new Request(path === "/snapshot" ? base.replace("/leases", "/fixes") : base + path, {
    method, headers: { 'content-type': 'application/json', fixture: who, 'fixture-csrf': csrf ? 'allowed' : 'denied' },
    body: body === undefined ? undefined : JSON.stringify(body),
  }), deps);
  const consent = { adultSelfAttested: true, consent: true, durationSeconds: 120 };
  assert.equal((await send('POST', '', consent)).status, 404);
  assert.equal(authCalls, 0);
  deps.enabled = true;
  deps.enforceStoredLogin = true;
  assert.equal((await send('POST', '', consent, 'key')).status, 401);
  assert.equal((await send('POST', '/snapshot', consent)).status, 404);
  assert.equal((await send('POST', '', consent, 'a1', false)).status, 403);
  assert.equal((await send('POST', '', { ...consent, adultSelfAttested: false })).status, 400);
  assert.equal((await send('POST', '', { ...consent, durationSeconds: 301 })).status, 400);
  assert.equal((await send('POST', '', { ...consent, extra: 'x'.repeat(2100) })).status, 400);
  assert.equal((await send('POST', '', consent, 'c1')).status, 404);
  const started = await send('POST', '', consent);
  assert.equal(started.status, 201);
  assert.equal(started.headers.get('cache-control'), 'no-store');
  const { leaseId } = await started.json();
  const lease = '/' + leaseId, fix = lease + '/fix';
  const point = { lat: 1, lon: 2, accuracyMeters: 7, capturedAtMs: Date.now() };
  assert.equal((await send('PUT', fix, { ...point, capturedAtMs: point.capturedAtMs - 61_000 })).status, 404);
  assert.equal((await send('PUT', fix, point, 'a2')).status, 404);
  assert.equal((await send('PUT', fix, point)).status, 200);
  assert.equal((await send('PUT', fix, point)).status, 404);
  assert.equal((await send('GET', fix, undefined, 'c1')).status, 404);
  const shown = await send('GET', fix, undefined, 'b1');
  assert.equal(shown.status, 200);
  assert.equal((await shown.json()).accuracyMeters, 7);
  const snapshot = await send('GET', '/snapshot', undefined, 'b1');
  assert.equal(snapshot.headers.get('cache-control'), 'no-store');
  const result = await snapshot.json();
  assert.deepEqual(Object.keys(result.fixes[0]).sort(), ['memberId','displayName','lat','lon',
    'accuracyMeters','capturedAtMs','receivedAtMs','expiresAtMs'].sort());
  assert.equal(result.fixes[0].memberId, 'm');
  const authorized = new Set(['m','n']);
  const viewer = createFamilyPilotFixClient({
    listCircles: async () => [{ id: 'one', name: 'One', myRole: 'member',
      myMemberId: 'n', places: [], members: [
        { id: 'm', name: 'A', isMe: false }, { id: 'n', name: 'B', isMe: true },
      ] }],
    fetcher: async (path, options) => handleFamilyAdultPilot(new Request(
      'https://fixture.invalid' + path, { ...options, headers: { fixture: 'b1' } },
    ), deps),
  });
  const map = await viewer.read('one');
  assert.deepEqual(familyPilotPresentation(map.members, authorized).markers, []);
  assert.deepEqual(familyPilotPresentation(map.members, authorized,
    { privateAssetsReady: true }).markers.map(x => x.id), ['m']);

  assert.equal((await send('GET', '/snapshot', undefined, 'c1')).status, 404);
  sql.prepare('UPDATE family_location_leases SET captured_ms = ?').run(Date.now()-61_000);
  assert.deepEqual(await (await send('GET','/snapshot',undefined,'b1')).json(), { fixes: [] });
  sql.prepare('UPDATE family_location_leases SET captured_ms = ?').run(Date.now());
  sql.exec("DELETE FROM family_members WHERE id = 'n'");
  assert.equal((await send('GET', '/snapshot', undefined, 'b1')).status, 404);
  sql.exec("INSERT INTO family_members(id,circle_id,subject,display_name,role,joined_at) VALUES ('n','one','b','B','member','now')");

  assert.equal((await send('DELETE', lease, undefined, 'a2')).status, 404);
  assert.equal((await send('DELETE', lease)).status, 200);
  assert.equal((await send('GET', fix, undefined, 'b1')).status, 404);
  assert.equal((await send('PUT', fix, { ...point, capturedAtMs: Date.now() })).status, 404);
  assert.equal(sql.prepare('SELECT lat FROM family_location_leases').get()?.lat ?? null, null);
  assert.deepEqual(await (await send('GET','/snapshot',undefined,'b1')).json(), { fixes: [] });
  const stoppedMap = await viewer.read('one');
  assert.deepEqual(familyPilotPresentation(stoppedMap.members, authorized,
    { privateAssetsReady: true }).markers, []);
  const again = await send('POST', '', consent);
  const active = '/' + (await again.json()).leaseId + '/fix';
  assert.equal((await send('PUT', active, { ...point, capturedAtMs: Date.now() })).status, 200);
  revokeDuringStatement = true;
  await new Promise(r => setTimeout(r, 5));
  assert.equal((await send('PUT', active, { ...point, capturedAtMs: Date.now() })).status, 404);
  assert.deepEqual(await (await send('GET','/snapshot',undefined,'b1')).json(), { fixes: [] });
  assert.equal(sql.prepare('SELECT count(*) AS n FROM family_location_leases').get().n, 0);
  assert.equal((await send('POST', '', consent)).status, 404);
  sql.exec("UPDATE sessions SET expires_at = '2001-01-01T00:00:00Z' WHERE id = 'a2'");
  assert.equal((await send('POST', '', consent, 'a2')).status, 404);
});
