import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FAMILY_SCHEMA } from '../src/family-schema.ts';
import { LEASE_SCHEMA, LEASE_SQL } from '../src/family-location-lease.ts';

test('isolates points by membership, circle, session, lease and expiry', () => {
  const db = new DatabaseSync(':memory:');
  for (const sql of [...FAMILY_SCHEMA, LEASE_SCHEMA]) db.exec(sql);
  db.exec(`INSERT INTO family_circles VALUES ('one','One','a','now'), ('two','Two','b','now');
    INSERT INTO family_members (id,circle_id,subject,display_name,role,joined_at) VALUES
      ('m','one','a','A','member','now'), ('n','one','b','B','member','now'),
      ('q','two','a','A','member','now'), ('r','two','c','C','member','now')`);
  const sql = (key, mode, ...args) => db.prepare(LEASE_SQL[key])[mode](
    Object.fromEntries(args.map((value, ix) => [String(ix + 1), value])));
  const run = (key, ...args) => Number(sql(key, 'run', ...args).changes);
  const read = (id, circle, subject, now) => sql('read', 'get', id, circle, subject, now);
  assert.equal(run('start','L','one','c','S',250,100),0);
  assert.equal(run('start','L','one','a','S',300101,100),0);
  assert.equal(run('start','L','one','a','S',250,100),1);
  assert.equal(run('write','L','a','other',110,10,20),0);
  assert.equal(run('write','L','a','S',110,10,20),1);
  assert.equal(run('write','L','a','S',120,13,20),1);
  assert.equal(read('L','one','b',121).lat,13);
  assert.equal(read('L','two','c',121),undefined);
  assert.equal(read('L','one','c',121),undefined);
  assert.equal(read('L','one','b',250),undefined);
  assert.equal(run('write','L','a','S',250,10,20),0);
  assert.equal(run('start','R','one','a','S2',500,251),1);
  assert.equal(read('R','one','b',252),undefined);
  assert.equal(run('write','L','a','S',255,10,20),0);
  assert.equal(run('write','R','a','S2',255,10,20),1);
  assert.equal(run('stop','R','a','S'),0);
  assert.equal(run('stop','R','a','S2'),1);
  assert.equal(read('R','one','b',256),undefined);
  assert.equal(run('write','R','a','S2',256,10,20),0);
  assert.equal(run('start','N','one','a','S2',500,257),1);
  assert.equal(run('write','N','a','S2',258,10,20),1);
  db.exec("DELETE FROM family_members WHERE id = 'm'");
  assert.equal(read('N','one','b',259),undefined);
  assert.equal(run('write','N','a','S2',259,10,20),0);
  assert.equal(run('purge',259),1);
  assert.equal(db.prepare('SELECT count(*) AS n FROM family_locations').get().n,0);
});
