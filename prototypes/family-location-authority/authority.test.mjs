import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FAMILY_SCHEMA } from '../../services/spyshield-api/src/family-schema.ts';
import { authoritySchema, createDisposableAuthority } from './authority.mjs';

function fixture() {
  const db=new DatabaseSync(':memory:');
  for (const sql of [...FAMILY_SCHEMA,...authoritySchema]) db.exec(sql);
  db.exec(`CREATE TABLE users(id TEXT,tenant_id TEXT,status TEXT);
    CREATE TABLE sessions(id TEXT,user_id TEXT,tenant_id TEXT,expires_at TEXT,revoked_at TEXT);
    CREATE TABLE family_fixture_marker (mode TEXT);
    INSERT INTO family_fixture_marker VALUES ('synthetic-only');
    INSERT INTO users VALUES ('a','t','active'),('b','t','active'),('c','t','active');
    INSERT INTO sessions VALUES ('sa','a','t','2099-01-01T00:00:00Z',NULL),
      ('sa2','a','t','2099-01-01T00:00:00Z',NULL),('sb','b','t','2099-01-01T00:00:00Z',NULL),
      ('sc','c','t','2099-01-01T00:00:00Z',NULL);
    INSERT INTO family_circles(id,name,owner,created_at) VALUES ('one','Fixture','a','now'),('two','Other','c','now');
    INSERT INTO family_members(id,circle_id,subject,display_name,role,joined_at) VALUES
      ('ma','one','a','A','member','now'),('mb','one','b','B','member','now'),('mc','two','c','C','member','now')`);
  let t=Date.UTC(2030,0,1);
  const a={subject:'a',sessionKey:'sa'}, a2={subject:'a',sessionKey:'sa2'},
    b={subject:'b',sessionKey:'sb'}, c={subject:'c',sessionKey:'sc'};
  const x=createDisposableAuthority(db,{enabled:true,now:()=>t});
  const confirm=()=>{const r=x.review(a,'one');return {adultSelfAttested:true,consent:true,durationMs:300000,
    membershipEpoch:r.membershipEpoch,audience:JSON.parse(r.audienceJson)};};
  const fix=()=>({lat:0,lon:0,accuracyMeters:25,capturedAtMs:t}); // arbitrary synthetic fix
  return {db,x,a,a2,b,c,confirm,fix,advance:ms=>t+=ms};
}

test("default deny and explicit current adult consent",()=>{
  const f=fixture();
  assert.equal(createDisposableAuthority(f.db).review(f.a,'one'),null);
  assert.equal(createDisposableAuthority(new DatabaseSync(':memory:'),{enabled:true}).review(f.a,'one'),null);
  f.db.exec("UPDATE family_fixture_marker SET mode='wrong'");
  assert.equal(f.x.review(f.a,'one'),null);
  f.db.exec("UPDATE family_fixture_marker SET mode='synthetic-only'");
  const c=f.confirm();
  assert.equal(f.x.start(f.a,'one','l',{...c,consent:false}),false);
  assert.equal(f.x.start(f.a,'one','l',{...c,adultSelfAttested:false}),false);
  assert.equal(f.x.start(f.a,'one','l',{...c,durationMs:300001}),false);
  assert.equal(f.x.start(f.a,'one','l',{...c,audience:['mc']}),false);
  assert.equal(f.x.start(f.c,'one','l',c),false);
  assert.equal(f.x.start(f.a,'one','l',c),true);
  assert.equal(f.x.put(f.a2,'one','l',f.fix()),false);
  assert.equal(f.x.put(f.a,'one','l',{...f.fix(),lat:100}),false);
  assert.equal(f.x.put(f.a,'one','l',{...f.fix(),capturedAtMs:f.fix().capturedAtMs-60000}),false);
  assert.equal(f.x.put(f.a,'one','l',f.fix()),true);
  assert.equal(f.x.put(f.a,'one','l',f.fix()),false);
  assert.equal(f.x.read(f.c,'one','l'),null);
  assert.equal(f.x.read(f.b,'two','l'),null);
  assert.equal(f.x.read(f.b,'one','l').accuracyMeters,25);
  f.advance(60000);
  assert.equal(f.x.read(f.b,'one','l'),null);
  assert.equal(f.x.purge(),1);
});

test("membership change invalidates the reviewed audience, forever until re-consent",()=>{
  const f=fixture(); const old=f.confirm();
  f.db.exec("INSERT INTO family_members(id,circle_id,subject,display_name,role,joined_at) VALUES('mc1','one','c','C','member','now')");
  assert.equal(f.x.start(f.a,'one','lease',old),false);
  const c=f.confirm();assert.deepEqual(c.audience,['mb','mc1']);
  assert.equal(f.x.start(f.a,'one','lease',c),true);
  assert.equal(f.x.put(f.a,'one','lease',f.fix()),true);
  assert.notEqual(f.x.read(f.c,'one','lease'),null);
  f.db.exec("DELETE FROM family_members WHERE id='mc1'");
  assert.equal(f.x.read(f.b,'one','lease'),null);
  assert.equal(f.x.read(f.c,'one','lease'),null);
  f.db.exec("INSERT INTO family_members(id,circle_id,subject,display_name,role,joined_at) VALUES('mc1','one','c','C','member','now')");
  // Identical set on paper is still a new epoch. Old coordinates cannot reappear.
  assert.equal(f.x.read(f.b,'one','lease'),null);
  assert.equal(f.x.put(f.a,'one','lease',f.fix()),false);
  assert.equal(f.x.purge(),1);
});

test("session logout/deactivation, stop and lease deadline deny future reads/writes",()=>{
  const f=fixture();
  assert.equal(f.x.start(f.a,'one','l',f.confirm()),true);
  assert.equal(f.x.put(f.a,'one','l',f.fix()),true);
  f.db.exec("UPDATE sessions SET revoked_at='now' WHERE id='sb'");
  assert.equal(f.x.read(f.b,'one','l'),null);
  assert.equal(f.x.stopMine({subject:'a',sessionKey:'sb'}),false);
  assert.equal(f.x.stop(f.a2,'one','l'),false);
  assert.equal(f.x.stopMine(f.a2),true);
  assert.equal(f.x.read(f.a,'one','l'),null);
  assert.equal(f.x.start(f.a,'one','next',f.confirm()),true);
  f.db.exec("UPDATE sessions SET revoked_at='now' WHERE id='sa'");
  assert.equal(f.x.put(f.a,'one','next',f.fix()),false);
  assert.equal(f.x.purge(),1);
  f.db.exec("UPDATE sessions SET revoked_at=NULL WHERE id='sa'");
  assert.equal(f.x.start(f.a,'one','disabled',f.confirm()),true);
  assert.equal(f.x.put(f.a,'one','disabled',f.fix()),true);
  f.db.exec("UPDATE users SET status='inactive' WHERE id='a'");
  assert.equal(f.x.read(f.a,'one','disabled'),null);
  assert.equal(f.x.put(f.a,'one','disabled',f.fix()),false);
  assert.equal(f.x.purge(),1);
  f.db.exec("UPDATE users SET status='active' WHERE id='a'");
  assert.equal(f.x.start(f.a,'one','expire',{...f.confirm(),durationMs:1000}),true);
  assert.equal(f.x.put(f.a,'one','expire',f.fix()),true);
  f.advance(1000);
  assert.equal(f.x.read(f.a,'one','expire'),null);
  assert.equal(f.x.purge(),1);
});
