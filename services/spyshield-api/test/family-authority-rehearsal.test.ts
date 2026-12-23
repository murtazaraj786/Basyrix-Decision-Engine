import { test, expect } from 'vitest';
import { DatabaseSync } from 'node:sqlite';
import { FAMILY_SCHEMA } from '../src/family-schema';
import { createTenant, createUser, createSession, signSessionCookie } from '../../shared/auth';
// Prototype remains unmounted, no production environment or credentials.
import { authoritySchema } from '../../../prototypes/family-location-authority/authority.mjs';
import { handleConsentRehearsal } from '../../../prototypes/family-location-authority/consent-rehearsal.mjs';

test('real signed session consent handshake with one disposable authority; no GPS routes', async () => {
  const pair=await crypto.subtle.generateKey('ML-DSA-87',true,['sign','verify']) as CryptoKeyPair;
  const key={algorithm:'ML-DSA-87' as const,kid:'fixture-key',publicKey:Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64'),privateKey:Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64')};
  const sql=new DatabaseSync(':memory:');
  let revokeBeforeInsert=false;
  let activeSid='';
  const db={ prepare(statement:string) { return { bind(...vals:any[]) {
    const prep=sql.prepare(statement);
    const argumentsFor=()=>/\?\d/.test(statement)?[Object.fromEntries(vals.map((v,i)=>[String(i+1),v??null]))]:vals.map(v=>v??null);
    return {
      async run(){ if(revokeBeforeInsert && statement.includes('INSERT INTO family_location_authority')) {
        sql.prepare("UPDATE sessions SET revoked_at='fixture' WHERE id=?").run(activeSid);
      } return {success:true,meta:{changes:Number(prep.run(...argumentsFor()).changes)}}; },
      async first(){return prep.get(...argumentsFor())??null;},
      async all(){return {results:prep.all(...argumentsFor())};},
    };
  }, async run(){return sql.prepare(statement).run();}, async first(){return sql.prepare(statement).get()??null;}, async all(){return {results:sql.prepare(statement).all()};} }; },
  async batch(statements:any[]){return Promise.all(statements.map(s=>s.run()));} } as unknown as D1Database;
  async function person(name:string) {
    const tenant=await createTenant(db,'Fixture '+name);
    const user=await createUser(db,{tenant_id:tenant.id,email:name+'@example.invalid',password_hash:'not-real',roles:['spyshield'],status:'active'});
    const session=await createSession(db,{user_id:user.id,tenant_id:tenant.id,roles:['spyshield'],ttlSeconds:3600});
    const token=await signSessionCookie(db,{sub:user.id,tenant_id:tenant.id,roles:['spyshield'],sid:session.id,exp:Math.floor(Date.now()/1000)+3600},key);
    return {id:user.id,sid:session.id,cookie:'session='+encodeURIComponent(token)};
  }
  const a=await person('adult-a'), b=await person('adult-b'), c=await person('outside');
  activeSid=a.sid;
  for(const statement of [...FAMILY_SCHEMA,...authoritySchema]) sql.exec(statement);
  sql.exec("CREATE TABLE family_fixture_marker(mode TEXT); INSERT INTO family_fixture_marker VALUES ('synthetic-only');");
  sql.prepare("INSERT INTO family_circles(id,name,owner,created_at) VALUES ('fixture','Fixture',?,'now')").run(a.id);
  const member=sql.prepare("INSERT INTO family_members(id,circle_id,subject,display_name,role,joined_at) VALUES (?,'fixture',?,?,'member','now')");
  member.run('ma',a.id,'A');member.run('mb',b.id,'B');
  const env={AUTH_DB:db,AUTH_TOKEN_PROFILE:'ML-DSA-87',MLDSA_KEY_ID:key.kid,MLDSA_PUBLIC_KEY:key.publicKey};
  let seq=0;
  const send=(action:string,who=a,raw?:unknown,enabled=true,extra:Record<string,string>={})=>handleConsentRehearsal(
    new Request('https://shield-family-authority.test/family-authority/circles/fixture/'+action,{
      method:action==='review'?'GET':'POST',
      headers:{cookie:who.cookie,origin:'https://shield-family-authority.test','content-type':'application/json',...extra},
      body:action==='review'?undefined:JSON.stringify(raw??{}),
    }),env,{enabled,newId:()=>`fixture-lease-${++seq}`});
  expect((await send('review',a,undefined,false)).status).toBe(404);
  sql.exec("UPDATE family_fixture_marker SET mode='blocked'");
  expect((await send('review')).status).toBe(404);
  sql.exec("UPDATE family_fixture_marker SET mode='synthetic-only'");
  expect((await send('review',c)).status).toBe(404);
  expect((await send('review',{...a,cookie:'session=invalid'})).status).toBe(401);
  expect((await send('review',a,undefined,true,{'x-api-key':'fixture'})).status).toBe(401);
  const reviewed=(await (await send('review')).json()) as any;
  expect(reviewed.audience).toEqual([{id:'mb',name:'B'}]);expect(reviewed.gpsEnabled).toBe(false);
  const consent={adultSelfAttested:true,consent:true,audience:['mb'],membershipEpoch:reviewed.membershipEpoch,durationMs:300000};
  expect((await send('consent',a,{...consent,lat:0})).status).toBe(400);
  expect((await send('consent',a,{...consent,consent:false})).status).toBe(400);
  expect((await send('consent',a,consent,true,{origin:'https://other.test'})).status).toBe(403);
  const started=await send('consent',a,consent);
  expect(started.status).toBe(201);
  const lease=(await started.json()) as any;
  expect(lease.gpsEnabled).toBe(false);
  expect((await send('stop',b,{leaseId:lease.leaseId})).status).toBe(404);
  expect((await send('stop',a,{leaseId:lease.leaseId})).status).toBe(200);
  member.run('mc',c.id,'C');
  expect((await send('consent',a,consent)).status).toBe(404);
  const next=(await (await send('review')).json()) as any;
  revokeBeforeInsert=true;
  expect((await send('consent',a,{...consent,audience:['mb','mc'],membershipEpoch:next.membershipEpoch})).status).toBe(404);
  expect(sql.prepare('SELECT count(*) AS n FROM family_location_authority').get()?.n).toBe(0);
  expect((await send('fix',a,{lat:0,lon:0})).status).toBe(404);
  expect((await send('review')).status).toBe(401);
});
