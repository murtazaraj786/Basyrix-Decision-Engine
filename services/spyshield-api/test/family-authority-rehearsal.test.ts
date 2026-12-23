import { test, expect } from 'vitest';
import { DatabaseSync } from 'node:sqlite';
import { FAMILY_SCHEMA } from '../src/family-schema';
import { createTenant, createUser, createSession, signSessionCookie } from '../../shared/auth';
// Prototype remains unmounted, no production environment or credentials.
import { authoritySchema } from '../../../prototypes/family-location-authority/authority.mjs';
import { handleConsentRehearsal } from '../../../prototypes/family-location-authority/consent-rehearsal.mjs';
import { challengeSchema, handleChallengeRehearsal } from '../../../prototypes/family-location-authority/challenge-rehearsal.mjs';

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

  // Distinct authority mode forbids the earlier unsigned/unchallenged rehearsal.
  for(const statement of challengeSchema)sql.exec(statement);
  sql.exec("UPDATE family_fixture_marker SET mode='challenge-synthetic-only'");
  expect((await send('review',b)).status).toBe(404);
  const signer='a'.repeat(64);
  const softwarePair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']) as CryptoKeyPair;
  let hardware='TEE', mutateOnProof: (()=>void)|null=null, suppliedSigner=signer;
  // Software proof of possession against the exact server challenge is actually verified.
  // Hardware fields are SYNTHETIC verifier outputs; no certificate-chain/hardware claim.
  const fixtureVerifier=async(v:any)=>{
    const verified=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},softwarePair.publicKey,Buffer.from(v.evidence,'base64'),Buffer.from(v.expectedChallenge,'hex'));
    mutateOnProof?.();mutateOnProof=null;
    return {chainVerified:true,revocationChecked:true,proofOfPossessionVerified:verified,freshChallengeVerified:true,
      challengeDigest:v.expectedChallenge,applicationId:v.expectedApplicationId,signerSha256:suppliedSigner,securityLevel:hardware,
      keyGeneratedInHardware:true,bootState:'VERIFIED',deviceLocked:true,authPerUse:true,keyPurpose:'SIGN'};
  };
  const challengeSend=(action:string,raw?:unknown,opts:any={})=>handleChallengeRehearsal(
    new Request('https://shield-family-challenge.test/family-challenge/circles/fixture/'+action,{
      method:action==='review'||action.startsWith('status/')?'GET':'POST',
      headers:{cookie:b.cookie,origin:'https://shield-family-challenge.test','content-type':'application/json'},
      body:action==='review'||action.startsWith('status/')?undefined:JSON.stringify(raw??{}),
    }),env,{enabled:true,expectedSignerSha256:signer,verifyHardwareAttestation:fixtureVerifier,...opts});
  async function issueChallenge() {
    const r=(await (await challengeSend('review')).json()) as any;
    expect(r.gpsEnabled).toBe(false);expect(r.hardwareVerified).toBe(false);
    expect(r.audience.every((x:any)=>typeof x.name==='string')).toBe(true);
    const consent={adultSelfAttested:true,consent:true,purpose:r.purpose,membershipEpoch:r.membershipEpoch,
      audience:r.audience.map((x:any)=>x.id),durationMs:120000};
    const made=await challengeSend('issue',consent);
    expect(made.status).toBe(201);
    const issued=(await made.json()) as any;
    const evidence=Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},softwarePair.privateKey,Buffer.from(issued.challengeDigest,'hex'))).toString('base64');
    return {challengeId:issued.challengeId,evidence,digest:issued.challengeDigest};
  }
  expect((await challengeSend('review',undefined,{enabled:false})).status).toBe(404);
  const first=await issueChallenge();
  const proof={challengeId:first.challengeId,evidence:first.evidence};
  expect((await challengeSend('proof',proof,{verifyHardwareAttestation:undefined})).status).toBe(503);
  hardware='SOFTWARE';expect((await challengeSend('proof',proof)).status).toBe(403);hardware='TEE';
  suppliedSigner='b'.repeat(64);expect((await challengeSend('proof',proof)).status).toBe(403);suppliedSigner=signer;
  expect((await challengeSend('proof',proof,{verifyHardwareAttestation:async()=>({signerSha256:signer})})).status).toBe(403);
  expect((await challengeSend('proof',{...proof,evidence:'invalid'})).status).toBe(403);
  const accepted=await challengeSend('proof',proof);
  expect(accepted.status).toBe(201);expect(await accepted.json()).toMatchObject({rehearsalOnly:true,gpsEnabled:false,hardwareVerified:false});
  expect((await challengeSend('proof',proof)).status).toBe(404);
  expect((await (await challengeSend('status/'+first.challengeId)).json())).toMatchObject({active:true});
  expect((await challengeSend('stop/'+first.challengeId,{})).status).toBe(200);
  expect((await (await challengeSend('status/'+first.challengeId)).json())).toMatchObject({active:false});
  expect(sql.prepare('SELECT revoked_ms FROM family_location_challenges WHERE id=?').get(first.challengeId)?.revoked_ms).not.toBeNull();
  expect(sql.prepare('SELECT count(*) AS n FROM family_location_authority').get()?.n).toBe(0);
  const second=await issueChallenge();
  expect((await challengeSend('proof',{challengeId:second.challengeId,evidence:first.evidence})).status).toBe(403);
  mutateOnProof=()=>sql.exec("UPDATE family_members SET display_name='New name' WHERE id='mc'");
  expect((await challengeSend('proof',{challengeId:second.challengeId,evidence:second.evidence})).status).toBe(404);
  expect((await challengeSend('stop/'+second.challengeId,{})).status).toBe(200);
  const expiring=await issueChallenge();
  let later=0;
  mutateOnProof=()=>{later=60001;};
  expect((await challengeSend('proof',{challengeId:expiring.challengeId,evidence:expiring.evidence},{now:()=>Date.now()+later})).status).toBe(404);
  expect((await challengeSend('stop/'+expiring.challengeId,{})).status).toBe(200);
  const third=await issueChallenge();
  mutateOnProof=()=>sql.prepare("UPDATE sessions SET revoked_at='fixture' WHERE id=?").run(b.sid);
  expect((await challengeSend('proof',{challengeId:third.challengeId,evidence:third.evidence})).status).toBe(404);
  expect(sql.prepare('SELECT count(*) AS n FROM family_location_authority').get()?.n).toBe(0);
  expect((await challengeSend('review')).status).toBe(401);
  expect((await challengeSend('fix',{lat:0,lon:0})).status).toBe(404);
});
