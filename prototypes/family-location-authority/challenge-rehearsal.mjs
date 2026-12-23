// Reserved-origin, synthetic-only authority integration. NOT mounted in any Worker.
// No location routes, Android permission, real hardware verifier or production authority.
import { actor, body, reviewWithNames } from './consent-rehearsal.mjs';

const origin = 'https://shield-family-challenge.test';
const applicationId = 'com.basyrix.spyshield.familytest';
const purpose = 'adult-local-consent-rehearsal-v1'; // deliberately NO GPS authorization
const response = (status, value) => Response.json(value, { status, headers: {
  'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
} });
const unavailable = () => response(404,{error:'not_available'});
const safeId = s => typeof s==='string' && /^[A-Za-z0-9_-]{1,128}$/.test(s);

const activeSession = (sid,subject,t) => `EXISTS (SELECT 1 FROM sessions s JOIN users u
  ON u.id=s.user_id AND u.tenant_id=s.tenant_id WHERE s.id=${sid} AND s.user_id=${subject}
  AND s.revoked_at IS NULL AND u.status='active' AND julianday(s.expires_at)>julianday(${t}/1000.0,'unixepoch'))`;
const audience = (circle,subject) => `(SELECT COALESCE(json_group_array(id),'[]')
  FROM (SELECT id FROM family_members WHERE circle_id=${circle} AND subject<>${subject} ORDER BY id))`;
const current = `EXISTS (SELECT 1 FROM family_circles c JOIN family_members m ON m.circle_id=c.id
  WHERE c.id=family_location_challenges.circle_id AND c.membership_epoch=family_location_challenges.membership_epoch
  AND m.id=family_location_challenges.member_id AND m.subject=family_location_challenges.subject)`;
const eligible = t => `${current} AND revoked_ms IS NULL AND consumed_ms IS NULL AND challenge_expires_ms>${t}
  AND ${activeSession("session_key","family_location_challenges.subject",t)}`;

export const challengeSchema = [
  `CREATE TABLE family_location_challenges (
    id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, member_id TEXT NOT NULL,
    subject TEXT NOT NULL, session_key TEXT NOT NULL, membership_epoch INTEGER NOT NULL,
    audience_json TEXT NOT NULL, purpose TEXT NOT NULL, digest TEXT NOT NULL,
    challenge_expires_ms INTEGER NOT NULL, duration_ms INTEGER NOT NULL,
    consumed_ms INTEGER, revoked_ms INTEGER)`,
  `CREATE INDEX family_challenge_subject ON family_location_challenges(subject,circle_id)`,
  // A grant is created and the challenge spent by one SQLite statement, even on replacement.
  `CREATE TRIGGER family_challenge_spent_insert AFTER INSERT ON family_location_authority
    BEGIN UPDATE family_location_challenges SET consumed_ms=NEW.expires_ms-duration_ms
      WHERE id=NEW.id AND consumed_ms IS NULL; END`,
  `CREATE TRIGGER family_challenge_spent_update AFTER UPDATE OF id ON family_location_authority
    BEGIN UPDATE family_location_challenges SET consumed_ms=NEW.expires_ms-duration_ms
      WHERE id=NEW.id AND consumed_ms IS NULL; END`,
  // Stop marks the challenge revoked and atomically removes any consent lease for it.
  `CREATE TRIGGER family_challenge_stop AFTER UPDATE OF revoked_ms ON family_location_challenges
    WHEN NEW.revoked_ms IS NOT NULL BEGIN DELETE FROM family_location_authority WHERE id=NEW.id; END`,
];

const issue = `INSERT INTO family_location_challenges
  (id,circle_id,member_id,subject,session_key,membership_epoch,audience_json,purpose,digest,challenge_expires_ms,duration_ms)
  SELECT ?1,c.id,m.id,m.subject,?4,c.membership_epoch,?7,?8,?9,?10,?11
  FROM family_circles c JOIN family_members m ON c.id=m.circle_id
  WHERE c.id=?2 AND m.subject=?3 AND c.membership_epoch=?6 AND ?7=${audience("?2","?3")}
  AND ?11 BETWEEN 1 AND 300000 AND ?10>?5 AND ?10-?5<=60000
  AND ${activeSession("?4","?3","?5")}
  AND NOT EXISTS (SELECT 1 FROM family_location_challenges q WHERE q.subject=?3 AND q.circle_id=?2
    AND q.revoked_ms IS NULL AND q.consumed_ms IS NULL AND q.challenge_expires_ms>?5)`;
const pending = `SELECT digest,purpose,duration_ms FROM family_location_challenges
  WHERE id=?1 AND circle_id=?2 AND subject=?3 AND session_key=?4 AND ${eligible("?5")}`;
const redeem = `INSERT INTO family_location_authority
  (id,circle_id,member_id,subject,session_key,expires_ms,membership_epoch,audience_json)
  SELECT id,circle_id,member_id,subject,session_key,?5+duration_ms,membership_epoch,audience_json
  FROM family_location_challenges WHERE id=?1 AND circle_id=?2 AND subject=?3 AND session_key=?4
  AND digest=?6 AND purpose=?7 AND ${eligible("?5")}
  ON CONFLICT(circle_id,member_id) DO UPDATE SET id=excluded.id,session_key=excluded.session_key,
    expires_ms=excluded.expires_ms,membership_epoch=excluded.membership_epoch,audience_json=excluded.audience_json,
    lat=NULL,lon=NULL,accuracy_m=NULL,captured_ms=NULL`;
const stop = `UPDATE family_location_challenges SET revoked_ms=?5
  WHERE id=?1 AND circle_id=?2 AND subject=?3 AND session_key=?4
  AND revoked_ms IS NULL AND ${activeSession("?4","?3","?5")}`;
const status = `SELECT q.id,q.revoked_ms,q.consumed_ms,a.expires_ms
  FROM family_location_challenges q LEFT JOIN family_location_authority a ON a.id=q.id
  WHERE q.id=?1 AND q.circle_id=?2 AND q.subject=?3 AND q.session_key=?4
  AND ${activeSession("?4","?3","?5")}
  AND EXISTS (SELECT 1 FROM family_circles c JOIN family_members m ON m.circle_id=c.id
    WHERE c.id=q.circle_id AND c.membership_epoch=q.membership_epoch AND m.id=q.member_id AND m.subject=q.subject)`;

const hex = bytes => [...new Uint8Array(bytes)].map(v=>v.toString(16).padStart(2,'0')).join('');
async function makeDigest(id,circle,who,epoch,recipients,duration,deadline) {
  // Expose only a fixed 32-byte challenge digest, not session ID or internal authority data.
  // A random 256-bit nonce binds the full reviewed context to the challenge.
  const nonce = hex(crypto.getRandomValues(new Uint8Array(32)));
  const transcript = JSON.stringify(['Basyrix/Family/attestation-rehearsal/v1',id,nonce,circle,who.subject,
    who.sessionKey,epoch,recipients,purpose,duration,deadline]);
  return hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(transcript)));
}
function verified(result, digest, signer) {
  // Input is a trusted *server-side verifier* result, never client-supplied fields. This
  // prototype has no real verifier and cannot evaluate hardware itself.
  return result?.chainVerified===true && result.revocationChecked===true &&
    result.proofOfPossessionVerified===true && result.freshChallengeVerified===true &&
    result.challengeDigest===digest && result.applicationId===applicationId &&
    result.signerSha256===signer && ['TEE','STRONGBOX'].includes(result.securityLevel) &&
    result.keyGeneratedInHardware===true && result.bootState==='VERIFIED' &&
    result.deviceLocked===true && result.authPerUse===true && result.keyPurpose==='SIGN';
}

export async function handleChallengeRehearsal(request,env,{enabled=false,now=Date.now,verifyHardwareAttestation,expectedSignerSha256}={}) {
  const url=new URL(request.url);
  const match=/^\/family-challenge\/circles\/([A-Za-z0-9_-]{1,128})\/(review|issue|proof|stop|status)(?:\/([A-Za-z0-9_-]{1,128}))?$/.exec(url.pathname);
  if (enabled!==true || env.AUTH_TOKEN_PROFILE!=='ML-DSA-87' || url.origin!==origin || url.search || !match) return unavailable();
  const [,circle,action,id]=match;
  const read=action==='review'||action==='status';
  if (request.method!==(read?'GET':'POST') || id!==undefined && !['status','stop'].includes(action) ||
      ['status','stop'].includes(action)&&!safeId(id)) return unavailable();
  const supplied=request.headers.get('origin'), site=request.headers.get('sec-fetch-site');
  if ((supplied!==null&&supplied!==origin)||(site!==null&&site!=='same-origin')||(!read&&supplied!==origin)) return response(403,{error:'origin_denied'});
  try {
    const db=env.AUTH_DB;
    // Distinct marker deliberately prevents the earlier non-challenge rehearsal from
    // running against this DB authority.
    if ((await db.prepare('SELECT mode FROM family_fixture_marker').first())?.mode!=='challenge-synthetic-only') return unavailable();
    const who=await actor(request,env);
    if(!who)return response(401,{error:'personal_session_required'});
    const {subject,sessionKey}=who;
    if(action==='review'){
      const row=await db.prepare(reviewWithNames).bind(circle,subject,sessionKey,now()).first();
      if(!row)return unavailable();
      return response(200,{membershipEpoch:row.membershipEpoch,audience:JSON.parse(row.audienceNames),purpose,gpsEnabled:false,hardwareVerified:false});
    }
    if(action==='status'){
      const t=now(), row=await db.prepare(status).bind(id,circle,subject,sessionKey,t).first();
      if(!row)return unavailable();
      return response(200,{active:row.revoked_ms==null&&row.consumed_ms!=null&&row.expires_ms>t,gpsEnabled:false,hardwareVerified:false});
    }
    const input=await body(request);
    if(action==='issue'){
      if(!input||Object.keys(input).sort().join(',')!=='adultSelfAttested,audience,consent,durationMs,membershipEpoch,purpose'||
        input.adultSelfAttested!==true||input.consent!==true||input.purpose!==purpose||
        !Number.isSafeInteger(input.membershipEpoch)||input.membershipEpoch<0||
        !Number.isInteger(input.durationMs)||input.durationMs<1||input.durationMs>300000||
        !Array.isArray(input.audience)||input.audience.length<1||input.audience.length>9||
        !input.audience.every(safeId)||new Set(input.audience).size!==input.audience.length) return response(400,{error:'explicit_consent_required'});
      const challengeId=crypto.randomUUID(), recipients=[...input.audience].sort(), deadline=now()+60000;
      const digest=await makeDigest(challengeId,circle,who,input.membershipEpoch,recipients,input.durationMs,deadline);
      const result=await db.prepare(issue).bind(challengeId,circle,subject,sessionKey,now(),input.membershipEpoch,JSON.stringify(recipients),purpose,digest,deadline,input.durationMs).run();
      return result.meta.changes===1?response(201,{challengeId,challengeDigest:digest,expiresAtMs:deadline,purpose,gpsEnabled:false,hardwareVerified:false}):unavailable();
    }
    if(action==='stop'){
      if(!input||Object.keys(input).length!==0)return response(400,{error:'invalid_stop'});
      const result=await db.prepare(stop).bind(id,circle,subject,sessionKey,now()).run();
      return result.meta.changes===1?response(200,{stopped:true,gpsEnabled:false,hardwareVerified:false}):unavailable();
    }
    if(!input||Object.keys(input).sort().join(',')!=='challengeId,evidence'||!safeId(input.challengeId)||
       typeof input.evidence!=='string'||!input.evidence.length||input.evidence.length>1500) return response(400,{error:'invalid_proof'});
    if(typeof verifyHardwareAttestation!=='function'||typeof expectedSignerSha256!=='string'||! /^[a-f0-9]{64}$/.test(expectedSignerSha256))
      return response(503,{error:'hardware_verifier_unavailable'});
    const row=await db.prepare(pending).bind(input.challengeId,circle,subject,sessionKey,now()).first();
    if(!row||row.purpose!==purpose)return unavailable();
    const verdict=await verifyHardwareAttestation({evidence:input.evidence,expectedChallenge:row.digest,expectedApplicationId:applicationId,expectedSignerSha256});
    if(!verified(verdict,row.digest,expectedSignerSha256))return response(403,{error:'hardware_proof_not_verified'});
    // Re-check session, membership, deadline and one-time consumption in SQL AFTER verification.
    const inserted=await db.prepare(redeem).bind(input.challengeId,circle,subject,sessionKey,now(),row.digest,purpose).run();
    return inserted.meta.changes===1?response(201,{receiptId:input.challengeId,rehearsalOnly:true,gpsEnabled:false,hardwareVerified:false}):unavailable();
  } catch { return unavailable(); }
}
