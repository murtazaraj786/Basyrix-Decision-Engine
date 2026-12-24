// Reserved-origin, synthetic-only authority integration. NOT mounted in any Worker.
// No location routes, Android permission, real hardware verifier or production authority.
import { actor, body } from './consent-rehearsal.mjs';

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
// An explicit synthetic adult fixture roster, never a role or a real age verifier.
const adult = subject => `EXISTS (SELECT 1 FROM family_challenge_fixture_adults fa WHERE fa.subject=${subject})`;
const activeAdult = (sid,subject,t) => `${activeSession(sid,subject,t)} AND ${adult(subject)}`;
const eligibleMember = (circle,subject) => `m.circle_id=${circle} AND m.subject<>${subject}
  AND ${adult("m.subject")} AND EXISTS (SELECT 1 FROM users u WHERE u.id=m.subject AND u.status='active')`;
const candidates = `SELECT c.membership_epoch AS membershipEpoch,
  (SELECT COALESCE(json_group_array(json_object('id',id,'name',display_name)),'[]')
     FROM (SELECT m.id,m.display_name FROM family_members m WHERE ${eligibleMember("?1","?2")} ORDER BY m.id)
  ) AS recipientsJson
  FROM family_circles c JOIN family_members own ON own.circle_id=c.id
  WHERE c.id=?1 AND own.subject=?2 AND ${activeAdult("?3","?2","?4")}`;
const selectedEligible = (recipients,circle,subject) => `NOT EXISTS (
  SELECT 1 FROM json_each(${recipients}) r WHERE NOT EXISTS (
    SELECT 1 FROM family_members m WHERE m.id=r.value AND ${eligibleMember(circle,subject)}))`;
const current = alias => `EXISTS (SELECT 1 FROM family_circles c JOIN family_members m ON m.circle_id=c.id
  WHERE c.id=${alias}.circle_id AND c.membership_epoch=${alias}.membership_epoch
  AND m.id=${alias}.member_id AND m.subject=${alias}.subject)`;
const eligible = t => `${current("family_location_challenges")} AND revoked_ms IS NULL AND consumed_ms IS NULL AND challenge_expires_ms>${t}
  AND ${activeAdult("session_key","family_location_challenges.subject",t)}
  AND ${selectedEligible("audience_json","family_location_challenges.circle_id","family_location_challenges.subject")}`;

export const challengeSchema = [
  `CREATE TABLE family_challenge_fixture_adults (subject TEXT PRIMARY KEY NOT NULL)`,
  // An eligibility change permanently invalidates prior reviews, even if later restored.
  ...["INSERT","DELETE"].map(op=>`CREATE TRIGGER family_challenge_adult_${op.toLowerCase()}
    AFTER ${op} ON family_challenge_fixture_adults
    BEGIN UPDATE family_circles SET membership_epoch=membership_epoch+1 WHERE id IN (
      SELECT circle_id FROM family_members WHERE subject=${op==="INSERT"?"NEW":"OLD"}.subject); END`),
  `CREATE TRIGGER family_challenge_adult_update BEFORE UPDATE ON family_challenge_fixture_adults
    BEGIN SELECT RAISE(ABORT,'replace adult fixture with delete and insert'); END`,
  `CREATE TRIGGER family_challenge_account_status AFTER UPDATE OF status ON users
    WHEN OLD.status IS NOT NEW.status
    BEGIN UPDATE family_circles SET membership_epoch=membership_epoch+1 WHERE id IN (
      SELECT circle_id FROM family_members WHERE subject=NEW.id); END`,
  `CREATE TABLE family_challenge_reviews (
    id TEXT PRIMARY KEY, circle_id TEXT NOT NULL, member_id TEXT NOT NULL,
    subject TEXT NOT NULL, session_key TEXT NOT NULL, membership_epoch INTEGER NOT NULL,
    audience_json TEXT NOT NULL, purpose TEXT NOT NULL, duration_ms INTEGER NOT NULL,
    review_expires_ms INTEGER NOT NULL, UNIQUE (circle_id, subject))`,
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

const selectRecipients = `INSERT INTO family_challenge_reviews
  (id,circle_id,member_id,subject,session_key,membership_epoch,audience_json,purpose,duration_ms,review_expires_ms)
  SELECT ?1,c.id,own.id,own.subject,?4,c.membership_epoch,?7,?8,?9,?10
  FROM family_circles c JOIN family_members own ON own.circle_id=c.id
  WHERE c.id=?2 AND own.subject=?3 AND c.membership_epoch=?6
  AND ?9 BETWEEN 1 AND 300000 AND ?10>?5 AND ?10-?5<=60000
  AND json_array_length(?7) BETWEEN 1 AND 9
  AND ${selectedEligible("?7","?2","?3")}
  AND ${activeAdult("?4","?3","?5")}
  ON CONFLICT(circle_id,subject) DO UPDATE SET id=excluded.id,member_id=excluded.member_id,
    session_key=excluded.session_key,membership_epoch=excluded.membership_epoch,audience_json=excluded.audience_json,
    purpose=excluded.purpose,duration_ms=excluded.duration_ms,review_expires_ms=excluded.review_expires_ms
  RETURNING (SELECT json_group_array(json_object('id',id,'name',display_name))
    FROM (SELECT m.id,m.display_name FROM family_members m JOIN json_each(?7) r ON m.id=r.value
      WHERE m.circle_id=?2 ORDER BY m.id)) AS recipientsJson`;
const reviewed = `SELECT r.membership_epoch,r.audience_json,r.purpose,r.duration_ms
  FROM family_challenge_reviews r WHERE r.id=?1 AND r.circle_id=?2 AND r.subject=?3 AND r.session_key=?4
  AND r.review_expires_ms>?5 AND ${current("r")} AND ${activeAdult("?4","?3","?5")}
  AND ${selectedEligible("r.audience_json","r.circle_id","r.subject")}
  AND NOT EXISTS (SELECT 1 FROM family_location_challenges q WHERE q.id=r.id)`;
const issue = `INSERT INTO family_location_challenges
  (id,circle_id,member_id,subject,session_key,membership_epoch,audience_json,purpose,digest,challenge_expires_ms,duration_ms)
  SELECT r.id,r.circle_id,r.member_id,r.subject,r.session_key,r.membership_epoch,r.audience_json,r.purpose,?9,?10,r.duration_ms
  FROM family_challenge_reviews r
  WHERE r.id=?1 AND r.circle_id=?2 AND r.subject=?3 AND r.session_key=?4 AND r.review_expires_ms>?5
  AND r.membership_epoch=?6 AND r.audience_json=?7 AND r.purpose=?8 AND r.duration_ms=?11
  AND ${current("r")} AND ${selectedEligible("r.audience_json","r.circle_id","r.subject")}
  AND ?10>?5 AND ?10-?5<=60000 AND ${activeAdult("?4","?3","?5")}
  AND NOT EXISTS (SELECT 1 FROM family_location_challenges q WHERE q.id=r.id OR
    (q.subject=?3 AND q.circle_id=?2 AND q.revoked_ms IS NULL AND q.consumed_ms IS NULL AND q.challenge_expires_ms>?5))`;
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
const status = `SELECT q.revoked_ms,q.consumed_ms,a.expires_ms
  FROM family_location_challenges q LEFT JOIN family_location_authority a ON a.id=q.id
  WHERE q.id=?1 AND q.circle_id=?2 AND q.subject=?3 AND q.session_key=?4
  AND ${activeAdult("?4","?3","?5")} AND ${current("q")}
  AND ${selectedEligible("q.audience_json","q.circle_id","q.subject")}`;
const recipientStatus = `SELECT 1 AS active
  FROM family_location_challenges q JOIN family_location_authority a ON a.id=q.id
  JOIN family_members v ON v.circle_id=q.circle_id AND v.subject=?3
  WHERE q.id=?1 AND q.circle_id=?2 AND q.subject<>?3
  AND q.revoked_ms IS NULL AND q.consumed_ms IS NOT NULL AND a.expires_ms>?5
  AND a.circle_id=q.circle_id AND a.member_id=q.member_id AND a.subject=q.subject
  AND a.session_key=q.session_key AND a.membership_epoch=q.membership_epoch AND a.audience_json=q.audience_json
  AND ${current("q")} AND ${activeAdult("q.session_key","q.subject","?5")}
  AND ${activeAdult("?4","?3","?5")}
  AND ${selectedEligible("q.audience_json","q.circle_id","q.subject")}
  AND EXISTS (SELECT 1 FROM json_each(q.audience_json) r WHERE r.value=v.id)`;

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
  const match=/^\/family-challenge\/circles\/([A-Za-z0-9_-]{1,128})\/(review|select|issue|proof|stop|status|recipient-status)(?:\/([A-Za-z0-9_-]{1,128}))?$/.exec(url.pathname);
  if (enabled!==true || env.AUTH_TOKEN_PROFILE!=='ML-DSA-87' || url.origin!==origin || url.search || !match) return unavailable();
  const [,circle,action,id]=match;
  const read=action==='review'||['status','recipient-status'].includes(action);
  const takesId=['status','stop','recipient-status'].includes(action);
  if (request.method!==(read?'GET':'POST') || (takesId ? !safeId(id) : id!==undefined)) return unavailable();
  const supplied=request.headers.get('origin'), site=request.headers.get('sec-fetch-site');
  if ((supplied!==null&&supplied!==origin)||(site!==null&&site!=='same-origin')||(!read&&supplied!==origin)) return response(403,{error:'origin_denied'});
  try {
    const db=env.AUTH_DB;
    // Distinct marker deliberately prevents the earlier non-challenge rehearsal from
    // running against this DB authority.
    if ((await db.prepare('SELECT mode FROM family_fixture_marker').first())?.mode!=='named-recipient-synthetic-only') return unavailable();
    const who=await actor(request,env);
    if(!who)return response(401,{error:'personal_session_required'});
    const {subject,sessionKey}=who;
    if(action==='review'){
      const row=await db.prepare(candidates).bind(circle,subject,sessionKey,now()).first();
      if(!row)return unavailable();
      return response(200,{membershipEpoch:row.membershipEpoch,eligibleRecipients:JSON.parse(row.recipientsJson),purpose,gpsEnabled:false,hardwareVerified:false});
    }
    if(action==='status'){
      const t=now(), row=await db.prepare(status).bind(id,circle,subject,sessionKey,t).first();
      if(!row)return unavailable();
      return response(200,{active:row.revoked_ms==null&&row.consumed_ms!=null&&row.expires_ms>t,gpsEnabled:false,hardwareVerified:false});
    }
    if(action==='recipient-status'){
      const row=await db.prepare(recipientStatus).bind(id,circle,subject,sessionKey,now()).first();
      return row?response(200,{active:true,rehearsalOnly:true,gpsEnabled:false,hardwareVerified:false}):unavailable();
    }
    const input=await body(request);
    if(action==='select'){
      if(!input||Object.keys(input).sort().join(',')!=='durationMs,membershipEpoch,purpose,recipientIds'||input.purpose!==purpose||
        !Number.isSafeInteger(input.membershipEpoch)||input.membershipEpoch<0||
        !Number.isInteger(input.durationMs)||input.durationMs<1||input.durationMs>300000||
        !Array.isArray(input.recipientIds)||input.recipientIds.length<1||input.recipientIds.length>9||
        !input.recipientIds.every(safeId)||new Set(input.recipientIds).size!==input.recipientIds.length) return response(400,{error:'explicit_consent_required'});
      const reviewId=crypto.randomUUID(), recipients=[...input.recipientIds].sort(), t=now();
      const row=await db.prepare(selectRecipients).bind(reviewId,circle,subject,sessionKey,t,input.membershipEpoch,
        JSON.stringify(recipients),purpose,input.durationMs,t+60000).first();
      return row?response(201,{reviewId,membershipEpoch:input.membershipEpoch,recipients:JSON.parse(row.recipientsJson),
        purpose,durationMs:input.durationMs,expiresAtMs:t+60000,gpsEnabled:false,hardwareVerified:false}):unavailable();
    }
    if(action==='issue'){
      if(!input||Object.keys(input).sort().join(',')!=='adultSelfAttested,consent,reviewId'||
         input.adultSelfAttested!==true||input.consent!==true||!safeId(input.reviewId))
        return response(400,{error:'explicit_consent_required'});
      const challengeId=input.reviewId, t=now();
      const row=await db.prepare(reviewed).bind(challengeId,circle,subject,sessionKey,t).first();
      if(!row||row.purpose!==purpose)return unavailable();
      const deadline=t+60000, recipients=JSON.parse(row.audience_json);
      const digest=await makeDigest(challengeId,circle,who,row.membership_epoch,recipients,row.duration_ms,deadline);
      const result=await db.prepare(issue).bind(challengeId,circle,subject,sessionKey,now(),row.membership_epoch,
        row.audience_json,purpose,digest,deadline,row.duration_ms).run();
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
