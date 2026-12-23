// Isolated backend integration rehearsal. Real repository auth verification, synthetic
// disposable D1 only. Never mount in a production Worker. No fix upload or location read route.
import { authenticate, requireSurfaceAccess, tokenKey, verifySessionCookie } from '../../services/shared/auth/index.ts';
import { authoritySql } from './authority.mjs';

const origin = 'https://shield-family-authority.test';
const root = /^\/family-authority\/circles\/([A-Za-z0-9_-]{1,128})\/(review|consent|stop)$/;
const reply = (status, data) => Response.json(data, { status, headers: {
  'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
} });
const missing = () => reply(404, { error: 'not_available' });

export async function body(request) {
  if (request.headers.get('content-type')?.split(';')[0].trim() !== 'application/json' || !request.body) return null;
  const reader = request.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let total = 0, text = '';
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > 2048) { void reader.cancel().catch(()=>{}); return null; }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    const decoded = JSON.parse(text);
    return decoded && typeof decoded === 'object' && !Array.isArray(decoded) ? decoded : null;
  } catch { return null; } finally { reader.releaseLock(); }
}

export async function actor(request, env) {
  if (request.headers.has('x-api-key') || request.headers.has('authorization')) return null;
  const cookies=(request.headers.get('cookie') || '').split(';').map(p=>p.trim()).filter(p=>p.startsWith('session='));
  if (cookies.length!==1) return null;
  const context={ env, req:{header:name=>request.headers.get(name) ?? undefined}, json:(data,status=200)=>reply(status,data) };
  const identity=await authenticate(context);
  if (identity instanceof Response || identity.kind!=='session' ||
      requireSurfaceAccess(context, identity, 'spyshield', request.method==='GET'?'read':'write') ||
      identity.roles.includes('pending')) return null;
  // Reuse the same repository token verifier as auth's currentSessionId. Never use a client
  // supplied subject/session ID or raw cookie as the lease key.
  const claims=await verifySessionCookie(env.AUTH_DB,decodeURIComponent(cookies[0].slice(8)),tokenKey(env));
  if (!claims || claims.sub!==identity.subject || claims.tenant_id!==identity.tenant_id || !claims.sid) return null;
  return { subject: identity.subject, sessionKey: claims.sid };
}

export function confirmation(raw) {
  if (!raw || Object.keys(raw).sort().join(',')!=='adultSelfAttested,audience,consent,durationMs,membershipEpoch' ||
      raw.adultSelfAttested!==true || raw.consent!==true ||
      !Number.isInteger(raw.durationMs) || raw.durationMs<1 || raw.durationMs>300000 ||
      !Number.isSafeInteger(raw.membershipEpoch) || raw.membershipEpoch<0 ||
      !Array.isArray(raw.audience) || !raw.audience.length || raw.audience.length>9 ||
      !raw.audience.every(id=>typeof id==='string' && /^[A-Za-z0-9_-]{1,128}$/.test(id)) ||
      new Set(raw.audience).size!==raw.audience.length) return null;
  return raw;
}

// Same authority statement returns opaque recipient IDs and names together with epoch,
// so an app can disclose the exact audience before deliberate consent.
export const reviewWithNames=authoritySql.review.replace(' AS audienceJson',
  ` AS audienceJson, (SELECT COALESCE(json_group_array(json_object('id',id,'name',display_name)),'[]')
    FROM (SELECT id,display_name FROM family_members WHERE circle_id=?1 AND subject<>?2 ORDER BY id)) AS audienceNames`);

export async function handleConsentRehearsal(request, env, { enabled=false, now=Date.now, newId }={}) {
  const url=new URL(request.url), route=root.exec(url.pathname);
  if (enabled!==true || env.AUTH_TOKEN_PROFILE!=='ML-DSA-87' || url.origin!==origin || url.search || !route || typeof newId!=='function') return missing();
  const [,circle,action]=route;
  if (request.method !== (action==='review'?'GET':'POST')) return missing();
  const suppliedOrigin=request.headers.get('origin'), site=request.headers.get('sec-fetch-site');
  if ((suppliedOrigin!==null && suppliedOrigin!==origin) ||
      (site!==null && site!=='same-origin') ||
      (request.method==='POST' && suppliedOrigin!==origin)) return reply(403,{error:'origin_denied'});
  try {
    const db=env.AUTH_DB;
    const marker=await db.prepare('SELECT mode FROM family_fixture_marker').first();
    if (marker?.mode!=='synthetic-only') return missing();
    const identity=await actor(request,env);
    if (!identity) return reply(401,{error:'personal_session_required'});
    const {subject,sessionKey}=identity;
    if (action==='review') {
      const row=await db.prepare(reviewWithNames).bind(circle,subject,sessionKey,now()).first();
      if (!row) return missing();
      return reply(200,{ membershipEpoch:row.membershipEpoch,audience:JSON.parse(row.audienceNames),gpsEnabled:false });
    }
    const input=await body(request);
    const t=now(); // Evaluate session expiry at the actual SQL operation, after parsing.
    if (action==='consent') {
      const consent=confirmation(input);
      if (!consent) return reply(400,{error:'explicit_consent_required'});
      const id=newId();
      if (typeof id!=='string' || !/^[A-Za-z0-9_-]{1,128}$/.test(id)) return missing();
      const result=await db.prepare(authoritySql.start).bind(id,circle,subject,sessionKey,t+consent.durationMs,t,
        consent.membershipEpoch,JSON.stringify([...consent.audience].sort())).run();
      return result.meta.changes===1 ? reply(201,{ leaseId:id,expiresAtMs:t+consent.durationMs,gpsEnabled:false }) : missing();
    }
    if (!input || Object.keys(input).length!==1 || typeof input.leaseId!=='string' || !/^[A-Za-z0-9_-]{1,128}$/.test(input.leaseId)) return reply(400,{error:'invalid_stop'});
    const result=await db.prepare(authoritySql.stop).bind(input.leaseId,circle,subject,sessionKey,t).run();
    return result.meta.changes===1 ? reply(200,{stopped:true}) : missing();
  } catch { return missing(); }
}
