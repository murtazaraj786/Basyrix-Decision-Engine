// @ts-check
// Isolated adapter for adult pilot leases. Never request the old global /map snapshot.
import {FamilyMapError} from './family-map-client.mjs';

/** @typedef {Awaited<ReturnType<ReturnType<typeof import('./family-map-client.mjs').createFamilyMapClient>['listCircles']>>[number]} Circle */
/** @typedef {Parameters<typeof import('./family-map-client.mjs').expireFamilyMapMember>[0]} Member */
/** @param {unknown} value @returns {Record<string, unknown>} */
function record(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new FamilyMapError(502);
  return /** @type {Record<string, unknown>} */ (value);
}

/** @param {unknown} n @param {number} min @param {number} max */
function bounded(n,min,max) {
  return typeof n === 'number' && Number.isFinite(n) && n>=min && n<=max ? n : null;
}

/** @param {Circle} circle @param {unknown} payload @param {number} now @returns {Member[]} */
export function overlayPilotFixes(circle,payload,now) {
  const {fixes}=record(payload);
  if(!Array.isArray(fixes)) throw new FamilyMapError(502);
  /** @type {Map<string,Record<string,unknown>|null>} */
  const byId=new Map();
  const memberIds=new Set(circle.members.map(m=>m.id));
  for(const source of fixes) {
    const x=record(source);
    if(typeof x.memberId!=='string' || !memberIds.has(x.memberId)) continue;
    byId.set(x.memberId,byId.has(x.memberId)?null:x);
  }
  return circle.members.map(({id,name,isMe})=>{
    const hidden={id,name,isMe,state:/** @type {const} */('hidden'),lastSeen:null};
    const f=byId.get(id);
    if(!f || !Number.isFinite(now)) return hidden;
    const lat=bounded(f.lat,-90,90),lon=bounded(f.lon,-180,180);
    const timestamp=bounded(f.capturedAtMs,0,8.64e15), received=bounded(f.receivedAtMs,0,8.64e15), expires=bounded(f.expiresAtMs,0,8.64e15);
    if(timestamp===null || received===null || expires===null || ![timestamp,received,expires].every(Number.isSafeInteger)) return hidden;
    const expiresAt=Math.min(expires,timestamp+60_000);
    if(lat===null || lon===null || timestamp>now || received>now || received>=expires || !(expiresAt>now)) return hidden;
    return {id,name,isMe,state:'fresh',position:{lat,lon},lastSeen:new Date(timestamp).toISOString(),expiresAt,accuracyM:bounded(f.accuracyMeters,0,100000)};
  });
}

/** Explicit injection only; no default fetch or location requests.
 * @param {{fetcher: typeof fetch, listCircles: (signal?:AbortSignal)=>Promise<Circle[]>, now?:()=>number}} options
 */
export function createFamilyPilotFixClient({fetcher,listCircles,now=Date.now}) {
  let revision=0;
  return {
    /** @param {string} id @param {AbortSignal} [signal] */
    async read(id,signal) {
      if(typeof id!=='string' || !/^[A-Za-z0-9_-]{1,128}$/.test(id)) throw new TypeError('Invalid family circle ID');
      const r=++revision;
      const current=()=>{if(r!==revision || signal?.aborted) throw new DOMException('Pilot map invalidated','AbortError');};
      current();
      const circle=(await listCircles(signal)).find(c=>c.id===id);
      current();
      if(!circle) throw new FamilyMapError(404);
      const response=await fetcher('/spyshield/family/pilot/circles/'+id+'/fixes',{
        method:'GET',signal,credentials:'same-origin',mode:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',headers:{Accept:'application/json'},
      });
      current();
      if(!response.ok) throw new FamilyMapError(response.status);
      if(response.redirected) throw new FamilyMapError(502);
      let payload;
      try {payload=await response.json();} catch {throw new FamilyMapError(502);}
      current();
      return {circle,members:overlayPilotFixes(circle,payload,now())};
    },
    /** Logout, circle switching, and stop/erase should clear the UI and invalidate pending reads. */
    clear() {revision++;}
  };
}
