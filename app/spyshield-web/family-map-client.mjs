// @ts-check
// No side effects on import. Family coordinates belong in the active UI only.

/** @typedef {{lat: number, lon: number}} Position */
/** @typedef {{id: string, name: string, position: Position, radiusM: number}} SafePlace */
/** @typedef {{id: string, name: string, isMe: boolean}} Member */
/** @typedef {Member & ({state: 'hidden'|'waiting', lastSeen: null} | {state: 'stale', lastSeen: string|null} | {state: 'fresh', position: Position, lastSeen: string, expiresAt: number, accuracyM: number|null})} MapMember */
/** @typedef {{id: string, name: string, myRole: 'guardian'|'member', myMemberId: string, members: Member[], places: SafePlace[]}} Circle */
/** @typedef {{id: string, kind: string, who: string, isMe: boolean, detail: string|null, createdAt: string, acknowledged: boolean|null}} MapEvent */
const ROOT = '/spyshield/family';
const MAX_AGE = 24 * 60 * 60 * 1000;

export class FamilyMapError extends Error {
  /** @param {number} status */
  constructor(status) {
    super('Family Shield request failed');
    this.name = 'FamilyMapError';
    this.status = status;
  }
}

/** @param {unknown} x */
function record(x) {
  if (!x || typeof x !== 'object' || Array.isArray(x)) throw new FamilyMapError(502);
  return /** @type {Record<string, unknown>} */ (x);
}
/** @param {unknown} x */
function str(x) {
  if (typeof x !== 'string') throw new FamilyMapError(502);
  return x;
}
/** @param {unknown} x */
function list(x) {
  if (!Array.isArray(x)) throw new FamilyMapError(502);
  return /** @type {unknown[]} */ (x);
}
/** @param {unknown} x @param {number} low @param {number} high */
function bounded(x, low, high) {
  return typeof x === 'number' && Number.isFinite(x) && x >= low && x <= high ? x : null;
}
/** @param {Record<string, unknown>} x @returns {Position|null} */
function position(x) {
  const lat = bounded(x.lat, -90, 90), lon = bounded(x.lon, -180, 180);
  return lat === null || lon === null ? null : {lat, lon};
}
/** @param {Record<string, unknown>} x @returns {Member} */
function member(x) {
  return {id: str(x.member_id), name: str(x.display_name), isMe: x.is_me === true};
}
/** @param {unknown} raw @param {number} now @returns {MapMember} */
function mapMember(raw, now) {
  const x = record(raw), base = member(x);
  if (x.sharing !== true) return {...base, state: 'hidden', lastSeen: null};
  const lastSeen = typeof x.last_seen === 'string' && Number.isFinite(Date.parse(x.last_seen)) ? x.last_seen : null;
  if (x.stale === true) return {...base, state: 'stale', lastSeen};
  if (!lastSeen) return {...base, state: 'waiting', lastSeen: null};
  const received = Date.parse(lastSeen), expiresAt = received + MAX_AGE, pin = position(x);
  if (!pin || received > now || expiresAt <= now) return {...base, state: 'stale', lastSeen};
  return {...base, state: 'fresh', position: pin, lastSeen, expiresAt, accuracyM: bounded(x.accuracy, 0, 100000)};
}
/** Drop a pin after the deadline even if the UI has not refreshed. @param {MapMember} value @param {number} [now] @returns {MapMember} */
export function expireFamilyMapMember(value, now = Date.now()) {
  if (value.state !== 'fresh' || value.expiresAt > now) return value;
  const {id, name, isMe, lastSeen} = value;
  return {id, name, isMe, lastSeen, state: 'stale'};
}
/** @param {unknown} raw @returns {Circle} */
function circle(raw) {
  const x = record(raw);
  if (x.my_role !== 'member' && x.my_role !== 'guardian') throw new FamilyMapError(502);
  return {
    id: str(x.id), name: str(x.name), myRole: x.my_role, myMemberId: str(x.my_member_id),
    members: list(x.members).map(y => member(record(y))),
    places: list(x.places).flatMap(y => {
      const p = record(y), pin = position(p), radiusM = bounded(p.radius_m, 50, 2000);
      return !pin || radiusM === null ? [] : [{id: str(p.id), name: str(p.name), position: pin, radiusM}];
    }),
  };
}
/** @param {unknown} raw @returns {MapEvent} */
function event(raw) {
  const x = record(raw);
  // Do not pass along the API's opt-in SOS coordinates. Feed text never becomes a map trail.
  return {id: str(x.id), kind: str(x.kind), who: str(x.who), isMe: x.is_me === true,
    detail: typeof x.detail === 'string' ? x.detail : null, createdAt: str(x.created_at),
    acknowledged: typeof x.acknowledged === 'boolean' ? x.acknowledged : null};
}
/** @param {string} id */
function scope(id) {
  // Current API IDs are UUIDs. Accept opaque safe segments without allowing path normalization.
  if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(id)) throw new TypeError('Invalid family circle ID');
  return '/circles/' + id;
}

/** @param {{fetcher?:typeof fetch, now?:()=>number}} [options] */
export function createFamilyMapClient({fetcher = globalThis.fetch.bind(globalThis), now = Date.now} = {}) {
  let generation = 0;
  /** @param {string} route @param {RequestInit} options */
  async function request(route, options = {}) {
    const response = await fetcher(ROOT + route, {
      ...options, credentials: 'same-origin', mode: 'same-origin', cache: 'no-store', redirect: 'error',
      headers: {Accept: 'application/json', ...(options.body ? {'Content-Type': 'application/json'} : {})},
    });
    if (!response.ok) throw new FamilyMapError(response.status);
    try { return record(await response.json()); } catch { throw new FamilyMapError(502); }
  }
  /** @param {AbortSignal} [signal] */
  async function listCircles(signal) { return list((await request('/circles', {signal})).circles).map(circle); }
  /** @param {string} id @param {AbortSignal} [signal] */
  async function readCircle(id, signal) {
    const path = scope(id), readGeneration = generation;
    const [circles, pins, events] = await Promise.all([
      listCircles(signal), request(path + '/map', {signal}), request(path + '/events?limit=50', {signal}),
    ]);
    const selected = circles.find(c => c.id === id);
    if (!selected) throw new FamilyMapError(404);
    if (generation !== readGeneration || signal?.aborted) throw new DOMException('Family map invalidated', 'AbortError');
    return {circle: selected, members: list(pins.members).map(x => mapMember(x, now())), events: list(events.events).map(event)};
  }
  /** @param {string} id @param {boolean} enabled @param {number} [durationMinutes] */
  async function changeMySharing(id, enabled, durationMinutes) {
    generation++;
    const data = await request(scope(id) + '/me/sharing', {method: 'POST', body: JSON.stringify({
      enabled, ...(durationMinutes === undefined ? {} : {duration_minutes: durationMinutes}),
    })});
    return {sharing: data.sharing === true, sharingUntil: typeof data.sharing_until === 'string' ? data.sharing_until : null};
  }
  return {
    listCircles, readCircle,
    /** @param {string} id @param {{consent:true,durationMinutes?:number}} confirmation */
    startMySharing(id, confirmation) {
      if (confirmation?.consent !== true) throw new TypeError('Confirm your own location sharing first');
      const d = confirmation.durationMinutes;
      if (d !== undefined && (!Number.isInteger(d) || d < 1 || d > 1440)) throw new RangeError('Sharing duration must be 1–1440 minutes');
      return changeMySharing(id, true, d);
    },
    /** @param {string} id */
    pauseMySharing(id) { return changeMySharing(id, false); },
    async stopAndEraseMyLocation() {
      generation++;
      return {erased: (await request('/me/location', {method: 'DELETE'})).erased === true};
    },
    /** Invalidate in-flight reads on logout or when leaving the map. UI drops its existing data too. */
    clear() { generation++; },
  };
}
