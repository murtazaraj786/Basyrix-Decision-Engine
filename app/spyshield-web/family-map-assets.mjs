// @ts-check
// A deliberately small private-map manifest, not a general MapLibre style parser.
// The renderer must obtain ALL asset bytes through this transport or use the list.

import {expireFamilyMapMember} from './family-map-client.mjs';

const PREFIX = '/spyshield/family/map-assets/';
const TOKEN = /\{([a-z]+)\}/g;
const patterns = {
  z: '(?:[0-9]|1[0-9]|2[0-4])',
  x: '[0-9]{1,8}', y: '[0-9]{1,8}',
  fontstack: '[A-Za-z0-9_,-]{1,100}', range: '[0-9]{1,7}-[0-9]{1,7}',
};
/** @param {unknown} x @param {string[]} keys */
function exact(x, keys) {
  if (!x || typeof x !== 'object' || Array.isArray(x) || ![Object.prototype,null].includes(Object.getPrototypeOf(x))) throw new TypeError('Invalid private map manifest');
  const a = /** @type {Record<string, unknown>} */ (x);
  if (Reflect.ownKeys(x).some(k => typeof k !== 'string' || !keys.includes(k) || !Object.hasOwn(Object.getOwnPropertyDescriptor(x,k) ?? {},'value'))) throw new TypeError('Unsupported private map field');
  return a;
}
/** @param {unknown} value @param {Array<keyof patterns>} keys */
function template(value, keys) {
  if (typeof value !== 'string' || !value.startsWith(PREFIX) || !/^[A-Za-z0-9/_{}.-]+$/.test(value) || value.includes('//')) throw new TypeError('Only explicit first-party assets are supported');
  if (value.split('/').some(s=>s === '.' || s === '..')) throw new TypeError('Invalid asset path');
  const names = [...value.matchAll(TOKEN)].map(m=>m[1]);
  if (names.length !== keys.length || keys.some(k=>!names.includes(k)) || /[{}]/.test(value.replace(TOKEN,''))) throw new TypeError('Invalid asset template');
  const regex = value.split(TOKEN).map((part,i)=>i%2 ? '('+patterns[/** @type {keyof patterns} */(part)]+')' : part.replace(/\./g,'\\.')).join('');
  return {path:value, match:new RegExp('^'+regex+'$')};
}

/** @param {unknown} manifest @param {{origin: string, fetcher?: typeof fetch}} options */
export function createPrivateMapAssets(manifest, {origin, fetcher=globalThis.fetch.bind(globalThis)}) {
  const url = new URL(origin);
  if (url.protocol !== 'https:' || url.origin !== origin || (globalThis.location && globalThis.location.origin !== origin)) throw new TypeError('The actual HTTPS page origin is required');
  const c=exact(manifest,['sources','sprites','glyphs']);
  if (!Array.isArray(c.sources) || c.sources.length < 1 || c.sources.length > 10) throw new TypeError('Explicit private tile sources are required');
  const used=new Set();
  const sources=c.sources.map(input=>{
    const s=exact(input,['id','type','tiles']);
    if(typeof s.id!=='string' || !/^[a-z0-9_-]{1,64}$/.test(s.id) || used.has(s.id) || (s.type!=='vector' && s.type!=='raster') || !Array.isArray(s.tiles) || s.tiles.length<1 || s.tiles.length>4) throw new TypeError('Invalid private tile source');
    used.add(s.id);
    return {id:s.id,type:s.type,tiles:s.tiles.map(t=>template(t,['z','x','y']))};
  });
  const sprites=c.sprites===undefined ? [] : (() => {
    if(!Array.isArray(c.sprites)||c.sprites.length>8) throw new TypeError('Invalid private sprites');
    return c.sprites.map(t=>template(t,[]));
  })();
  const glyphs=c.glyphs===undefined?null:template(c.glyphs,['fontstack','range']);
  const tileMatches=sources.flatMap(s=>s.tiles);
  const allowed=[...tileMatches,...sprites,...(glyphs?[glyphs]:[])];
  return Object.freeze({
    /** @param {string} path @param {AbortSignal} [signal] */
    async load(path,signal) {
      if(typeof path!=='string' || !path.startsWith(PREFIX) || !allowed.some(a=>a.match.test(path))) throw new TypeError('Asset not in private map manifest');
      const tileIndex=tileMatches.find(a=>a.match.test(path));
      if(tileIndex) {
        const [, ...v] = path.match(tileIndex.match) ?? [];
        const tokens=[...tileIndex.path.matchAll(TOKEN)].map(m=>m[1]);
        const z=Number(v[tokens.indexOf('z')]), x=Number(v[tokens.indexOf('x')]), y=Number(v[tokens.indexOf('y')]);
        if(x >= 2**z || y >= 2**z) throw new TypeError('Tile outside its zoom grid');
      }
      const response=await fetcher(path,{method:'GET',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',referrerPolicy:'no-referrer',signal});
      if(!response.ok || response.redirected || (response.url && response.url!==new URL(path,url).href)) throw new Error('Private map asset unavailable');
      return response;
    },
    // Defensive copy: changing the public config cannot change the allowlist.
    config: Object.freeze({
      sources:Object.freeze(sources.map(s=>Object.freeze({...s,tiles:Object.freeze(s.tiles.map(t=>t.path))}))),
      sprites:Object.freeze(sprites.map(s=>s.path)),glyphs:glyphs?.path,
    }),
  });
}

/** @param {Parameters<typeof expireFamilyMapMember>[0][]} members @param {ReadonlySet<string>} authorizedIds @param {number} [now] */
export function privateFamilyView(members,authorizedIds,now=Date.now()) {
  // Passing an empty allowlist drops every previous member and marker, e.g. after logout.
  const rows=members.filter(m=>authorizedIds.has(m.id)).map(m=>expireFamilyMapMember(m,now));
  const markers=rows.flatMap(m=>m.state==='fresh' && Number.isFinite(m.position.lat) && Math.abs(m.position.lat)<=90 &&
    Number.isFinite(m.position.lon) && Math.abs(m.position.lon)<=180 ? [{id:m.id,position:{...m.position}}] : []);
  // The accessible list never contains coordinates. Use it when any map prerequisite fails.
  return {rows:rows.map(({id,name,isMe,state,lastSeen})=>({id,name,isMe,state,lastSeen})),markers};
}

/** @param {Parameters<typeof privateFamilyView>[0]} members @param {ReadonlySet<string>} authorizedIds @param {{privateAssetsReady?:boolean, now?:number}} [options] */
export function familyPilotPresentation(members,authorizedIds,{privateAssetsReady=false,now=Date.now()}={}) {
  const {rows,markers}=privateFamilyView(members,authorizedIds,now);
  return privateAssetsReady === true ? {mode:'map',rows,markers} : {mode:'list',rows,markers:[]};
}
