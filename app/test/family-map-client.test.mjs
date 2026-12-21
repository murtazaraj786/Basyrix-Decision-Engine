import assert from 'node:assert/strict';
import test from 'node:test';
import {createFamilyMapClient, expireFamilyMapMember, FamilyMapError} from '../spyshield-web/family-map-client.mjs';

const NOW = Date.parse('2026-12-21T06:00:00Z');
const pin = {lat: 3, lon: 4};
const base = {member_id:'adult',display_name:'Test adult',is_me:true};
const circle = {id:'circle',name:'Fixture',my_role:'guardian',my_member_id:'adult',members:[base],places:[{id:'home',name:'Fixture place',...pin,radius_m:120}]};
const pack = (x,status = 200) => Response.json(x,{status});
const route = (input) => input.slice('/spyshield/family'.length);

test('only latest fresh sharing positions reach the map; event coordinates are omitted', async () => {
  const calls = [];
  const members = [
    {...base,sharing:false,...pin,last_seen:new Date(NOW).toISOString()},
    {...base,sharing:true, last_seen:null,...pin},
    {...base,sharing:true,stale:true,last_seen:new Date(NOW).toISOString(),...pin},
    {...base,sharing:true,last_seen:new Date(NOW - 86400000).toISOString(),...pin},
    {...base,sharing:true,last_seen:new Date(NOW + 1).toISOString(),...pin},
    {...base,sharing:true,last_seen:new Date(NOW - 100).toISOString(),...pin,accuracy:20},
  ];
  const client = createFamilyMapClient({now:()=>NOW, fetcher:async (u, o) => {
    calls.push(u);
    assert.ok(u.startsWith('/spyshield/family/'));
    assert.equal(o.credentials,'same-origin');
    assert.equal(o.cache,'no-store');
    assert.equal(o.redirect,'error');
    assert.equal(o.mode,'same-origin');
    assert.equal(o.headers.Authorization,undefined);
    if (route(u) === '/circles') return pack({circles:[circle]});
    if (route(u) === '/circles/circle/map') return pack({members});
    assert.equal(route(u),'/circles/circle/events?limit=50');
    return pack({events:[{id:'sos',kind:'sos',who:'Fixture adult',is_me:true,created_at:new Date(NOW).toISOString(),...pin,acknowledged:false}]});
  }});
  const data = await client.readCircle('circle');
  assert.equal(calls.length,3);
  assert.deepEqual(data.members.map(x=>x.state),['hidden','waiting','stale','stale','stale','fresh']);
  assert.equal(data.members.filter(x=>Object.hasOwn(x,'position')).length,1);
  assert.deepEqual(data.circle.places[0].position,pin);
  assert.equal(data.events[0].lat,undefined);
  assert.equal(data.events[0].position,undefined);
  const fresh = data.members.at(-1);
  assert.equal(expireFamilyMapMember(fresh,fresh.expiresAt).position,undefined);
});

test('sharing is explicit, self-only, and never transmits coordinates', async () => {
  const calls = [];
  const client = createFamilyMapClient({fetcher:async (u,o) => {
    calls.push([route(u),o.method,o.body && JSON.parse(o.body)]);
    return pack(o.method==='DELETE'?{erased:true}:{sharing:true});
  }});
  assert.throws(()=>client.startMySharing('circle',{}),/Confirm/);
  assert.throws(()=>client.startMySharing('circle',{consent:true,durationMinutes:0}),RangeError);
  await assert.rejects(client.readCircle('..'),TypeError);
  assert.equal(calls.length,0);
  await client.startMySharing('circle',{consent:true,durationMinutes:60});
  await client.pauseMySharing('circle');
  await client.stopAndEraseMyLocation();
  assert.deepEqual(calls,[
    ['/circles/circle/me/sharing','POST',{enabled:true,duration_minutes:60}],
    ['/circles/circle/me/sharing','POST',{enabled:false}],
    ['/me/location','DELETE',undefined],
  ]);
});

test('auth errors are typed without leaking payload; dismissal invalidates in-flight reads', async () => {
  const denied = createFamilyMapClient({fetcher:async()=>pack({detail:'do not leak'},403)});
  await assert.rejects(denied.listCircles(),e=> e instanceof FamilyMapError && e.status === 403 && !e.message.includes('leak'));
  const client = createFamilyMapClient({fetcher:async u=>pack(u.endsWith('/circles')?{circles:[circle]}:u.endsWith('/map')?{members:[]}:{events:[]})});
  const pending = client.readCircle('circle');
  client.clear();
  await assert.rejects(pending,{name:'AbortError'});
});
