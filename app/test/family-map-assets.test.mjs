import assert from 'node:assert/strict';
import test from 'node:test';
import {createPrivateMapAssets,privateFamilyView,familyPilotPresentation} from '../spyshield-web/family-map-assets.mjs';

const p='/spyshield/family/map-assets/';
const manifest={sources:[{id:'streets',type:'vector',tiles:[p+'streets/{z}/{x}/{y}.pbf']},{id:'ground',type:'raster',tiles:[p+'ground/{z}/{x}/{y}.png']}],sprites:[p+'icons.png',p+'icons.json'],glyphs:p+'font/{fontstack}/{range}.pbf'};
const origin='https://pilot.example.test';
const create=(m,fetcher=async()=>Response.json({}))=>createPrivateMapAssets(m,{origin,fetcher});

test('private transport enforces declared routes, origin, no-storage and redirect refusal',async()=>{
  const calls=[];
  const client=create(manifest,async(u,o)=>{calls.push([u,o]);return Response.json({});});
  for(const path of ['streets/1/0/1.pbf','ground/1/0/1.png','icons.json','font/Arial_Regular/0-255.pbf']) await client.load(p+path);
  assert.equal(calls.length,4);
  for(const [u,o] of calls) {
    assert.ok(u.startsWith(p)); assert.equal(o.redirect,'error'); assert.equal(o.mode,'same-origin');
    assert.equal(o.cache,'no-store'); assert.equal(o.credentials,'same-origin'); assert.equal(o.referrerPolicy,'no-referrer');
  }
  for(const path of ['streets/1/0/2.pbf','streets/1/0/1.pbf?lat=1','../other','ground/1/0/1.pbf','font/%2e/0-255.pbf']) await assert.rejects(client.load(p+path));
  await assert.rejects(client.load('https://public.example/tiles'));
  assert.equal(calls.length,4);
  const redirected=create(manifest,async()=>({ok:true,redirected:true,url:'https://public.example/'}));
  await assert.rejects(redirected.load(p+'icons.json'));
});

test('nested alternate endpoints and dynamic style expansion fail closed',()=>{
  for(const value of ['//host/a/{z}/{x}/{y}','https://public.example/{z}/{x}/{y}',p+'../{z}/{x}/{y}',p+'{z}/{x}/{y}?latitude={x}',p+'{z}/{x}/{y}/{lat}']) {
    assert.throws(()=>create({...manifest,sources:[{...manifest.sources[0],tiles:[value]}]}),TypeError);
  }
  assert.throws(()=>create({...manifest,sources:[{...manifest.sources[0],url:'https://public.example/TileJSON'}]}));
  assert.throws(()=>create({...manifest,sprites:[{url:'https://public.example/sprite'}]}));
  assert.throws(()=>create({...manifest,glyphs:'https://public.example/{fontstack}/{range}'}));
  assert.throws(()=>create({...manifest,imports:[{url:'https://public.example/style'}]}));
  assert.throws(()=>createPrivateMapAssets(manifest,{origin:'http://pilot.example.test'}));
});

test('list rows redact every position; unauthorized, waiting and expired markers disappear',()=>{
  const joined={id:'adult',name:'Fixture',isMe:false,lastSeen:'2026-12-21T06:00:00Z',state:'fresh',expiresAt:100,position:{lat:3,lon:4},accuracyM:null};
  const members=[joined,{...joined,id:'outsider'},{...joined,id:'old',expiresAt:1},{...joined,id:'waiting',state:'waiting',lastSeen:null}];
  const view=privateFamilyView(members,new Set(['adult','old','waiting']),5);
  assert.deepEqual(view.markers,[{id:'adult',position:{lat:3,lon:4}}]);
  assert.deepEqual(view.rows.map(x=>[x.id,x.state]),[['adult','fresh'],['old','stale'],['waiting','waiting']]);
  assert.ok(view.rows.every(x=>!Object.hasOwn(x,'position')));
  assert.deepEqual(privateFamilyView(members,new Set()),{rows:[],markers:[]});
});

test('the pilot defaults to the redacted list without an explicit ready private renderer',()=>{
  const m={id:'adult',name:'Fixture',isMe:true,lastSeen:'2026-12-21T06:00:00Z',state:'fresh',expiresAt:100,position:{lat:3,lon:4},accuracyM:null};
  const allowed=new Set(['adult']);
  assert.deepEqual(familyPilotPresentation([m],allowed,{now:5}).markers,[]);
  assert.equal(familyPilotPresentation([m],allowed,{now:5}).mode,'list');
  assert.equal(familyPilotPresentation([m],allowed,{privateAssetsReady:true,now:5}).markers.length,1);
});
