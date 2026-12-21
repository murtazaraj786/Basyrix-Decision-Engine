import assert from 'node:assert/strict';
import test from 'node:test';
import {createFamilyPilotFixClient,overlayPilotFixes} from '../spyshield-web/family-pilot-fixes.mjs';
import {familyPilotPresentation} from '../spyshield-web/family-map-assets.mjs';

const NOW=1_800_000_000_000;
const member={id:'adult',name:'Circle name',isMe:true};
const circle={id:'fixture',name:'Adults',myRole:'member',myMemberId:member.id,members:[member,{id:'other',name:'Other',isMe:false}],places:[]};
const fix={memberId:'adult',displayName:'Not from circle',lat:2,lon:4,accuracyMeters:5,capturedAtMs:NOW-999,receivedAtMs:NOW-10,expiresAtMs:NOW+120000};

test('pilot only accepts one valid fresh lease fix for an authorized member',()=>{
  const members=overlayPilotFixes(circle,{fixes:[fix,{...fix,memberId:'outsider'}]},NOW);
  assert.equal(members[0].name,member.name);
  assert.equal(members[0].expiresAt,fix.capturedAtMs+60000);
  assert.deepEqual(members[0].position,{lat:2,lon:4});
  assert.equal(members[1].state,'hidden');
  assert.deepEqual(familyPilotPresentation(members,new Set(['adult']),{now:NOW}).markers,[]);
  assert.deepEqual(familyPilotPresentation(members,new Set(['adult']),{now:fix.capturedAtMs+60000,privateAssetsReady:true}).markers,[]);
  for(const candidate of [{...fix,capturedAtMs:NOW-60000},{...fix,expiresAtMs:NOW},{...fix,capturedAtMs:NOW+1},{...fix,lon:1000},{...fix,expiresAtMs:null},{...fix,receivedAtMs:NOW+1}]){
    assert.equal(overlayPilotFixes(circle,{fixes:[candidate]},NOW)[0].position,undefined);
  }
  assert.equal(overlayPilotFixes(circle,{fixes:[fix,fix]},NOW)[0].state,'hidden');
});

test('pilot only makes injected same-origin no-store GET; auth, logout and denial fail closed',async()=>{
  const calls=[];
  let resolve;
  const blocked=new Promise(r=>resolve=r);
  const client=createFamilyPilotFixClient({now:()=>NOW,listCircles:async()=>[circle],fetcher:async(path,options)=>{
    calls.push([path,options]);
    return blocked;
  }});
  await assert.rejects(client.read('not-mine'),{status:404});
  assert.equal(calls.length,0);
  const pending=client.read('fixture');
  await Promise.resolve();
  assert.equal(calls[0][0],'/spyshield/family/pilot/circles/fixture/fixes');
  assert.equal(calls[0][1].mode,'same-origin');
  assert.equal(calls[0][1].redirect,'error');
  assert.equal(calls[0][1].cache,'no-store');
  client.clear();
  resolve(Response.json({fixes:[fix]}));
  await assert.rejects(pending,{name:'AbortError'});
  const rejected=createFamilyPilotFixClient({listCircles:async()=>[circle],fetcher:async()=>Response.json({}, {status:401})});
  await assert.rejects(rejected.read('fixture'),{status:401});
});
