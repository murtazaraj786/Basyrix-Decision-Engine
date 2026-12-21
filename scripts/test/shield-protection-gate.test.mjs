import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../../frontends/spyshield/src/index.js';
function env(roles=['shield_atlas']) {
  const calls=[];
  return {calls,ASSETS:{fetch:async request=>{calls.push(new URL(request.url).pathname);return new Response('asset')}},AUTH_API:{fetch:async()=>Response.json({roles,kind:roles.includes('guest')?'guest':'session'})},SPYSHIELD_API:{fetch:async()=>new Response('legacy scan')},SPYSHIELD_ENDPOINT_API:{fetch:async()=>new Response('endpoint')}};
}
test('protection entry and direct asset paths require Shield access before assets are served',async()=>{
  for(const path of ['/protection','/spyshield-protection.html','/%73pyshield-protection.html','//protection','/enterprise-edr','/spyshield-edr.html','/%73pyshield-edr.html']) {
    const bindings=env(['guest']);const r=await worker.fetch(new Request('https://spyshield.basyrix.com'+path,{headers:{accept:'text/html'}}),bindings,{});
    assert.equal(r.status,302,path);assert.equal(bindings.calls.length,0,path);
  }
});
test('approved Shield user can load the protection page',async()=>{
  const bindings=env();assert.equal((await worker.fetch(new Request('https://spyshield.basyrix.com/protection'),bindings,{})).status,200);assert.deepEqual(bindings.calls,['/spyshield-protection']);
});
test('endpoint routes use the Rust preview binding and legacy scans keep their existing binding',async()=>{
  const bindings=env();
  for(const path of ['/devices','/devices/x/events','/agent/checkin','/security/policy','/security/edr/findings']) assert.equal(await (await worker.fetch(new Request('https://spyshield.basyrix.com/spyshield'+path),bindings,{})).text(),'endpoint');
  assert.equal(await (await worker.fetch(new Request('https://spyshield.basyrix.com/spyshield/scans'),bindings,{})).text(),'legacy scan');
  delete bindings.SPYSHIELD_ENDPOINT_API;
  assert.equal((await worker.fetch(new Request('https://spyshield.basyrix.com/spyshield/devices'),bindings,{})).status,502);
});
