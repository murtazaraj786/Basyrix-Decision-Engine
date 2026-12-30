import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../../frontends/spyshield/src/index.js';
function env(roles=['shield_atlas']) {
  const calls=[];
  return {calls,ASSETS:{fetch:async request=>{calls.push(new URL(request.url).pathname);return new Response('asset')}},AUTH_API:{fetch:async()=>Response.json({roles,kind:roles.includes('guest')?'guest':'session'})},SPYSHIELD_API:{fetch:async()=>new Response('legacy scan')},SPYSHIELD_ENDPOINT_API:{fetch:async()=>new Response('endpoint')}};
}
test('protection entry and direct asset paths require Shield access before assets are served',async()=>{
  for(const path of ['/protection','/spyshield-protection.html','/%73pyshield-protection.html','//protection']) {
    const bindings=env(['guest']);const r=await worker.fetch(new Request('https://spyshield.basyrix.com'+path,{headers:{accept:'text/html'}}),bindings,{});
    assert.equal(r.status,302,path);assert.equal(bindings.calls.length,0,path);
  }
});
test('approved Shield user can load the protection page',async()=>{
  const bindings=env();assert.equal((await worker.fetch(new Request('https://spyshield.basyrix.com/protection',{headers:{cookie:'session=test'}}),bindings,{})).status,200);assert.deepEqual(bindings.calls,['/spyshield-protection']);
});
test('endpoint routes use the Rust preview binding and legacy scans keep their existing binding',async()=>{
  const bindings=env();
  for(const path of ['/devices','/devices/x/events','/agent/checkin','/security/policy']) assert.equal(await (await worker.fetch(new Request('https://spyshield.basyrix.com/spyshield'+path),bindings,{})).text(),'endpoint');
  assert.equal(await (await worker.fetch(new Request('https://spyshield.basyrix.com/spyshield/scans'),bindings,{})).text(),'legacy scan');
  delete bindings.SPYSHIELD_ENDPOINT_API;
  assert.equal((await worker.fetch(new Request('https://spyshield.basyrix.com/spyshield/devices'),bindings,{})).status,502);
});

test('only canonical own-location enables geolocation; no API, login, query or credential forwarding',async()=>{
  const calls=[];
  const base='https://spyshield.basyrix.com';
  const bindings={ASSETS:{fetch:async(r)=>{calls.push([new URL(r.url).pathname,new URL(r.url).search,r.headers.get('cookie')]);return new Response('<html></html>',{headers:{'content-type':'text/html','permissions-policy':'camera=()'}});}}};
  const response=await worker.fetch(new Request(base+'/my-location',{headers:{cookie:'synthetic-local-test'}}),bindings,{});
  assert.equal(response.status,200);
  assert.deepEqual(calls,[['/spyshield-web/own-location','',null]]);
  assert.match(response.headers.get('permissions-policy'),/geolocation=\(self\)/);
  for(const part of ["connect-src 'none'","frame-ancestors 'none'","worker-src 'none'","form-action 'none'"]) assert.ok(response.headers.get('content-security-policy').includes(part));
  assert.equal(response.headers.get('cache-control'),'no-store');
  assert.equal(response.headers.get('referrer-policy'),'no-referrer');
  const head=await worker.fetch(new Request(base+'/my-location',{method:'HEAD'}),bindings,{});
  assert.equal(await head.text(),'');
  const post=await worker.fetch(new Request(base+'/my-location',{method:'POST'}),bindings,{});
  assert.equal(post.status,405);
  for(const path of ['/walk','/walk.html','/my-location?unused=1']) {
    const redirect=await worker.fetch(new Request(base+path),bindings,{});
    assert.equal(redirect.headers.get('location'),base+'/my-location',path);
    assert.equal(redirect.headers.get('permissions-policy'),'geolocation=()',path);
  }
  for(const path of ['/','/my-location/','/%6dy-location','/spyshield-web/own-location','/spyshield-web/own-location.html']) {
    const other=await worker.fetch(new Request(base+path),bindings,{});
    assert.equal(other.headers.get('permissions-policy'),'camera=(), geolocation=()',path);
  }
});
