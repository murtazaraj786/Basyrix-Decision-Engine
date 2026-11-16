const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const crypto = require('node:crypto').webcrypto;
function harness() {
  const values={},sent=[];let status=200,access=null;
  const clone=v=>JSON.parse(JSON.stringify(v));
  const chrome={storage:{local:{setAccessLevel:async v=>{access=v.accessLevel},get:async keys=>Object.fromEntries(keys.filter(k=>k in values).map(k=>[k,clone(values[k])])),set:async v=>Object.assign(values,clone(v)),clear:async()=>{for(const k of Object.keys(values))delete values[k]}}},runtime:{id:'shield-test',getURL:path=>'chrome-extension://shield-test/'+path,getManifest:()=>({version:'0.1.0'}),onMessage:{addListener(){}},onInstalled:{addListener(){}},onStartup:{addListener(){}}},alarms:{create(){},onAlarm:{addListener(){}}}};
  const context=vm.createContext({chrome,crypto,URL,AbortSignal,Date,console,fetch:async (url,options)=>{sent.push({url,options:clone(options),body:JSON.parse(options.body)});return {ok:status===200,status,json:async()=>({protection:{version:1,policy:{mode:'block',classifiers:['credential'],keywords:[],blocked_apps:[],allowed_apps:[],block_uninspectable_files:true}}})}}});
  vm.runInContext(fs.readFileSync(require.resolve('../background.js'),'utf8'),context);
  const extension={id:'shield-test',url:'chrome-extension://shield-test/options.html',tab:{id:1}};
  const content={id:'shield-test',url:'https://chatgpt.com/',tab:{id:2}};
  const call=(message,sender=content)=>context.dispatch(message,sender);
  const event=()=>({type:'event',metadata:{action:'block',classifiers:['credential'],policy_version:1,surface:'prompt',prompt:'must never leave the page'}});
  return {values,sent,call,event,extension,content,sync:()=>vm.runInContext('sync()',context),status:v=>{status=v},access:()=>access};
}
test('device credentials remain in trusted contexts and never enter content-script replies',async()=>{
  const h=harness();await h.call({type:'configure',token:'a'.repeat(64)},h.extension);
  assert.equal(h.access(),'TRUSTED_CONTEXTS');const p=await h.call({type:'policy'});assert.ok(p.configured);assert.ok(!JSON.stringify(p).includes('a'.repeat(64)));
  assert.equal(h.sent[0].options.credentials,'omit');assert.equal(h.sent[0].options.redirect,'error');
});
test('messages require the extension identity and a supported sender origin',async()=>{
  const h=harness();await assert.rejects(h.call({type:'policy'},{id:'other',url:'https://chatgpt.com/',tab:{}}));await assert.rejects(h.call({type:'policy'},{...h.content,url:'https://example.test/'}));
});
test('concurrent tabs preserve metadata evidence and strip all raw content',async()=>{
  const h=harness();await h.call({type:'configure',token:'a'.repeat(64)},h.extension);
  await Promise.all(Array.from({length:40},()=>h.call(h.event())));
  assert.equal(h.values.queue.length,40);assert.ok(!JSON.stringify(h.values.queue).includes('must never leave'));
  await h.sync();assert.equal(h.values.queue.length,0);
  const events=h.sent.find(r=>r.url.endsWith('/events'));assert.equal(events.body.events.length,40);assert.ok(!JSON.stringify(events.body).includes('must never leave'));
});
test('rejected credentials and full queues make cached policies stale',async()=>{
  const h=harness();await h.call({type:'configure',token:'a'.repeat(64)},h.extension);h.status(401);await h.sync();assert.equal((await h.call({type:'policy'})).stale,true);
  h.status(200);await h.sync();await Promise.all(Array.from({length:100},()=>h.call(h.event())));assert.equal((await h.call({type:'policy'})).stale,true);
});
test('disconnect clears credentials, cached policies and queued evidence',async()=>{
  const h=harness();await h.call({type:'configure',token:'a'.repeat(64)},h.extension);await h.call(h.event());await h.call({type:'disconnect'},h.extension);assert.equal(Object.keys(h.values).length,0);assert.equal((await h.call({type:'policy'})).configured,false);
});
