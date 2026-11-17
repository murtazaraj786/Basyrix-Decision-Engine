#!/usr/bin/env node
// Real workerd + D1 + public ML-DSA verifier + a local service-bound portal contract.
// All identities, keys and data are ephemeral fixtures; nothing connects to production.
import assert from 'node:assert/strict';
import {request as httpRequest} from 'node:http';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {deriveConfig} from '../lib/config.mjs';
import {withBindings} from '../lib/d1.mjs';
import {loadSharedAuth} from '../lib/auth-bundle.mjs';
import {startServer} from '../lib/server.mjs';
import {rawRequest} from '../lib/http.mjs';

const root=resolve(fileURLToPath(new URL('../../../',import.meta.url)));
const work=mkdtempSync(join(tmpdir(),'basyrix-siem-'));
const config=join(work,'data.toml'),portal=join(work,'portal.toml'),persist=join(work,'state');
const pair=await crypto.subtle.generateKey('ML-DSA-87',true,['sign','verify']);
const key={algorithm:'ML-DSA-87',kid:'siem-contract',publicKey:Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64'),privateKey:Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64')};
deriveConfig(join(root,'rust/secops-data/wrangler.toml'),config,{main:join(root,'rust/secops-data/build/index.js'),vars:{AUTH_TOKEN_PROFILE:'ML-DSA-87',MLDSA_PUBLIC_KEY:key.publicKey,MLDSA_KEY_ID:key.kid,SECOPS_INGEST_KEY:'ephemeral-contract-ingest'},databaseIds:{SOC_MONITOR_DB:'secops-contract',AUTH_DB:'auth-secops-contract'}});
const stub=join(work,'portal.mjs');
writeFileSync(stub,[
 'export default {async fetch(request){',
 'if(request.headers.get("x-api-key")!=="ephemeral-contract-ingest")return new Response("bad key",{status:401});',
 'const e=await request.json();',
 'if(!e.event_id.startsWith("siem-")||e.tenant_id!==e.customer_id||!e.timestamp.endsWith("Z")||!e.linked_records.siem_event_id)return new Response("invalid contract",{status:400});',
 'return Response.json({accepted:true,situation_id:"local-situation"});',
 '}};'
].join('\n'));
writeFileSync(portal,'name="secops-portal"\nmain='+JSON.stringify(stub)+'\ncompatibility_date="2025-04-01"\n');
async function oversizedOpenStream(base,headers){
 return new Promise((resolve,reject)=>{
   const url=new URL(base);
   const request=httpRequest({hostname:url.hostname,port:url.port,method:'POST',path:'/siem/v1/ingest/generic',
     headers:{...headers,'content-type':'application/json','transfer-encoding':'chunked',connection:'close'}},response=>{
     response.resume();
     response.on('end',()=>{request.destroy();resolve(response.statusCode);});
   });
   request.on('error',reject);
   request.setTimeout(5000,()=>request.destroy(new Error('Oversized stream was not rejected before EOF')));
   // Leave the request open. The server must reject before the sender finishes the body.
   request.write(Buffer.alloc(1_048_577,120));
 });
}
let server;
let checks=0;
function equal(actual,expected,label){assert.deepEqual(actual,expected,label);checks++;}
try {
 const auth=await loadSharedAuth(root,work);
 const fx=await withBindings(config,persist,async env=>{
   const result={};
   for(const label of ['a','b']){
     const tenant=await auth.createTenant(env.AUTH_DB,'Contract '+label);
     const user=await auth.createUser(env.AUTH_DB,{tenant_id:tenant.id,email:label+'@siem.invalid',password_hash:'fixture-only',roles:['enterprise_customer']});
     const token=auth.generateApiKey();
     await auth.createApiKey(env.AUTH_DB,{tenant_id:tenant.id,key_hash:await auth.hashApiKey(token),label,roles:user.roles,created_by_user_id:user.id});
     result[label]={'x-api-key':token};
     if(label==='a'){
       const session=await auth.createSession(env.AUTH_DB,{user_id:user.id,tenant_id:tenant.id,roles:user.roles,ttlSeconds:3600});
       const cookie=await auth.signSessionCookie(env.AUTH_DB,{sub:user.id,tenant_id:tenant.id,roles:user.roles,sid:session.id,exp:Math.floor(Date.now()/1000)+3600},key);
       result.session={cookie:'session='+encodeURIComponent(cookie)};
     }
   }
   return result;
 });
 server=await startServer({configPath:config,additionalConfigs:[portal],persistDir:persist,logPath:join(work,'server.log'),cwd:root,healthPath:'/siem/v1/health'});
 async function call(method,path,headers={},data){
   const r=await rawRequest(server.base,method,'/siem/v1'+path,{headers:{...headers,...(data?{'content-type':'application/json'}:{})},body:data?JSON.stringify(data):undefined});
   let body;try{body=JSON.parse(r.text);}catch{body={detail:r.text};}
   return {status:r.status,body};
 }
 equal((await call('GET','/sources')).status,401,'anonymous sources');
 equal((await call('POST','/ingest/generic',{'x-api-key':'invalid'},{events:[{id:'bad'}]})).status,401,'invalid key');
 equal((await call('POST','/ingest/generic',{...fx.session,origin:'https://foreign.invalid'},{events:[{id:'bad'}]})).status,403,'cross-origin session import');
 equal((await call('GET','/schema',fx.session)).status,200,'real ML-DSA session verification');
 equal(await oversizedOpenStream(server.base,fx.a),413,'streamed body rejected before EOF');
 const batch={events:[{id:'fixture-log',Computer:'workstation',Severity:'high',Title:'Fixture signal',message:'untrusted <script> content',alert:true,password:'do-not-store',tenant_id:'foreign'}]};
 equal((await call('POST','/ingest/generic',fx.a,batch)).status,202,'authenticated ingest');
 equal((await call('POST','/ingest/generic',fx.a,batch)).status,202,'idempotent retry');
 const q={query:'SecurityEvent | where Computer == "workstation" | take 10'};
 const a=await call('POST','/query',fx.a,q);
 equal(a.status,200,'query status');equal(a.body.rows.length,1,'deduped evidence');
 assert(!a.body.rows[0].RawData.includes('do-not-store'));checks++;
 equal((await call('POST','/query',fx.b,q)).body.rows.length,0,'cross-tenant isolation');
 equal((await call('POST','/query',fx.a,{query:'Logs | where tenant_id == "foreign"'})).status,400,'arbitrary field rejected');
 const saved=await call('POST','/saved',fx.a,{name:'Shared hunt',query:'Logs | take 10'});
 equal(saved.status,201,'save');
 equal((await call('DELETE','/saved/'+saved.body.id,fx.b)).status,404,'cross-tenant saved delete');
 equal((await call('POST','/promote',fx.b,{event_id:a.body.rows[0].EventId})).status,404,'cross-tenant promotion');
 let sources;
 for(let i=0;i<40;i++){
   sources=await call('GET','/sources',fx.a);
   if(sources.body.sources[0]?.pending_alerts===0)break;
   await new Promise(r=>setTimeout(r,200));
 }
 equal(sources.body.sources[0].pending_alerts,0,'actual service-bound alert delivery');
 equal((await call('GET','/audit',fx.a)).status,200,'audit available');
 console.log(checks+' SecOps workerd contracts passed (D1, real session verification, alert service binding).');
} catch(error) {
 if(server)await server.stop();server=null;
 try{console.error(readFileSync(join(work,'server.log'),'utf8').split('\n').filter(l=>/error|Error|warning/i.test(l)).slice(-20).join('\n'));}catch{}
 throw error;
} finally {
 if(server)await server.stop();
 rmSync(work,{recursive:true,force:true,maxRetries:5,retryDelay:300});
}
