import { test } from 'node:test';
import assert from 'node:assert/strict';
import { stageProductionKeys } from '../stage-production-mldsa.mjs';
import { EXPECTED_AUTH_WORKERS } from '../rotate-mldsa.mjs';
const workers=EXPECTED_AUTH_WORKERS.map(name=>({name}));
test('stages the private key only on the issuer, without activation or storage-key mutation',async()=>{
 const calls=[],records=[];
 const result=await stageProductionKeys({workers,mask:async()=>{},record:async r=>records.push(JSON.stringify(r)),generate:async()=>({privateKey:'PRIVATE-TEST-KEY',publicKey:Buffer.from('public-test-key').toString('base64')}),request:async(path,options)=>{
  if(!options) return {bindings:[{name:'AUTH_DB',type:'d1'},{name:'JWT_SIGNING_SECRET',type:'secret_text'}]};
  calls.push({path,...options}); return {};
 }});
 assert.equal(calls.length,1+2*workers.length,'one private key, then a public key and a key id per Worker');
 assert.deepEqual(calls.filter(c=>c.body.name==='MLDSA_PRIVATE_KEY').map(c=>c.path),['/workers/scripts/auth-api/secrets']);
 assert.ok(calls.every(c=>!['AUTH_TOKEN_PROFILE','JWT_SIGNING_SECRET'].includes(c.body.name)));
 assert.ok(records.every(r=>!r.includes('PRIVATE-TEST-KEY')));
 assert.ok(result.workers.every(w=>w.publicInstalled && w.keyIdInstalled));
 assert.equal(result.activated,false);
});
test('refuses existing keys before generating or mutating anything',async()=>{
 let generated=false,mutated=false;
 await assert.rejects(stageProductionKeys({workers,mask:async()=>{},record:async()=>{},generate:async()=>{generated=true;},request:async(path,options)=>{if(options) mutated=true;return {bindings:[{name:'AUTH_DB',type:'d1'},{name:'MLDSA_PRIVATE_KEY',type:'secret_text'}]};}}),/refusing key overwrite/);
 assert.equal(generated,false);assert.equal(mutated,false);
});
