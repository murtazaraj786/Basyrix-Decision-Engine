import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createDecipheriv,createHmac,generateKeyPairSync,verify} from 'node:crypto';
// Exercise the exact Web Crypto shim shipped in WASM, without exporting test-only Rust crypto.
const source=readFileSync(new URL('../../rust/secops-data/src/hub/platform.rs',import.meta.url),'utf8').split('inline_js = r#"')[1].split('"#)]')[0];
const adapter=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
const key='a1'.repeat(32), previous='b2'.repeat(32),aad=['tenant-a','owner-a','connection-a','1'].join('\0');
test('credential envelopes authenticate scope, resist modification, and support previous-key reads',async()=>{
 const first=JSON.parse(await adapter.hubProtect('seal',key,'',aad,'customer-secret'));
 const second=JSON.parse(await adapter.hubProtect('seal',key,'',aad,'customer-secret'));
 assert.notEqual(first.iv,second.iv);
 // Independent OpenSSL-backed primitive verifies nonce/tag/AAD layout.
 const combined=Buffer.from(first.cipher,'base64');const decipher=createDecipheriv('aes-256-gcm',Buffer.from(key,'hex'),Buffer.from(first.iv,'base64'));
 decipher.setAAD(Buffer.from(aad));decipher.setAuthTag(combined.subarray(-16));
 assert.equal(Buffer.concat([decipher.update(combined.subarray(0,-16)),decipher.final()]).toString(),'customer-secret');
 assert.equal(await adapter.hubProtect('open',previous,key,aad,JSON.stringify(first)),'customer-secret');
 await assert.rejects(()=>adapter.hubProtect('open',key,'','other-tenant',JSON.stringify(first)),/authenticated/);
 combined[0]^=1;first.cipher=combined.toString('base64');
 await assert.rejects(()=>adapter.hubProtect('open',key,'',aad,JSON.stringify(first)),/authenticated/);
 await assert.rejects(()=>adapter.hubProtect('seal','bad','',aad,'secret'),/configured/);
});
test('GCP assertions have short lifetime, fixed audience and independently verifiable signatures',async()=>{
 const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});const now=1794916800000;
 const jwt=JSON.parse(await adapter.hubOperation('gcp',JSON.stringify({key:privateKey.export({type:'pkcs8',format:'pem'}),email:'collector@example.iam.gserviceaccount.com',now_ms:now})));
 const [h,p,s]=jwt.split('.');const claims=JSON.parse(Buffer.from(p,'base64url'));
 assert.equal(claims.aud,'https://oauth2.googleapis.com/token');assert.equal(claims.exp-claims.iat,300);assert.equal(claims.scope,'https://www.googleapis.com/auth/logging.read');
 assert.ok(verify('RSA-SHA256',Buffer.from(h+'.'+p),publicKey,Buffer.from(s,'base64url')));
});
test('Mimecast uses the vendor legacy MAC format without including credentials in URLs',async()=>{
 const input={application_id:'app-id',request_id:'request-id',now_ms:1794916800000,path:'/api/audit/get-siem-logs',secrets:{secret_key:Buffer.from('test-key').toString('base64'),access_key:'access',application_key:'application'}};
 const headers=Object.fromEntries(JSON.parse(await adapter.hubOperation('mimecast',JSON.stringify(input))));
 const expected=createHmac('sha1','test-key').update(`${headers['x-mc-date']}:request-id:${input.path}:application`).digest('base64');
 assert.equal(headers.authorization,'MC access:'+expected);assert.equal(headers['x-mc-app-id'],'app-id');
});
test('provider fetch rejects unbounded responses and keeps redirect credentials at the original host',async()=>{
 const saved=globalThis.fetch;let options;
 try {globalThis.fetch=async(u,o)=>{options=o;return new Response('x'.repeat(2097153))};await assert.rejects(()=>adapter.hubRequest(JSON.stringify({method:'GET',url:'https://provider.invalid/',headers:{authorization:'secret'}})),/2 MiB/);assert.equal(options.redirect,'manual');}
 finally{globalThis.fetch=saved;}
});
