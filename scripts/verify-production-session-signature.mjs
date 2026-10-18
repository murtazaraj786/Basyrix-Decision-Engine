#!/usr/bin/env node
// Read and verify only a disposable release-test account's exact session.
// Outputs metadata only; never returns the session envelope or any private key.
import {readFile,mkdir,writeFile} from 'node:fs/promises';
import {createPublicKey,verify} from 'node:crypto';
const {CLOUDFLARE_ACCOUNT_ID:account,CLOUDFLARE_API_TOKEN:token,SMOKE_SESSION_ID:sid,SMOKE_SUBJECT:subject,SMOKE_HANDLE_HASH:hash,MLDSA_STAGE_REPORT:file}=process.env;
if(!account || !token || !/^[a-f0-9-]{36}$/.test(sid??'') || !/^[a-f0-9-]{36}$/.test(subject??'') || !/^[a-f0-9]{64}$/.test(hash??'')) throw new Error('invalid scoped production signature request');
async function cf(path,body) {
 const r=await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}${path}`,{method:body?'POST':'GET',headers:{authorization:`Bearer ${token}`,'content-type':'application/json'},body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(20000)});
 const result=await r.json();
 if(!r.ok || result.success!==true)throw new Error(`production signature metadata API failed (${r.status})`);
 return result.result;
}
const settings=await cf('/workers/scripts/auth-api/settings');
const bindings=settings.settings?.bindings??settings.bindings;
if(!bindings.some(b=>b.name==='AUTH_TOKEN_PROFILE' && b.type==='plain_text' && b.text==='ML-DSA-87')) throw new Error('strict profile not configured');
const db=bindings.find(b=>b.name==='AUTH_DB' && b.type==='d1');
const rows=await cf(`/d1/database/${db.id}/query`,{sql:"SELECT s.signed_token FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND u.id = ? AND u.email LIKE 'pqc-release-%@release-test.invalid'",params:[sid,subject]});
const value=rows[0]?.results?.[0]?.signed_token;
if(typeof value!=='string') throw new Error('disposable scoped signed session not found');
const stage=JSON.parse(await readFile(file,'utf8'));
const [header,payload,signature]=value.split('.');
const h=JSON.parse(Buffer.from(header,'base64url')),p=JSON.parse(Buffer.from(payload,'base64url'));
const pub=createPublicKey({key:Buffer.from(stage.publicSpki,'base64'),format:'der',type:'spki'});
if(h.alg!=='ML-DSA-87' || h.kid!==stage.keyId || Buffer.from(signature,'base64url').length!==4627 || p.sid!==sid || p.sub!==subject || p.handle_hash!==hash || !verify(null,Buffer.from(`${header}.${payload}`),pub,Buffer.from(signature,'base64url'))) throw new Error('production signature verification failed');
await mkdir('security-reports',{recursive:true});
await writeFile('security-reports/production-session-signature.json',JSON.stringify({observedAt:new Date().toISOString(),profile:'ML-DSA-87',securityCategory:5,signatureBytes:4627,keyId:stage.keyId,independentlyVerified:true,handleBindingVerified:true,disposableIdentityOnly:true,implementation:`Node.js ${process.version} / OpenSSL ${process.versions.openssl}`,passed:true},null,2)+'\n');
console.log('Scoped production ML-DSA-87 session signature and handle binding independently verified. No session contents exported.');
