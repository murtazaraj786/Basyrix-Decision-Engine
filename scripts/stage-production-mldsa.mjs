#!/usr/bin/env node
// Explicitly dispatched production key staging. Does not activate the profile,
// overwrite existing ML-DSA keys, read secret values or touch JWT/storage secrets.
import { createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { discoverAuthWorkers } from './cloudflare-auth-audit.mjs';
import { EXPECTED_AUTH_WORKERS } from './rotate-mldsa.mjs';
export async function stageProductionKeys({ workers, request, generate, record, mask }) {
  const names = workers.map(w => w.name).sort();
  if (names.join() !== [...EXPECTED_AUTH_WORKERS].sort().join()) throw new Error('unexpected auth-consumer inventory; EXPECTED_AUTH_WORKERS in scripts/rotate-mldsa.mjs is the one list to keep current');
  const report={schemaVersion:1,observedAt:new Date().toISOString(),profile:'ML-DSA-87',activated:false,issuerPrivateInstalled:false,workers:[]};
  for(const worker of workers) {
    const settings=await request(`/workers/scripts/${worker.name}/settings`);
    const bindings=settings.settings?.bindings ?? settings.bindings ?? [];
    if(bindings.some(b=>['MLDSA_PRIVATE_KEY','MLDSA_PUBLIC_KEY','MLDSA_KEY_ID','AUTH_TOKEN_PROFILE'].includes(b.name))) throw new Error(`existing ML-DSA configuration on ${worker.name}; refusing key overwrite`);
    if(!bindings.some(b=>b.name==='AUTH_DB' && b.type==='d1')) throw new Error(`missing auth DB on ${worker.name}`);
    report.workers.push({name:worker.name,publicInstalled:false,keyIdInstalled:false});
  }
  const pair=await generate();
  report.keyId=createHash('sha256').update(Buffer.from(pair.publicKey,'base64')).digest('hex');
  report.publicSpki=pair.publicKey; // public verification material, deliberately recoverable
  await mask(pair.privateKey);
  await record(report);
  await request('/workers/scripts/auth-api/secrets',{method:'PUT',body:{name:'MLDSA_PRIVATE_KEY',type:'secret_text',text:pair.privateKey}});
  report.issuerPrivateInstalled=true;
  await record(report);
  for(const worker of report.workers) {
    await request(`/workers/scripts/${worker.name}/secrets`,{method:'PUT',body:{name:'MLDSA_PUBLIC_KEY',type:'secret_text',text:pair.publicKey}});
    worker.publicInstalled=true;
    await record(report);
    await request(`/workers/scripts/${worker.name}/secrets`,{method:'PUT',body:{name:'MLDSA_KEY_ID',type:'secret_text',text:report.keyId}});
    worker.keyIdInstalled=true;
    await record(report);
  }
  return report;
}
async function main() {
  const account=process.env.CLOUDFLARE_ACCOUNT_ID,token=process.env.CLOUDFLARE_API_TOKEN;
  if(!account || !token || process.env.PRODUCTION_MLDSA_STAGE!=='true') throw new Error('explicit production staging context required');
  await mkdir('security-reports',{recursive:true});
  const record=report=>writeFile('security-reports/production-mldsa-key-stage.json',JSON.stringify(report,null,2)+'\n');
  const result=await stageProductionKeys({workers:discoverAuthWorkers(),record,mask:async value=>{process.stdout.write(`::add-mask::${value}\n`);},generate:async()=>{
    const pair=await crypto.subtle.generateKey('ML-DSA-87',true,['sign','verify']);
    const input=new TextEncoder().encode('Basyrix production issuer pairwise consistency test v1');
    if(!await crypto.subtle.verify('ML-DSA-87',pair.publicKey,await crypto.subtle.sign('ML-DSA-87',pair.privateKey,input),input)) throw new Error('pairwise consistency test failed');
    return {privateKey:Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64'),publicKey:Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64')};
  },request:async(path,options={})=>{
    const response=await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}${path}`,{method:options.method??'GET',signal:AbortSignal.timeout(20000),headers:{authorization:`Bearer ${token}`,'content-type':'application/json'},body:options.body?JSON.stringify(options.body):undefined});
    const result=await response.json();
    if(!response.ok || result.success!==true) throw new Error(`key staging API failed (${response.status}); no raw response logged`);
    return result.result;
  }});
  console.log(`Staged ML-DSA-87 issuer key and public verification keys on ${result.workers.length} Workers; profile remains inactive. Public key ID: ${result.keyId}`);
}
if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) main().catch(()=>{console.error('Production key staging did not complete. Inspect the public-only checkpoint artifact; do not regenerate or overwrite an installed issuer key.');process.exitCode=1;});
