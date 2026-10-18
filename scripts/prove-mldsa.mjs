#!/usr/bin/env node
// Runs the same application signing code inside workerd, optionally on an isolated
// Cloudflare Worker, then verifies the resulting JWS independently with OpenSSL.
import { createRequire } from 'node:module';
import { mkdtemp, writeFile, readFile, rm, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
const require = createRequire(resolve('services/auth-api/package.json'));
const { build } = require('esbuild');
const { Miniflare, convertV4MiniflareOptions } = require('miniflare');
const dir = await mkdtemp(join(tmpdir(),'basyrix-mldsa-proof-'));
let mf;
let uploaded=false;
const live=process.argv.includes('--live');
const account=process.env.CLOUDFLARE_ACCOUNT_ID;
const runId=process.env.GITHUB_RUN_ID;
if(live && (!account || !process.env.CLOUDFLARE_API_TOKEN || !/^\d+$/.test(runId??''))) throw new Error('live proof requires configured account, token and Actions run ID');
const name=`basyrix-pqc-proof-${runId}`;
const endpoint=`https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/${name}`;
async function cf(url,options={}) {
  const response=await fetch(url,{...options,headers:{authorization:`Bearer ${process.env.CLOUDFLARE_API_TOKEN}`,...options.headers}});
  const result=await response.json();
  if(!response.ok || result.success===false) throw new Error(`isolated Worker API failed (${response.status})`);
  return result.result;
}
try {
  const file=join(dir,'worker.mjs');
  await build({entryPoints:['scripts/canaries/mldsa.ts'],outfile:file,bundle:true,format:'esm',platform:'browser',target:'es2022',logLevel:'silent'});
  let result;
  let provenance;
  if(live) {
    // Guard against overwriting any pre-existing resource, including a previous attempt.
    const existing=await fetch(endpoint,{headers:{authorization:`Bearer ${process.env.CLOUDFLARE_API_TOKEN}`}});
    if(existing.status!==404) throw new Error('isolated Worker name unavailable; refusing overwrite');
    const form=new FormData();
    form.set('metadata',new Blob([JSON.stringify({main_module:'worker.mjs',compatibility_date:'2026-10-01',compatibility_flags:['webcrypto_modern_algorithms'],bindings:[],observability:{enabled:false}})],{type:'application/json'}));
    form.set('worker.mjs',new Blob([await readFile(file)],{type:'application/javascript+module'}),'worker.mjs');
    await cf(endpoint,{method:'PUT',body:form}); uploaded=true;
    const subdomain=await cf(`https://api.cloudflare.com/client/v4/accounts/${account}/workers/subdomain`);
    await cf(`${endpoint}/subdomain`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({enabled:true,previews_enabled:false})});
    const url=`https://${name}.${subdomain.subdomain}.workers.dev/proof`;
    let response;
    for(let attempt=0;attempt<8;attempt++) {
      response=await fetch(url);
      if(response.ok) break;
      if(attempt<7) await new Promise(r=>setTimeout(r,2500));
    }
    if(!response?.ok) throw new Error(`isolated runtime proof failed (${response?.status})`);
    result=await response.json();
    provenance={runtime:'Cloudflare deployed Worker',worker:name,workflowRun:runId,commit:process.env.GITHUB_SHA,productionBindings:false};
  } else {
    mf=new Miniflare(convertV4MiniflareOptions({modules:true,script:await readFile(file,'utf8'),compatibilityDate:'2026-10-01',compatibilityFlags:['webcrypto_modern_algorithms']}));
    const response=await mf.dispatchFetch('https://isolated.invalid/proof');
    if(!response.ok) throw new Error(`workerd proof failed (${response.status}): ${(await response.text()).slice(0,500)}`);
    result=await response.json();
    provenance={runtime:'local workerd',version:require('workerd/package.json').version,productionBindings:false};
  }
  if(!result.passed || result.algorithm!=='ML-DSA-87' || result.tests.nistVectors.length!==15) throw new Error('native conformance checks failed');
  const {interop,...report}=result;
  await writeFile(join(dir,'public.der'),Buffer.from(interop.publicSpki,'base64'));
  await writeFile(join(dir,'message'),Buffer.from(interop.input,'base64'));
  await writeFile(join(dir,'signature'),Buffer.from(interop.signature,'base64'));
  execFileSync('openssl',['pkeyutl','-verify','-pubin','-inkey',join(dir,'public.der'),'-keyform','DER','-rawin','-in',join(dir,'message'),'-sigfile',join(dir,'signature')],{stdio:'pipe'});
  // Verify that independent verification actually rejects a corrupted signature too.
  const signature=Buffer.from(interop.signature,'base64'); signature[0]^=1;
  await writeFile(join(dir,'signature'),signature);
  let rejected=false;
  try { execFileSync('openssl',['pkeyutl','-verify','-pubin','-inkey',join(dir,'public.der'),'-keyform','DER','-rawin','-in',join(dir,'message'),'-sigfile',join(dir,'signature')],{stdio:'pipe'}); } catch { rejected=true; }
  if(!rejected) throw new Error('independent verifier accepted corrupted signature');
  await mkdir('security-reports',{recursive:true});
  const evidence={...report,provenance,independentVerification:{implementation:execFileSync('openssl',['version'],{encoding:'utf8'}).trim(),validSignature:true,corruptSignatureRejected:true},limits:['Conformance and interoperability tests are not CAVP or CMVP validation.','Ephemeral canary keys do not establish production key provisioning or active production authentication.','Public TLS, provider APIs, storage, backups and release signatures are separate trust boundaries.']};
  await writeFile(`security-reports/mldsa-proof-${live?'live':'local'}.json`,JSON.stringify(evidence,null,2)+'\n');
  console.log(`ML-DSA-87: 15 NIST vectors, strict profile checks and independent OpenSSL verification passed (${provenance.runtime}).`);
} finally {
  await mf?.dispose();
  if(uploaded) await cf(endpoint,{method:'DELETE'});
  await rm(dir,{recursive:true,force:true});
}
