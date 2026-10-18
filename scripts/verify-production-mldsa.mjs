#!/usr/bin/env node
// Real nonprivileged disposable account; only its own signed session is read.
// No production private/signing/storage secret is read or exported.
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { createHash, createPublicKey, verify, randomBytes } from 'node:crypto';
import { mkdtemp, rm, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
const require=createRequire(resolve('services/auth-api/package.json'));
const {build}=require('esbuild');
const dir=await mkdtemp(join(tmpdir(),'basyrix-prod-smoke-'));
const report={schemaVersion:1,observedAt:new Date().toISOString(),commit:process.env.GITHUB_SHA,profile:'ML-DSA-87',checks:{},consumers:[],cleanedUp:false};
const base='https://spyshield.basyrix.com';
// Browser Integrity Check rejects generic Node/urllib identifiers. Identify this
// authorized release client explicitly; retain all edge and TLS protections.
const releaseFetch=(url,options={})=>fetch(url,{...options,headers:{'user-agent':'Basyrix-Release-Verification/1.0 (+https://basyrix.com)',...options.headers}});

let cleanupCookie,password,created=false;
const mask=value=>{if(process.env.GITHUB_ACTIONS==='true')process.stdout.write(`::add-mask::${value}\n`);};
async function api(path,body,cookie) {
 const response=await releaseFetch(base+'/auth'+path,{method:body===undefined?'GET':'POST',headers:{'content-type':'application/json',...(cookie?{cookie}:{})},body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.timeout(30000),redirect:'error'});
 return {response,data:await response.json().catch(()=>({}))};
}
function cookieFrom(response) {
 const value=response.headers.get('set-cookie')?.split(';')[0];
 if(!value || !/^session=bxps_[a-f0-9-]+\.[a-f0-9]{64}$/.test(value)) throw new Error('production did not issue an opaque ML-DSA session cookie');
 mask(value);return value;
}
function check(name,value) {report.checks[name]=!!value;if(!value)throw new Error(`production check failed: ${name}`);}
async function cf(path,body) {
 const account=process.env.CLOUDFLARE_ACCOUNT_ID,token=process.env.CLOUDFLARE_API_TOKEN;
 if(!account || !token) throw new Error('configured production audit access required');
 const response=await releaseFetch(`https://api.cloudflare.com/client/v4/accounts/${account}${path}`,{method:body?'POST':'GET',headers:{authorization:`Bearer ${token}`,'content-type':'application/json'},body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(20000)});
 const data=await response.json();
 if(!response.ok || data.success!==true) throw new Error(`production evidence API failed (${response.status})`);
 return data.result;
}
try {
 await build({entryPoints:['services/shared/auth/crypto.ts'],outfile:join(dir,'crypto.mjs'),bundle:true,format:'esm',platform:'node',target:'node26',logLevel:'silent'});
 const {totpCode}=await import(pathToFileURL(join(dir,'crypto.mjs')).href);
 password=randomBytes(32).toString('base64url');mask(password);
 const email=`pqc-release-${process.env.GITHUB_RUN_ID??Date.now()}-${randomBytes(4).toString('hex')}@release-test.invalid`;
 const signup=await api('/signup/spyshield',{email,password});
 report.signupHttpStatus=signup.response.status;
 check('disposableNonprivilegedSignup',signup.response.status===200);
 created=true;cleanupCookie=signup.response.headers.get('set-cookie')?.split(';')[0];
 report.disposableAccountEmail=email;
 cookieFrom(signup.response);
 const me=await api('/me',undefined,cleanupCookie);
 check('issuerSessionAccepted',me.response.status===200 && me.data.kind==='session' && me.data.roles?.length===1 && me.data.roles[0]==='spyshield');
 const enroll=await api('/mfa/enroll',{},cleanupCookie);
 check('mfaEnrollment',enroll.response.status===200 && typeof enroll.data.secret==='string');
 mask(enroll.data.secret);
 const confirmation=await api('/mfa/confirm',{code:await totpCode(enroll.data.secret,Date.now()/1000-30)},cleanupCookie);
 check('mfaConfirmation',confirmation.response.status===200);
 const recovery=confirmation.data.recovery_codes;
 check('recoveryCodes256Bits',Array.isArray(recovery) && recovery.length===10 && recovery.every(c=>/^[0-9a-f]{8}(?:-[0-9a-f]{8}){7}$/.test(c)));
 recovery.forEach(mask);
 const challenge=await api('/login',{email,password});mask(challenge.data.mfa_token??'');
 check('passwordRequiresMfa',challenge.response.status===200 && challenge.data.mfa_required===true && !challenge.response.headers.get('set-cookie'));
 const code=await totpCode(enroll.data.secret);
 const login=await api('/login/mfa',{mfa_token:challenge.data.mfa_token,code});
 check('passwordAndTotpLogin',login.response.status===200);
 let cookie=cookieFrom(login.response);
 const stage=JSON.parse(await (await import('node:fs/promises')).readFile(process.env.MLDSA_STAGE_REPORT,'utf8'));
 const sid=cookie.slice('session=bxps_'.length).split('.')[0];
 const expectedHash=createHash('sha256').update(cookie.slice(8)).digest('hex');
 if(process.argv.includes('--public-client')) {
  const ref=process.env.PRODUCTION_PROOF_REF;
  if(!ref || !/^[A-Za-z0-9_/-]+$/.test(ref)) throw new Error('production proof source ref required');
  const started=Date.now();
  execFileSync('gh',['workflow','run','security.yml','--ref',ref,'-f','production_signature_probe=true','-f','mldsa_stage_run=39164470892','-f',`smoke_session_id=${sid}`,'-f',`smoke_subject=${me.data.subject}`,'-f',`smoke_handle_hash=${expectedHash}`],{stdio:'pipe'});
  let runId;
  for(let attempt=0;attempt<24;attempt++) {
   const runs=JSON.parse(execFileSync('gh',['run','list','--workflow','security.yml','--branch',ref,'--event','workflow_dispatch','--limit','1','--json','databaseId,createdAt'],{encoding:'utf8'}));
   if(runs[0] && Date.parse(runs[0].createdAt)>=started-1000){runId=runs[0].databaseId;break;}
   await new Promise(r=>setTimeout(r,5000));
  }
  if(!runId)throw new Error('signature proof workflow did not start');
  let verified=false;
  for(let attempt=0;attempt<60;attempt++) {
   const data=JSON.parse(execFileSync('gh',['api',`repos/murtazaraj786/Basyrix-Decision-Engine/actions/runs/${runId}/jobs`],{encoding:'utf8'}));
   const job=data.jobs.find(j=>j.name==='Verify a disposable production session signature');
   if(job?.status==='completed'){if(job.conclusion!=='success')throw new Error(`production signature proof job failed; run ${runId}`);verified=true;break;}
   await new Promise(r=>setTimeout(r,5000));
  }
  check('productionSignatureIndependentlyVerified',verified);
  check('opaqueHandleBoundToSignature',verified);
  report.signatureProofRun=runId;
 } else {
 const settings=await cf('/workers/scripts/auth-api/settings');
 const bindings=settings.settings?.bindings??settings.bindings;
 check('issuerStrictProfileConfigured',bindings.some(b=>b.name==='AUTH_TOKEN_PROFILE' && b.type==='plain_text' && b.text==='ML-DSA-87'));
 const db=bindings.find(b=>b.name==='AUTH_DB' && b.type==='d1');
 const rows=await cf(`/d1/database/${db.id}/query`,{sql:'SELECT signed_token FROM sessions WHERE id = ?',params:[sid]});
 const token=rows[0]?.results?.[0]?.signed_token;
 check('signedSessionRecordPresent',typeof token==='string');
 // The public key is loaded from the public-only staging artifact, never a secret GET.
 const [header,payload,signature]=token.split('.');
 const h=JSON.parse(Buffer.from(header,'base64url')),p=JSON.parse(Buffer.from(payload,'base64url'));
 const pub=createPublicKey({key:Buffer.from(stage.publicSpki,'base64'),format:'der',type:'spki'});
 check('productionSignatureIndependentlyVerified',h.alg==='ML-DSA-87' && h.kid===stage.keyId && Buffer.from(signature,'base64url').length===4627 && verify(null,Buffer.from(`${header}.${payload}`),pub,Buffer.from(signature,'base64url')));
 check('opaqueHandleBoundToSignature',p.sid===sid && p.handle_hash===createHash('sha256').update(cookie.slice(8)).digest('hex') && p.sub===me.data.subject);
 report.keyId=stage.keyId;
 }
 report.keyId=stage.keyId;
 for(const [worker,url,expected] of [
  ['auth-api',base+'/auth/me',200],['spyshield-api',base+'/spyshield/me',200],
  ['secops-api','https://auto.basyrix.com/workflows',403],['automations-api','https://auto.basyrix.com/automations',403],
  ['council-api','https://council.basyrix.com/workspaces/main',403],['mail-api','https://mail.basyrix.com/mail/mailboxes',403],
  ['operate-api','https://operate.basyrix.com/operate/overview',403],['secops-portal','https://secops.basyrix.com/dashboard/summary',403],
 ]) {
  const response=await releaseFetch(url,{headers:{cookie},signal:AbortSignal.timeout(30000),redirect:'error'});
  const body=await response.json().catch(()=>({}));
  const passed=response.status===expected && (expected!==403 || body.detail==='your account does not have access to this');
  report.consumers.push({worker,httpStatus:response.status,expected,passed});
  check(`consumer:${worker}`,passed);
 }
 const changed=cookie.slice(0,-1)+(cookie.endsWith('0')?'1':'0');
 check('tamperedCookieRejected',(await api('/me',undefined,changed)).response.status===401);
 const replay=await api('/login',{email,password});mask(replay.data.mfa_token??'');
 check('totpReplayRejected',(await api('/login/mfa',{mfa_token:replay.data.mfa_token,code})).response.status===401);
 const recovered=await api('/login/mfa',{mfa_token:replay.data.mfa_token,code:recovery[0]});
 check('recoveryLogin',recovered.response.status===200);
 const recoveryCookie=cookieFrom(recovered.response);
 const second=await api('/login',{email,password});mask(second.data.mfa_token??'');
 check('recoveryReplayRejected',(await api('/login/mfa',{mfa_token:second.data.mfa_token,code:recovery[0]})).response.status===401);
 check('logoutSucceeded',(await api('/logout',{},recoveryCookie)).response.status===200);
 check('logoutRevokedSession',(await api('/me',undefined,recoveryCookie)).response.status===401);
 const retired=await releaseFetch(base+'/auth/access-login',{redirect:'manual'});
 check('accessRouteRemoved',retired.status===404);
 const page=await releaseFetch(base+'/login.html');
 check('accessLoginLinkRemoved',page.ok && !(await page.text()).includes('access-login'));
 const securePage=await releaseFetch('https://mail.basyrix.com/secure.html?release='+process.env.GITHUB_SHA);
 check('recipientAcceptsLongPasscodes',securePage.ok && (await securePage.text()).includes('input.maxLength = 71'));
 report.passed=true;
} finally {
 if(created && cleanupCookie) {
  const cleanup=await api('/account/delete',{password},cleanupCookie);
  report.cleanedUp=cleanup.response.status===200 && cleanup.data.deleted===true;
  if(!report.cleanedUp) {report.passed=false;console.error(`Disposable account cleanup failed (${cleanup.response.status}); no account credentials logged.`);}
 }
 await mkdir('security-reports',{recursive:true});
 await writeFile('security-reports/production-mldsa-verification.json',JSON.stringify(report,null,2)+'\n');
 await rm(dir,{recursive:true,force:true});
}
if(!report.passed || !report.cleanedUp) throw new Error('production verification incomplete; see metadata-only report');
console.log(`Production ML-DSA-87 verified across ${report.consumers.length} auth consumers; MFA/recovery/revocation checks passed and disposable account deleted.`);
