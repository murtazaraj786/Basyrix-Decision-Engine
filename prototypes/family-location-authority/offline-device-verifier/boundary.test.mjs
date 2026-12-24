// All keys are ephemeral software keys. The chain issuer below is NOT an Android root.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { inspectOfflineEvidence as check, possessionBytes } from './boundary.mjs';

const expected={challenge:randomBytes(32).toString('hex'),signerSha256:'ab'.repeat(32),
  issuedMs:1000,expiresMs:2000,minVersion:4};
const options={clock:()=>1500};
const py=`from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as s
from cryptography.hazmat.primitives.asymmetric import ec
from datetime import datetime, timedelta, timezone
import base64,json
def fixture(label, issuer, signer):
  key=ec.generate_private_key(ec.SECP256R1()); name=x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME,label)])
  now=datetime.now(timezone.utc)
  b=x509.CertificateBuilder().subject_name(name).issuer_name(issuer or name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=issuer is None,path_length=None),True)
  return key, b.sign(signer or key, hashes.SHA256())
root,rc=fixture("Offline test root",None,None); leaf,lc=fixture("Offline test leaf",rc.subject,root)
def enc(x):return base64.urlsafe_b64encode(x).decode().rstrip("=")
print(json.dumps([enc(x.public_bytes(s.Encoding.DER)) for x in (lc,rc)]+[enc(leaf.private_bytes(s.Encoding.DER,s.PrivateFormat.PKCS8,s.NoEncryption()))]))`;
const proc=spawnSync('python3',['-c',py],{encoding:'utf8'});
if(proc.status!==0)throw Error('Tests require python3 + cryptography');
const [leaf,root,testPkcs8]=JSON.parse(proc.stdout);
const key=createPrivateKey({key:Buffer.from(testPkcs8,'base64url'),type:'pkcs8',format:'der'});
const spki=createPublicKey(key).export({type:'spki',format:'der'});
const wire={v:1,chain:[leaf,root],signature:sign('sha256',possessionBytes(expected.challenge),key).toString('base64url')};
const claims=()=>({pathPolicy:'android-google-hardware-pinned',pathValid:true,allSerialsChecked:true,
  revocationStatus:'clear',statusFetchedMs:100,statusValidUntilMs:10000,challenge:Buffer.from(expected.challenge,'hex'),
  packages:[{name:'com.basyrix.spyshield.familytest',version:4}], signers:[expected.signerSha256],
  attestationSecurityLevel:'TEE',keyMintSecurityLevel:'STRONGBOX',bootState:'VERIFIED',deviceLocked:true,
  attestedSpki:spki, hardwareAuthorization:{origin:'GENERATED',purpose:['SIGN'],algorithm:'EC',curve:'P-256',
    digest:['SHA-256'],noAuthRequired:false,authTimeoutPresent:false,userAuthType:3,softwareConflictsAbsent:true}});
async function run({w=wire,e=expected,mutate=()=>{},o={}}={}) {
  const verdict=await check(typeof w==='string'?w:JSON.stringify(w),e,{...options, verifyChain:async()=>{
    const a=claims();mutate(a);return a;
  },...o});assert.equal(verdict.hardwareVerified,false);assert.equal(verdict.grantsLocation,false);return verdict.reason;
}
test('valid synthetic claims exercise real possession signature without granting anything',async()=>{
  assert.equal(await run(),'offline_checks_passed_no_authority');
});
for(const [label,mod] of Object.entries({
  missingRoot:a=>delete a.pathPolicy,wrongRoot:a=>a.pathPolicy='client-supplied',invalidPath:a=>a.pathValid=false,
  uncheckedSerial:a=>a.allSerialsChecked=false,revoked:a=>a.revocationStatus='revoked',suspended:a=>a.revocationStatus='suspended',
  staleStatus:a=>a.statusValidUntilMs=1400,futureStatus:a=>a.statusFetchedMs=1600,unboundedStatus:a=>a.statusValidUntilMs=86400200,
  missingStatusTime:a=>delete a.statusFetchedMs,wrongChallenge:a=>a.challenge=randomBytes(32),
  unexpectedPackage:a=>a.packages[0].name='other',sharedUid:a=>a.packages.push({name:'another',version:4}),
  oldVersion:a=>a.packages[0].version=3,extraSigner:a=>a.signers.push('aa'.repeat(32)),
  wrongSigner:a=>a.signers[0]='aa'.repeat(32),softwareAttestation:a=>a.attestationSecurityLevel='SW',softwareKey:a=>a.keyMintSecurityLevel='SW',
  unverifiedBoot:a=>a.bootState='UNVERIFIED',unlockedBoot:a=>a.deviceLocked=false,
  imported:a=>a.hardwareAuthorization.origin='IMPORTED',extraPurpose:a=>a.hardwareAuthorization.purpose.push('AGREE_KEY'),
  wrongCurve:a=>a.hardwareAuthorization.curve='P-384',extraDigest:a=>a.hardwareAuthorization.digest.push('NONE'),
  unguardedKey:a=>a.hardwareAuthorization.noAuthRequired=true,timedAuth:a=>a.hardwareAuthorization.authTimeoutPresent=true,
  unknownAuth:a=>a.hardwareAuthorization.userAuthType=0,missingAuth:a=>delete a.hardwareAuthorization.userAuthType,
  contradictoryTags:a=>a.hardwareAuthorization.softwareConflictsAbsent=false,
  otherSpki:a=>a.attestedSpki=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).publicKey.export({type:'spki',format:'der'}),
}))test(label,async()=>assert.notEqual(await run({mutate:mod}),'offline_checks_passed_no_authority'));
test('no installed verifier cannot inspect self-issued fixture',async()=>assert.equal(await run({o:{verifyChain:undefined}}),'chain_verifier_unavailable'));
test('verifier runtime failure is closed',async()=>assert.equal(await run({o:{verifyChain:async()=>{throw Error()}}}),'verification_failed'));
test('cannot submit verdict claims',async()=>assert.equal(await run({w:{...wire,hardwareVerified:true}}),'bad_evidence'));
test('invalid signature',async()=>assert.notEqual(await run({w:{...wire,signature:randomBytes(64).toString('base64url')}}),'offline_checks_passed_no_authority'));
test('signature for another context',async()=>assert.equal(await run({w:{...wire,signature:sign('sha256',Buffer.from(expected.challenge,'hex'),key).toString('base64url')}}),'invalid_possession'));
test('verifier must select the submitted leaf key (no subordinate suffix)',async()=>assert.equal(await run({w:{...wire,chain:[root,leaf]}}),'invalid_possession'));
test('bad DER and trailing bytes denied',async()=>{for(const der of [Buffer.from('not cert'),Buffer.concat([Buffer.from(leaf,'base64url'),Buffer.from([0])])]){
  assert.notEqual(await run({w:{...wire,chain:[der.toString('base64url'),root]}}),'offline_checks_passed_no_authority')}});
test('challenge not yet valid or expired, including deadline itself',async()=>{for(const t of [999,2000,3000])assert.equal(await run({o:{clock:()=>t}}),'invalid_or_expired_expectation')});
test('expiry while chain verifier runs',async()=>{const t=[1500,1900,2000];assert.equal(await run({o:{clock:()=>t.shift()}}),'invalid_or_expired_expectation')});
test('bounds before parsing',async()=>{for(const w of ['a'.repeat(49153),{...wire,chain:[leaf,leaf]},{...wire,chain:Array(9).fill(leaf)}, {...wire,signature:'A'.repeat(100)}]){
  assert.notEqual(await run({w}),'offline_checks_passed_no_authority')}});
test('missing hardware tags cannot silently default to per-use signed',async()=>assert.notEqual(await run({mutate:a=>delete a.hardwareAuthorization.authTimeoutPresent}),'offline_checks_passed_no_authority'));
