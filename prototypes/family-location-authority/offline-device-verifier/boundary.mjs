// Offline server-side contract rehearsal only. Never import into a Worker or an app.
import { createPublicKey, verify, X509Certificate } from 'node:crypto';

const packageName = 'com.basyrix.spyshield.familytest';
const challengeHex = /^[0-9a-f]{64}$/;
const noAuthority = (reason) => Object.freeze({ reason, hardwareVerified:false, grantsLocation:false });
const validHex = x => typeof x === 'string' && challengeHex.test(x);
const int = Number.isSafeInteger;
const exactObject = (o, keys) => o !== null && typeof o === 'object' && !Array.isArray(o) &&
  Object.keys(o).sort().join(',') === [...keys].sort().join(',');
const one = (xs, value) => Array.isArray(xs) && xs.length === 1 && xs[0] === value;
const hardware = x => x === 'TEE' || x === 'STRONGBOX';
const same = (a,b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.equals(b);
function decode(x,max) {
  if(typeof x!=='string'||x.length===0||x.length>Math.ceil(max*4/3)||!/^[a-zA-Z0-9_-]+$/.test(x))throw Error();
  const bytes=Buffer.from(x,'base64url');
  if(!bytes.length||bytes.length>max||bytes.toString('base64url')!==x)throw Error();
  return bytes;
}
export function possessionBytes(expectedChallenge) {
  if (!validHex(expectedChallenge)) throw TypeError('expected 32-byte server challenge');
  return Buffer.concat([Buffer.from('Basyrix/Family/offline-device-proof/v1\0','ascii'),Buffer.from(expectedChallenge,'hex')]);
}

/**
 * expected = trusted server DB + clock-independent configuration, NOT request fields.
 * verifyChain = future server-side adapter; implement with Google's Android verifier, not JSON from a client.
 * check possession using ONLY the SPKI selected by the trusted verifier (never an extra leaf or caller key).
 * This rehearsal cannot produce a #125 verdict, consent grant, location update, or hardware assurance.
 */
export async function inspectOfflineEvidence(wire, expected, { verifyChain, clock=Date.now }={}) {
  try {
    const fresh = () => { const now=clock(); return int(now) && int(expected.issuedMs) && int(expected.expiresMs) &&
      expected.issuedMs>=0 && now>=expected.issuedMs && now<expected.expiresMs &&
      expected.expiresMs-expected.issuedMs<=60_000; };
    if (!validHex(expected.challenge)||!validHex(expected.signerSha256)||!int(expected.minVersion)||
        expected.minVersion<1||!fresh()) return noAuthority('invalid_or_expired_expectation');
    if (typeof wire!=='string'||wire.length>49152||Buffer.byteLength(wire)>49152) return noAuthority('bad_evidence');
    const e=JSON.parse(wire);
    if (!exactObject(e,['v','chain','signature'])||e.v!==1||!Array.isArray(e.chain)||
        e.chain.length<2||e.chain.length>8||new Set(e.chain).size!==e.chain.length) return noAuthority('bad_evidence');
    const chain=e.chain.map(s=>decode(s,8192)); // leaf-first DER; size cap is before X.509 parsing
    if (chain.reduce((n,c)=>n+c.length,0)>32768) return noAuthority('bad_evidence');
    const sig=decode(e.signature,72);
    if (sig.length<8||chain.some(c=>!new X509Certificate(c).raw.equals(c))) return noAuthority('bad_evidence');
    if(typeof verifyChain!=='function')return noAuthority('chain_verifier_unavailable');
    // The adapter receives bytes and challenge/config only. It must not call client-controlled URLs.
    // It must reject malformed/ambiguous paths and use the first attestation extension from the root.
    const a=await verifyChain(chain, {packageName, signerSha256:expected.signerSha256,
      challenge:Buffer.from(expected.challenge,'hex'), minVersion:expected.minVersion});
    if(!a||a.pathPolicy!=='android-google-hardware-pinned'||a.pathValid!==true||
       a.allSerialsChecked!==true||a.revocationStatus!=='clear'||
       !int(a.statusFetchedMs)||!int(a.statusValidUntilMs)||a.statusFetchedMs<0||
       a.statusValidUntilMs<=a.statusFetchedMs||a.statusValidUntilMs-a.statusFetchedMs>86400000)
      return noAuthority('unverified_trust');
    const now=clock();
    if(!int(now)||now<a.statusFetchedMs||now>=a.statusValidUntilMs)return noAuthority('unverified_trust');
    if(!same(a.challenge,Buffer.from(expected.challenge,'hex'))||!one(a.packages?.map(p=>p.name),packageName)||
       !int(a.packages[0].version)||a.packages[0].version<expected.minVersion||
       !one(a.signers,expected.signerSha256))return noAuthority('identity_or_challenge_mismatch');
    // Adapter reports the *hardware-enforced* AuthorizationList. Absent authTimeout means
    // per-operation authorization; explicit zero is intentionally not accepted in this profile.
    const h=a.hardwareAuthorization;
    if(!hardware(a.attestationSecurityLevel)||!hardware(a.keyMintSecurityLevel)||a.bootState!=='VERIFIED'||
       a.deviceLocked!==true||!h||h.origin!=='GENERATED'||!one(h.purpose,'SIGN')||
       h.algorithm!=='EC'||h.curve!=='P-256'||!one(h.digest,'SHA-256')||h.noAuthRequired!==false||
       h.authTimeoutPresent!==false||![1,2,3].includes(h.userAuthType)||
       h.softwareConflictsAbsent!==true) return noAuthority('unsupported_key_policy');
    if(!Buffer.isBuffer(a.attestedSpki)||a.attestedSpki.length>256)return noAuthority('key_mismatch');
    const key=createPublicKey({key:a.attestedSpki,type:'spki',format:'der'});
    if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||
       !key.export({type:'spki',format:'der'}).equals(a.attestedSpki)||
       !new X509Certificate(chain[0]).publicKey.export({type:'spki',format:'der'}).equals(a.attestedSpki)||
       !verify('sha256',possessionBytes(expected.challenge),key,sig))return noAuthority('invalid_possession');
    if(!fresh())return noAuthority('invalid_or_expired_expectation');
    return noAuthority('offline_checks_passed_no_authority');
  }catch{return noAuthority('verification_failed');}
}
