// Isolated conformance probe. No production bindings, authentication or stored keys.
import { signSession, verifySession, signMfaChallenge, verifyMfaChallenge } from '../../services/shared/auth/crypto';
import { type MlDsaTokenKey } from '../../services/shared/auth/token-keys';
import vectors from '../../services/auth-api/test/fixtures/nist-mldsa87-sigver.json';
const bytes = (hex: string) => Uint8Array.from(hex.match(/../g) ?? [], b => parseInt(b,16));
const b64 = (buffer: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
export default {
  async fetch(request: Request): Promise<Response> {
    if (request.method !== 'GET' || new URL(request.url).pathname !== '/proof') return new Response(null,{status:404});
    const pair = await crypto.subtle.generateKey('ML-DSA-87',true,['sign','verify']) as CryptoKeyPair;
    const key: MlDsaTokenKey = { algorithm:'ML-DSA-87',kid:'ephemeral-proof',publicKey:b64(await crypto.subtle.exportKey('spki',pair.publicKey)),privateKey:b64(await crypto.subtle.exportKey('pkcs8',pair.privateKey)) };
    const claims = { sub:'isolated-conformance-probe',tenant_id:'no-production-tenant',roles:[],sid:crypto.randomUUID(),exp:Math.floor(Date.now()/1000)+60 };
    const token=await signSession(claims,key);
    const verifier={...key,privateKey:undefined};
    const results=[];
    for(const vector of vectors.tests) {
      const pub=await crypto.subtle.importKey('raw-public' as KeyFormat,bytes(vector.pk),key.algorithm,false,['verify']);
      const actual=await crypto.subtle.verify({name:key.algorithm,context:bytes(vector.context)} as Algorithm,pub,bytes(vector.signature),bytes(vector.message));
      results.push({tcId:vector.tcId,expected:vector.expected,actual,passed:actual===vector.expected});
    }
    let mlkem1024: { supported:boolean; roundTrip?:boolean; error?:string };
    try {
      const api=crypto.subtle as any;
      const kem=await api.generateKey('ML-KEM-1024',false,['encapsulateBits','decapsulateBits']);
      const { sharedKey, ciphertext }=await api.encapsulateBits('ML-KEM-1024',kem.publicKey);
      const decoded=await api.decapsulateBits('ML-KEM-1024',kem.privateKey,ciphertext);
      mlkem1024={supported:true,roundTrip:b64(sharedKey)===b64(decoded)};
    } catch(e) { mlkem1024={supported:false,error:(e as Error).name}; }
    let slhdsa: { supported:boolean; error?:string };
    try { await crypto.subtle.generateKey('SLH-DSA-SHA2-256s',false,['sign','verify']); slhdsa={supported:true}; }
    catch(e) { slhdsa={supported:false,error:(e as Error).name}; }
    const valid=await verifySession(token,verifier);
    const downgradeRejected=await verifySession(await signSession(claims,'test-only-hmac-secret-not-production-0123456789'),verifier)===null;
    const mfa=await signMfaChallenge('probe',key,'test-fingerprint');
    const typeConfusionRejected=await verifySession(mfa,verifier)===null && await verifyMfaChallenge(token,verifier)===null;
    const [header,payload,signature]=token.split('.');
    const tamperRejected=await verifySession(`${header}.${payload}.${signature[0]==='A'?'B':'A'}${signature.slice(1)}`,verifier)===null;
    const passed=!!valid && downgradeRejected && typeConfusionRejected && tamperRejected && results.every(r=>r.passed);
    return Response.json({schemaVersion:1,observedAt:new Date().toISOString(),algorithm:key.algorithm,securityCategory:5,signatureBytes:4627,passed,tests:{publicOnlyVerification:!!valid,downgradeRejected,typeConfusionRejected,tamperRejected,nistVectors:results},capabilities:{mlkem1024,slhdsa},nistSource:vectors.source,nistPromptSha256:vectors.promptSha256,interop:{publicSpki:key.publicKey,input:b64(new TextEncoder().encode(`${header}.${payload}`).buffer),signature:signature.replace(/-/g,'+').replace(/_/g,'/')}},{status:passed?200:500,headers:{'cache-control':'no-store'}});
  }
};
