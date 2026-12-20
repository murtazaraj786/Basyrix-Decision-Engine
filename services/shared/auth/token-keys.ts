/** Native FIPS 204 ML-DSA-87 token profile (RFC 9964), not a FIPS 140 certificate.
 * Only the auth issuer holds the private key. No negotiated algorithm or fallback. */
export interface TokenKeyEnvironment {
  AUTH_TOKEN_PROFILE?: string;
  JWT_SIGNING_SECRET?: string;
  MLDSA_PUBLIC_KEY?: string; // base64 DER SPKI
  MLDSA_PRIVATE_KEY?: string; // base64 DER PKCS#8, issuer only
  MLDSA_KEY_ID?: string;
  // Rotation overlap, verification only: accepted alongside the primary key while a rotation is
  // in progress, ignored if incomplete or too short. Remove once every session has been re-issued.
  JWT_SIGNING_SECRET_NEXT?: string;
  MLDSA_PUBLIC_KEY_NEXT?: string;
  MLDSA_KEY_ID_NEXT?: string;
}
export interface MlDsaTokenKey {
  algorithm: "ML-DSA-87";
  kid: string;
  publicKey: string;
  privateKey?: string;
}
export type TokenKey = string | MlDsaTokenKey;
export function tokenKey(env: TokenKeyEnvironment): TokenKey {
  if (env.AUTH_TOKEN_PROFILE === undefined) return env.JWT_SIGNING_SECRET ?? "";
  if (env.AUTH_TOKEN_PROFILE !== "ML-DSA-87") throw new Error("unsupported auth token profile");
  if (!env.MLDSA_PUBLIC_KEY || !env.MLDSA_KEY_ID || !/^[A-Za-z0-9_-]{1,64}$/.test(env.MLDSA_KEY_ID)) throw new Error("ML-DSA auth verification key is not configured");
  return { algorithm: "ML-DSA-87", kid: env.MLDSA_KEY_ID, publicKey: env.MLDSA_PUBLIC_KEY, privateKey: env.MLDSA_PRIVATE_KEY };
}
/** The primary key, then the rotation overlap key when it is fully configured and different. */
export function tokenKeys(env: TokenKeyEnvironment): TokenKey[] {
  const primary = tokenKey(env);
  if (typeof primary === "string") {
    const next = env.JWT_SIGNING_SECRET_NEXT;
    return next && next.length >= 32 && next !== primary ? [primary, next] : [primary];
  }
  const kid = env.MLDSA_KEY_ID_NEXT, pk = env.MLDSA_PUBLIC_KEY_NEXT;
  if (!kid || !pk || !/^[A-Za-z0-9_-]{1,64}$/.test(kid) || pk.length > 16000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(pk)) return [primary];
  if (kid === primary.kid && pk === primary.publicKey) return [primary];
  return [primary, { algorithm: "ML-DSA-87", kid, publicKey: pk }];
}
export function tokenKeyConfigured(env: TokenKeyEnvironment, issuer = false): boolean {
  try { const key = tokenKey(env); return typeof key === "string" ? key.length >= 32 : !issuer || !!key.privateKey; }
  catch { return false; }
}
function der(value: string): Uint8Array {
  if (value.length > 16000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) throw new Error("invalid ML-DSA key encoding");
  return Uint8Array.from(atob(value), ch => ch.charCodeAt(0));
}
// Configuration-owned keys only; untrusted headers cannot select key material.
const imported = new Map<string, Promise<CryptoKey>>();
async function importMlDsa(value: string, signing: boolean): Promise<CryptoKey> {
  const cacheKey = `${signing}:${value}`;
  let key = imported.get(cacheKey);
  if (!key) {
    key = crypto.subtle.importKey(signing ? "pkcs8" : "spki", der(value), "ML-DSA-87", false, [signing ? "sign" : "verify"]);
    if (imported.size >= 8) imported.clear();
    imported.set(cacheKey, key);
    key.catch(() => imported.delete(cacheKey));
  }
  return key;
}
export async function signMlDsa(key: MlDsaTokenKey, input: Uint8Array): Promise<ArrayBuffer> {
  if (!key.privateKey) throw new Error("ML-DSA issuer private key is not configured");
  const signature = await crypto.subtle.sign(key.algorithm, await importMlDsa(key.privateKey, true), input);
  if (!(await verifyMlDsa(key, input, new Uint8Array(signature)))) throw new Error("ML-DSA issuer key pair mismatch");
  return signature;
}
export async function verifyMlDsa(key: MlDsaTokenKey, input: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (signature.length !== 4627) return false;
  return crypto.subtle.verify(key.algorithm, await importMlDsa(key.publicKey, false), signature, input);
}
