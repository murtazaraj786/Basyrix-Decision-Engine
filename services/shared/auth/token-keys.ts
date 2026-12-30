/** Native FIPS 204 ML-DSA-87 token profile (RFC 9964), not a FIPS 140 certificate.
 * Only the auth issuer holds the private key. No negotiated algorithm or fallback. */
export interface TokenKeyEnvironment {
  AUTH_TOKEN_PROFILE?: string;
  JWT_SIGNING_SECRET?: string;
  // Slot A keeps the original names so an unrotated deployment needs no change.
  MLDSA_PUBLIC_KEY?: string; // base64 DER SPKI
  MLDSA_PRIVATE_KEY?: string; // base64 DER PKCS#8, issuer only
  MLDSA_KEY_ID?: string;
  // Slot B is the rotation counterpart. Exactly one slot signs; every configured slot verifies, so a
  // rotation never signs anyone out (see docs/key-rotation.md). Public values only on consumers.
  MLDSA_B_PUBLIC_KEY?: string;
  MLDSA_B_PRIVATE_KEY?: string;
  MLDSA_B_KEY_ID?: string;
  MLDSA_ACTIVE_SLOT?: string; // "A" (default) or "B": the slot the issuer signs with
}
export interface MlDsaVerifier {
  kid: string;
  publicKey: string;
}
export interface MlDsaTokenKey {
  algorithm: "ML-DSA-87";
  kid: string;
  publicKey: string;
  privateKey?: string;
  /** Other configured slots: accepted for verification only, never for signing. */
  verifiers?: MlDsaVerifier[];
}
export type TokenKey = string | MlDsaTokenKey;
const KEY_ID = /^[A-Za-z0-9_-]{1,64}$/;
type Slot = "A" | "B";
function slotValues(env: TokenKeyEnvironment, slot: Slot) {
  return slot === "A"
    ? { publicKey: env.MLDSA_PUBLIC_KEY, privateKey: env.MLDSA_PRIVATE_KEY, kid: env.MLDSA_KEY_ID }
    : { publicKey: env.MLDSA_B_PUBLIC_KEY, privateKey: env.MLDSA_B_PRIVATE_KEY, kid: env.MLDSA_B_KEY_ID };
}
export function tokenKey(env: TokenKeyEnvironment): TokenKey {
  if (env.AUTH_TOKEN_PROFILE === undefined) return env.JWT_SIGNING_SECRET ?? "";
  if (env.AUTH_TOKEN_PROFILE !== "ML-DSA-87") throw new Error("unsupported auth token profile");
  const activeName = env.MLDSA_ACTIVE_SLOT ?? "A";
  if (activeName !== "A" && activeName !== "B") throw new Error("unsupported ML-DSA active slot");
  const active = slotValues(env, activeName);
  if (!active.publicKey || !active.kid || !KEY_ID.test(active.kid)) throw new Error("ML-DSA auth verification key is not configured");
  const key: MlDsaTokenKey = { algorithm: "ML-DSA-87", kid: active.kid, publicKey: active.publicKey, privateKey: active.privateKey };
  // The other slot, when present, only verifies. A half-configured slot is a deployment error, not a
  // slot to guess about, so it fails closed instead of being ignored.
  const other = slotValues(env, activeName === "A" ? "B" : "A");
  if (other.publicKey || other.kid) {
    if (!other.publicKey || !other.kid || !KEY_ID.test(other.kid) || other.kid === active.kid) throw new Error("ML-DSA rotation slot is not configured consistently");
    key.verifiers = [{ kid: other.kid, publicKey: other.publicKey }];
  }
  return key;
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
/** True when `kid` names a key this Worker was configured with. Headers choose only among configured keys. */
export function acceptsKid(key: MlDsaTokenKey, kid: unknown): boolean {
  return typeof kid === "string" && (kid === key.kid || (key.verifiers?.some(v => v.kid === kid) ?? false));
}
export async function verifyMlDsa(key: MlDsaTokenKey, input: Uint8Array, signature: Uint8Array, kid: string = key.kid): Promise<boolean> {
  if (signature.length !== 4627) return false;
  const publicKey = kid === key.kid ? key.publicKey : key.verifiers?.find(v => v.kid === kid)?.publicKey;
  if (publicKey === undefined) return false;
  return crypto.subtle.verify(key.algorithm, await importMlDsa(publicKey, false), signature, input);
}
