import { hashSecret, signSession, verifySession, type SessionClaims } from "./crypto";
import { getSession, setSessionToken } from "./store";
import type { TokenKey } from "./token-keys";

/** ML-DSA-87 signatures exceed browser cookie limits. The 256-bit bearer handle is
 * never persisted: only its SHA-256 digest inside a signed server-side envelope.
 * Knowledge of a session row or UUID is insufficient to reconstruct the cookie. */
export async function signSessionCookie(db: D1Database, claims: SessionClaims, key: TokenKey): Promise<string> {
  if (typeof key === "string") return signSession(claims, key); // explicit pre-cutover compatibility
  const random = crypto.getRandomValues(new Uint8Array(32));
  const handle = `bxps_${claims.sid}.${Array.from(random, b => b.toString(16).padStart(2, "0")).join("")}`;
  const token = await signSession({ ...claims, handle_hash: await hashSecret(handle) }, key);
  await setSessionToken(db, claims.sid, token);
  return handle;
}
export async function verifySessionCookie(db: D1Database, cookie: string, key: TokenKey): Promise<SessionClaims | null> {
  if (typeof key === "string") return verifySession(cookie, key);
  const match = /^bxps_([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([0-9a-f]{64})$/.exec(cookie);
  if (!match) return null; // strict profile never accepts legacy JWTs or direct signed envelopes
  const session = await getSession(db, match[1]);
  if (!session || session.revoked_at || !session.signed_token) return null;
  const claims = await verifySession(session.signed_token, key);
  if (!claims || claims.sid !== match[1] || claims.handle_hash !== await hashSecret(cookie)) return null;
  return claims;
}
