import { hashSecret, signSession, verifySession, type SessionClaims } from "./crypto";
import { getSession, getUserById, getUserBySessionId, setSessionToken, type Session, type User } from "./store";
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
const HANDLE = /^bxps_([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([0-9a-f]{64})$/;

/** The claims a handle proves, given the session row its id names. Null unless every check holds. */
async function claimsForHandle(cookie: string, sid: string, session: Session | null, key: Exclude<TokenKey, string>): Promise<SessionClaims | null> {
  if (!session || session.revoked_at || !session.signed_token) return null;
  const claims = await verifySession(session.signed_token, key);
  if (!claims || claims.sid !== sid || claims.handle_hash !== await hashSecret(cookie)) return null;
  return claims;
}

export async function verifySessionCookie(db: D1Database, cookie: string, key: TokenKey): Promise<SessionClaims | null> {
  if (typeof key === "string") return verifySession(cookie, key);
  const match = HANDLE.exec(cookie);
  if (!match) return null; // strict profile never accepts legacy JWTs or direct signed envelopes
  return claimsForHandle(cookie, match[1], await getSession(db, match[1]), key);
}

/**
 * verifySessionCookie plus the session and user rows the middleware needs, in one round trip.
 * The cookie names its session, so the user can be looked up through that row at the same time
 * instead of after it. Nothing is trusted until the cookie verifies: a caller that gets null must
 * reject. Both reads go to the primary database (no D1 replica session), because they carry
 * revocation, disabled accounts and role changes, which must apply on the very next request.
 */
export async function resolveSessionCookie(
  db: D1Database, cookie: string, key: TokenKey
): Promise<{ claims: SessionClaims; session: Session | null; user: User | null } | null> {
  if (typeof key === "string") {
    const claims = await verifySession(cookie, key);
    if (!claims) return null;
    const [session, user] = await Promise.all([getSession(db, claims.sid), getUserById(db, claims.sub)]);
    return { claims, session, user };
  }
  const match = HANDLE.exec(cookie);
  if (!match) return null;
  const [session, user] = await Promise.all([getSession(db, match[1]), getUserBySessionId(db, match[1])]);
  const claims = await claimsForHandle(cookie, match[1], session, key);
  return claims ? { claims, session, user } : null;
}
