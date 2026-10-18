/**
 * Cloudflare Access JWT verification. An Access application (One-Time-PIN login, gated by an
 * Access policy on a specific path -- see auth-api's /access-login) hands off a verified identity
 * by attaching an RS256-signed JWT in the Cf-Access-Jwt-Assertion header once its own policy has
 * already let the request through. This re-verifies it independently (never trust a header
 * blindly just because Access is supposed to have checked it) and extracts the authenticated
 * email -- auth-api uses that email to look up or bootstrap the corresponding user, entirely
 * without a password.
 */
import { base64urlDecode } from "./crypto";

interface Jwk {
  kid: string;
  kty: string;
  n: string;
  e: string;
}

interface Jwks {
  keys: Jwk[];
}

let cachedJwks: { teamDomain: string; jwks: Jwks; fetchedAt: number } | null = null;
const JWKS_CACHE_MS = 60 * 60 * 1000; // Access rotates signing keys on the order of weeks; an hour is plenty fresh

async function getJwks(teamDomain: string): Promise<Jwks> {
  if (cachedJwks && cachedJwks.teamDomain === teamDomain && Date.now() - cachedJwks.fetchedAt < JWKS_CACHE_MS) {
    return cachedJwks.jwks;
  }
  const res = await fetch(`https://${teamDomain}/cdn-cgi/access/certs`);
  if (!res.ok) throw new Error(`failed to fetch Access JWKS: ${res.status}`);
  const jwks = (await res.json()) as Jwks;
  cachedJwks = { teamDomain, jwks, fetchedAt: Date.now() };
  return jwks;
}

export interface AccessIdentity {
  email: string;
}

/**
 * Verifies a Cloudflare Access JWT (RS256) against the team's published JWKS and checks
 * aud/exp/iss. Returns null on any failure -- callers treat that as "not authenticated via
 * Access", not as an exception to propagate.
 */
export async function verifyAccessJwt(token: string, teamDomain: string, aud: string): Promise<AccessIdentity | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, signatureB64] = parts;

  let header: { alg?: string; kid?: string };
  let payload: { email?: string; aud?: string[] | string; exp?: number; iss?: string };
  try {
    header = JSON.parse(new TextDecoder().decode(base64urlDecode(headerB64)));
    payload = JSON.parse(new TextDecoder().decode(base64urlDecode(payloadB64)));
  } catch {
    return null;
  }
  if (!header || typeof header !== "object" || !payload || typeof payload !== "object") return null;
  if (header.alg !== "RS256" || typeof header.kid !== "string" || !header.kid) return null;

  let jwks: Jwks;
  try {
    jwks = await getJwks(teamDomain);
    if (!jwks || !Array.isArray(jwks.keys)) return null;
  } catch {
    return null;
  }
  const jwk = jwks.keys.find((k) => k && k.kid === header.kid);
  if (!jwk) return null;

  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  } catch {
    return null;
  }

  let valid: boolean;
  try {
    valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      base64urlDecode(signatureB64),
      new TextEncoder().encode(`${headerB64}.${payloadB64}`)
    );
  } catch {
    return null;
  }
  if (!valid) return null;

  const audList = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
  if (!audList.includes(aud)) return null;
  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || payload.exp <= Math.floor(Date.now() / 1000)) return null;
  if (payload.iss !== `https://${teamDomain}`) return null;
  if (typeof payload.email !== "string" || !payload.email) return null;

  return { email: payload.email };
}
