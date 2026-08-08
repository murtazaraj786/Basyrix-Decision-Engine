/**
 * Password hashing (PBKDF2-SHA256 via Web Crypto -- no Node-only crypto, this runs in the Workers
 * runtime), JWT signing/verification (HS256, hand-rolled: a single symmetric algorithm doesn't
 * need a full JWT library), and API key generation/hashing. Shared by auth-api (which issues
 * credentials) and every other backend Worker (which only ever verifies them).
 */

// OWASP's actual current minimum for PBKDF2-HMAC-SHA256 (Password Storage Cheat Sheet, benchmarked
// against RTX 4000-class GPUs) is 600,000, not 210,000 -- that lower figure previously here was
// stale/wrong for this hash function (210k is OWASP's PBKDF2-HMAC-SHA512 number; SHA-256 needs a
// higher iteration count for equivalent cost since it's cheaper per iteration). This account was
// briefly on Workers Free (10ms CPU cap per request, forcing a temporary drop to 40k iterations)
// but has since moved to Workers Paid, whose default CPU limit is 30 seconds per request -- 600k
// iterations benchmarks at ~67ms even on fast native WebCrypto (measured locally; Node's
// crypto.subtle, not workerd, but the same order of magnitude), so it fits with enormous headroom.
// Existing hashes keep working regardless of this constant: the iteration count is stored in the
// hash string itself ("pbkdf2:<iterations>:<salt>:<hash>") and verifyPassword() reads it from
// there, not from here. Accounts hashed at a lower iteration count (40k from the Free-plan era, or
// the previous 210k) transparently upgrade to this value the next time they log in successfully --
// see needsRehash()/POST /login in index.ts -- rather than needing a forced mass reset.
const PBKDF2_ITERATIONS = 600_000;

function toHex(bytes: ArrayBuffer | Uint8Array): string {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" }, key, 256);
  return `pbkdf2:${PBKDF2_ITERATIONS}:${toHex(salt)}:${toHex(bits)}`;
}

/** Constant-time-ish compare -- always walks the full string so a mismatch doesn't return early. */
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split(":");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = parseInt(parts[1], 10);
  const salt = fromHex(parts[2]);
  const expected = parts[3];
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256);
  return timingSafeEqual(toHex(bits), expected);
}

/**
 * True when a stored hash was created at a weaker iteration count than today's PBKDF2_ITERATIONS
 * target (e.g. 40k from the brief Workers-Free period, or the previous 210k). Callers that already
 * have the plaintext password in hand -- i.e. right after a successful verifyPassword() -- should
 * hashPassword() it again and persist the new value, migrating the account forward opportunistically
 * on next login rather than needing a forced mass password reset. A hash in an unrecognized format
 * is not this function's concern -- verifyPassword() already rejected it, so login never gets here.
 */
export function needsRehash(stored: string): boolean {
  const parts = stored.split(":");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = parseInt(parts[1], 10);
  return !Number.isFinite(iterations) || iterations < PBKDF2_ITERATIONS;
}

function base64url(input: ArrayBuffer | Uint8Array | string): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : new Uint8Array(input);
  let str = "";
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64urlDecode(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/").padEnd(input.length + ((4 - (input.length % 4)) % 4), "=");
  const str = atob(padded);
  const bytes = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) bytes[i] = str.charCodeAt(i);
  return bytes;
}

export interface SessionClaims {
  sub: string; // user id
  tenant_id: string;
  roles: string[];
  sid: string; // session id -- looked up in the sessions table so logout can actually revoke it
  exp: number; // unix seconds
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

export async function signSession(claims: SessionClaims, secret: string): Promise<string> {
  const header = base64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = base64url(JSON.stringify(claims));
  const key = await hmacKey(secret);
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${header}.${payload}`));
  return `${header}.${payload}.${base64url(signature)}`;
}

export async function verifySession(token: string, secret: string): Promise<SessionClaims | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, payload, signature] = parts;
  const key = await hmacKey(secret);
  let signatureBytes: Uint8Array;
  try {
    signatureBytes = base64urlDecode(signature);
  } catch {
    return null;
  }
  const valid = await crypto.subtle.verify("HMAC", key, signatureBytes, new TextEncoder().encode(`${header}.${payload}`));
  if (!valid) return null;
  let claims: SessionClaims;
  try {
    claims = JSON.parse(new TextDecoder().decode(base64urlDecode(payload)));
  } catch {
    return null;
  }
  if (typeof claims.exp !== "number" || claims.exp < Math.floor(Date.now() / 1000)) return null;
  return claims;
}

/** "bxk_" prefix (Basyrix Key) makes a leaked key greppable/identifiable in logs, same idea as
 * stripe's "sk_"/GitHub's "ghp_" prefixes. */
export function generateApiKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return `bxk_${base64url(bytes)}`;
}

export function generatePasswordResetToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return `bxr_${base64url(bytes)}`;
}

export async function hashSecret(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return toHex(digest);
}

export async function hashApiKey(key: string): Promise<string> {
  return hashSecret(key);
}
