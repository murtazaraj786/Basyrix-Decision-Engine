import { acceptsKid, signMlDsa, verifyMlDsa, type TokenKey } from "./token-keys";
/**
 * Password hashing (PBKDF2-SHA256 via Web Crypto -- no Node-only crypto, this runs in the Workers
 * runtime), JWT signing/verification (strict ML-DSA-87 profile or pre-cutover HS256 compatibility), and API key generation/hashing. Shared by auth-api (which issues
 * credentials) and every other backend Worker (which only ever verifies them).
 */

/**
 * Deployed iteration metadata for the legacy chained KDF -- see deriveBits() below.
 * This composition is not standard PBKDF2 at the summed count and needs independent review.
 *
 * The Workers runtime caps a *single* PBKDF2 call at exactly 100,000 iterations: 100,000 succeeds,
 * 100,001 throws, deterministically, on every plan. That cap is why this constant was wrong twice:
 *
 *   - Set to 600,000 on 2026-08-08 against a single call. It threw on every hash and took signup
 *     down for three days. Login survived, which hid it: verifyPassword() uses each hash's own
 *     stored count, and every stored hash was still at 40k. The rehash-on-login -- the one path
 *     that would have surfaced it -- sits in a try/catch that logs and continues, so it failed
 *     silently. The tell was that after three days of logins, zero accounts had upgraded past 40k.
 *   - Then dropped to 75,000 on 2026-08-11 after measuring the boundary but misreading it as the
 *     Free plan's 10ms CPU budget. It is not a CPU limit, and the giveaway was the shape of the
 *     data: a timing limit cannot land on exactly 100,000/100,001 across repeated runs. 100,000
 *     iterations already costs ~31ms -- comfortably past the Free budget -- and succeeds anyway.
 *     Upgrading the plan does not move this boundary; nothing does.
 *
 * Six chained rounds preserve the deployed format and were measured at ~80ms of CPU.
 * Do not infer OWASP compliance or equivalence to standard PBKDF2 from the sum. Measure the cap empirically after any runtime change
 * rather than trusting a local benchmark: `wrangler dev` does not enforce it, so a single call at
 * a million iterations "passes" locally and throws in production.
 *
 * Existing hashes are unaffected: the count lives in the hash string
 * ("pbkdf2:<iterations>:<salt>:<hash>"), verifyPassword() reads it from there, and any total at or
 * below the per-call cap runs as one round that is byte-identical to the older unchained code.
 */
const PBKDF2_ITERATIONS = 600_000;

function toHex(bytes: ArrayBuffer | Uint8Array): string {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

/**
 * The Workers runtime refuses a single PBKDF2 `deriveBits` call above **exactly 100,000
 * iterations** -- 100,000 succeeds, 100,001 throws, deterministically, on every plan. It is an API
 * cap, not a CPU or billing limit (100k already costs ~31ms, far past the Free tier's 10ms budget,
 * and succeeds regardless). `wrangler dev` does not enforce it, which is why a million iterations
 * "work" locally and die in production.
 */
const MAX_ITERATIONS_PER_CALL = 100_000;

/**
 * PBKDF2 to any iteration count, by chaining calls that each stay under the runtime cap: each
 * round's 256-bit output becomes the next round's input key, over the same salt. This is a
 * custom composition, not standard PBKDF2 at the summed count. Preserve it for stored-hash
 * compatibility while an independently reviewed, versioned KDF migration is designed.
 *
 * A total at or below the cap runs as a single round and is therefore **byte-identical** to the
 * unchained implementation this replaces, which is what lets every hash already in the database
 * keep verifying with no migration and no forced reset.
 */
async function deriveBits(password: string, salt: Uint8Array, totalIterations: number): Promise<ArrayBuffer> {
  let remaining = totalIterations;
  let input: Uint8Array = new TextEncoder().encode(password);
  let bits: ArrayBuffer | null = null;
  while (remaining > 0) {
    const round = Math.min(remaining, MAX_ITERATIONS_PER_CALL);
    const key = await crypto.subtle.importKey("raw", input, "PBKDF2", false, ["deriveBits"]);
    bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: round, hash: "SHA-256" }, key, 256);
    input = new Uint8Array(bits);
    remaining -= round;
  }
  return bits!;
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const bits = await deriveBits(password, salt, PBKDF2_ITERATIONS);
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
  // Chained the same way it was produced. For a stored count at or below the per-call cap this is
  // a single round, so hashes written before chaining existed still verify unchanged.
  const bits = await deriveBits(password, salt, iterations);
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

/**
 * TOTP (RFC 6238) for authenticator-app MFA -- SHA-1, 6 digits, 30-second period specifically
 * because Google Authenticator hardcodes exactly those and ignores any algorithm/digits/period
 * parameters in the otpauth:// URI; using SHA-256 or a longer period would silently break
 * compatibility with the single most common authenticator app. HMAC's security here rests on it
 * being a keyed PRF, not on SHA-1's (broken) collision resistance, so this is a legitimate, still-
 * current use of SHA-1 despite its deprecation elsewhere. Algorithm validated against all five of
 * RFC 6238 Appendix B's official test vectors -- see crypto.test.ts.
 */
const TOTP_PERIOD_SECONDS = 30;
const TOTP_DIGITS = 6;

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

export function base32Decode(input: string): Uint8Array {
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, "");
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;
  for (const char of clean) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(bytes);
}

/** A fresh random 160-bit TOTP secret, base32-encoded -- matches RFC 4226's recommended
 * HMAC-SHA1 key length and what every authenticator app's QR/manual-entry flow expects. */
export function generateTotpSecret(): string {
  return base32Encode(crypto.getRandomValues(new Uint8Array(20)));
}

async function hotp(secret: Uint8Array, counter: number, digits: number): Promise<string> {
  // Counter is a big-endian 64-bit integer (RFC 4226). `counter` here is Date.now()/1000/30,
  // nowhere near Number.MAX_SAFE_INTEGER for any real clock, so splitting into two 32-bit halves
  // via DataView is exact -- no precision loss.
  const counterBytes = new Uint8Array(8);
  const view = new DataView(counterBytes.buffer);
  view.setUint32(0, Math.floor(counter / 0x100000000));
  view.setUint32(4, counter >>> 0);

  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBytes));

  // RFC 4226 dynamic truncation: take a 4-byte window starting at the offset named by the
  // signature's own last nibble, mask off the top bit (keeps the result positive), then reduce
  // mod 10^digits.
  const offset = signature[signature.length - 1] & 0x0f;
  const binary =
    ((signature[offset] & 0x7f) << 24) |
    ((signature[offset + 1] & 0xff) << 16) |
    ((signature[offset + 2] & 0xff) << 8) |
    (signature[offset + 3] & 0xff);
  return String(binary % 10 ** digits).padStart(digits, "0");
}

export async function totpCode(secretBase32: string, unixSeconds: number = Date.now() / 1000): Promise<string> {
  return hotp(base32Decode(secretBase32), Math.floor(unixSeconds / TOTP_PERIOD_SECONDS), TOTP_DIGITS);
}

/** Accepts a code from the current time step or one step to either side (±30s) to tolerate clock
 * drift between the server and the user's device -- the same tolerance window most TOTP server
 * implementations use. */
export async function verifyTotpCode(secretBase32: string, code: string, unixSeconds: number = Date.now() / 1000): Promise<boolean> {
  return (await matchingTotpCounter(secretBase32, code, unixSeconds)) !== null;
}

/** Return the matched time step so the caller can redeem it atomically once. */
export async function matchingTotpCounter(secretBase32: string, code: string, unixSeconds: number = Date.now() / 1000): Promise<number | null> {
  if (!/^\d{6}$/.test(code)) return null;
  const secret = base32Decode(secretBase32);
  const counter = Math.floor(unixSeconds / TOTP_PERIOD_SECONDS);
  for (const delta of [0, -1, 1]) {
    if (timingSafeEqual(await hotp(secret, counter + delta, TOTP_DIGITS), code)) return counter + delta;
  }
  return null;
}

/** The otpauth:// URI an authenticator app scans (as a QR code) or accepts via deep link. */
export function totpAuthUrl(secretBase32: string, accountLabel: string, issuer = "Basyrix"): string {
  const label = encodeURIComponent(`${issuer}:${accountLabel}`);
  const params = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: "SHA1",
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SECONDS),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

/** Human-typeable single-use recovery codes for when the user's authenticator device is
 * unavailable -- shown to the user exactly once at MFA-enrollment time; only their hash (via
 * hashSecret()) is ever persisted, same as API keys and password-reset tokens. */
export function generateRecoveryCodes(count = 10): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const hex = toHex(crypto.getRandomValues(new Uint8Array(32)));
    codes.push(hex.match(/.{8}/g)!.join("-"));
  }
  return codes;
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

/** Pin the wire format as well as the verification primitive. Malformed JSON values
 * (including null) are untrusted input, never objects to dereference directly. */
function validTokenHeader(encoded: string, typ: "JWT" | "MFA", key: TokenKey): boolean {
  try {
    const header = JSON.parse(new TextDecoder().decode(base64urlDecode(encoded)));
    return header !== null && typeof header === "object" && !Array.isArray(header) &&
      header.alg === (typeof key === "string" ? "HS256" : key.algorithm) && header.typ === typ &&
      header.crit === undefined && header.b64 === undefined &&
      (typeof key === "string" || acceptsKid(key, header.kid));
  } catch {
    return false;
  }
}

/** The kid a (already header-validated) token names. Only used to pick among configured verifiers. */
function headerKid(encoded: string): string {
  try { const kid = JSON.parse(new TextDecoder().decode(base64urlDecode(encoded))).kid; return typeof kid === "string" ? kid : ""; }
  catch { return ""; }
}

export interface SessionClaims {
  sub: string; // user id
  tenant_id: string;
  roles: string[];
  sid: string; // session id -- looked up in the sessions table so logout can actually revoke it
  handle_hash?: string; // binds an opaque cookie to its server-side signed record
  exp: number; // unix seconds
}

/**
 * HS256 security depends on the entropy of this secret. HMAC-SHA256 is not broken by
 * Shor's algorithm the way
 * RSA/ECC signatures are; the applicable attack is Grover's, which halves the effective search
 * space. A 256-bit secret therefore still carries a 128-bit post-quantum margin -- which is the
 * bar, and which a shorter secret silently fails to meet.
 *
 * This length guard only rejects short placeholders; it cannot measure entropy.
 * Provisioning must use a CSPRNG, and a long human-chosen string is still weak.
 * 32 characters is the compatibility floor rather than the target: `.github/workflows/set-jwt-secret.yml`
 * generates `openssl rand -base64 32` -- 32 random *bytes*, 44 base64 characters -- so anything
 * produced the supported way clears this comfortably. The check exists to catch a hand-set
 * placeholder, which would otherwise weaken every session token in the platform with no symptom.
 */
export const MIN_SIGNING_SECRET_LENGTH = 32;

async function hmacKey(secret: string): Promise<CryptoKey> {
  if (secret.length < MIN_SIGNING_SECRET_LENGTH) {
    throw new Error(`JWT_SIGNING_SECRET must be at least ${MIN_SIGNING_SECRET_LENGTH} characters (use: openssl rand -base64 32)`);
  }
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

function tokenHeader(key: TokenKey, typ: "JWT" | "MFA") {
  return typeof key === "string" ? { alg: "HS256", typ } : { alg: key.algorithm, typ, kid: key.kid };
}

export async function signSession(claims: SessionClaims, secret: TokenKey): Promise<string> {
  const header = base64url(JSON.stringify(tokenHeader(secret, "JWT")));
  const payload = base64url(JSON.stringify(claims));
  const input = new TextEncoder().encode(`${header}.${payload}`);
  const signature = typeof secret === "string"
    ? await crypto.subtle.sign("HMAC", await hmacKey(secret), input)
    : await signMlDsa(secret, input);
  return `${header}.${payload}.${base64url(signature)}`;
}

export async function verifySession(token: string, secret: TokenKey): Promise<SessionClaims | null> {
  if (token.length > 8192) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, payload, signature] = parts;
  if (!validTokenHeader(header, "JWT", secret)) return null;
  let signatureBytes: Uint8Array;
  try {
    signatureBytes = base64urlDecode(signature);
  } catch {
    return null;
  }
  const input = new TextEncoder().encode(`${header}.${payload}`);
  const valid = typeof secret === "string"
    ? await crypto.subtle.verify("HMAC", await hmacKey(secret), signatureBytes, input)
    : await verifyMlDsa(secret, input, signatureBytes, headerKid(header));
  if (!valid) return null;
  let claims: SessionClaims;
  try {
    claims = JSON.parse(new TextDecoder().decode(base64urlDecode(payload)));
  } catch {
    return null;
  }
  // Shape-checked, not just exp -- signMfaChallenge() below signs tokens with this same secret
  // but a deliberately different, smaller payload shape ({sub, purpose, exp}, no sid/tenant_id/
  // roles). Without this check, an MFA challenge token would still pass HMAC verification here
  // (same key) and be handed back as if it were valid SessionClaims with sid/tenant_id/roles
  // silently undefined -- middleware.ts's authenticate() would then either hard-fail in a
  // confusing way or, worse, be trusted somewhere that doesn't re-validate those fields. Rejecting
  // any wrong-shaped payload here, once, is cheaper than auditing every caller.
  if (
    claims === null || typeof claims !== "object" ||
    typeof claims.exp !== "number" ||
    !Number.isFinite(claims.exp) || claims.exp <= Math.floor(Date.now() / 1000) ||
    typeof claims.sub !== "string" ||
    typeof claims.tenant_id !== "string" ||
    typeof claims.sid !== "string" ||
    !Array.isArray(claims.roles) || !claims.roles.every((role) => typeof role === "string")
  ) {
    return null;
  }
  return claims;
}

/**
 * A short-lived, single-purpose token for the gap between "password verified" and "MFA code
 * verified" in POST /login -- deliberately not a session (see verifySession()'s shape check
 * above): it carries no tenant_id/roles/sid, so even if it leaked or were replayed against a
 * session-checking route, it cannot be mistaken for a real session token. Stateless by design
 * (no DB row) since it's inherently short-lived and single-use-in-spirit (POST /login/mfa is the
 * only thing that ever reads it).
 */
const MFA_CHALLENGE_PURPOSE = "mfa_challenge";
const MFA_CHALLENGE_TTL_SECONDS = 5 * 60;

/**
 * The second kind of password-proven-but-not-yet-a-session token: issued by POST /login to an
 * account that must enroll MFA before it may have a session (User.mfa_required), and accepted only
 * by the /login/mfa-enroll routes. A distinct `purpose`, so neither token can stand in for the
 * other. Longer than a challenge because the user has to install an app and scan a code.
 */
const MFA_ENROLLMENT_PURPOSE = "mfa_enrollment";
const MFA_ENROLLMENT_TTL_SECONDS = 15 * 60;

export async function signMfaChallenge(userId: string, secret: TokenKey, credential?: string): Promise<string> {
  return signMfaToken(userId, secret, MFA_CHALLENGE_PURPOSE, MFA_CHALLENGE_TTL_SECONDS, credential ? { crd: credential } : {});
}

export async function verifyMfaChallenge(token: string, secret: TokenKey): Promise<{ sub: string; credential?: string } | null> {
  const claims = await verifyMfaToken(token, secret, MFA_CHALLENGE_PURPOSE);
  return claims && { sub: claims.sub, ...(typeof claims.crd === "string" ? { credential: claims.crd } : {}) };
}

/**
 * `credential` binds the token to the password it was issued for (callers pass a fingerprint of the
 * stored hash, never the hash). Stateless tokens can't be revoked, so without this a token minted
 * with a since-compromised password would stay usable for its whole life after the victim resets
 * that password -- long enough for an attacker to choose the MFA secret and mint a session.
 */
export async function signMfaEnrollment(userId: string, secret: TokenKey, credential: string): Promise<string> {
  return signMfaToken(userId, secret, MFA_ENROLLMENT_PURPOSE, MFA_ENROLLMENT_TTL_SECONDS, { crd: credential });
}

export async function verifyMfaEnrollment(token: string, secret: TokenKey): Promise<{ sub: string; credential: string | null } | null> {
  const claims = await verifyMfaToken(token, secret, MFA_ENROLLMENT_PURPOSE);
  return claims && { sub: claims.sub, credential: typeof claims.crd === "string" ? claims.crd : null };
}

/** A stable, non-reversible stand-in for a password hash, for binding tokens to the current
 * password. Changes whenever the password does (new salt, new hash). */
export async function credentialFingerprint(passwordHash: string): Promise<string> {
  return (await hashSecret(`mfa-enrollment:${passwordHash}`)).slice(0, 32);
}

async function signMfaToken(userId: string, secret: TokenKey, purpose: string, ttlSeconds: number, extra: Record<string, string> = {}): Promise<string> {
  const header = base64url(JSON.stringify(tokenHeader(secret, "MFA")));
  const payload = base64url(JSON.stringify({ ...extra, sub: userId, purpose, exp: Math.floor(Date.now() / 1000) + ttlSeconds }));
  const input = new TextEncoder().encode(`${header}.${payload}`);
  const signature = typeof secret === "string"
    ? await crypto.subtle.sign("HMAC", await hmacKey(secret), input)
    : await signMlDsa(secret, input);
  return `${header}.${payload}.${base64url(signature)}`;
}

async function verifyMfaToken(token: string, secret: TokenKey, purpose: string): Promise<{ sub: string; crd?: unknown } | null> {
  if (token.length > 8192) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, payload, signature] = parts;
  if (!validTokenHeader(header, "MFA", secret)) return null;
  let signatureBytes: Uint8Array;
  try {
    signatureBytes = base64urlDecode(signature);
  } catch {
    return null;
  }
  const input = new TextEncoder().encode(`${header}.${payload}`);
  const valid = typeof secret === "string"
    ? await crypto.subtle.verify("HMAC", await hmacKey(secret), signatureBytes, input)
    : await verifyMlDsa(secret, input, signatureBytes, headerKid(header));
  if (!valid) return null;
  let claims: { sub?: unknown; purpose?: unknown; exp?: unknown; crd?: unknown };
  try {
    claims = JSON.parse(new TextDecoder().decode(base64urlDecode(payload)));
  } catch {
    return null;
  }
  if (
    claims === null || typeof claims !== "object" ||
    claims.purpose !== purpose ||
    typeof claims.sub !== "string" ||
    typeof claims.exp !== "number" ||
    !Number.isFinite(claims.exp) || claims.exp <= Math.floor(Date.now() / 1000)
  ) {
    return null;
  }
  return { sub: claims.sub, crd: claims.crd };
}

/** "bxk_" prefix (Basyrix Key) makes a leaked key greppable/identifiable in logs, same idea as
 * stripe's "sk_"/GitHub's "ghp_" prefixes. */
export function generateApiKey(): string {
  // 256 random bits for newly issued keys. Existing 192-bit keys keep their
  // SHA-256 lookup and remain valid until explicitly revoked by their owner.
  const bytes = crypto.getRandomValues(new Uint8Array(32));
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
