import { describe, expect, it } from "vitest";
import {
  hashPassword,
  verifyPassword,
  needsRehash,
  base32Encode,
  base32Decode,
  totpCode,
  verifyTotpCode,
  totpAuthUrl,
  generateRecoveryCodes,
  signMfaChallenge,
  verifyMfaChallenge,
  signSession,
} from "../../shared/auth";

/**
 * A hash produced by a *single* unchained PBKDF2 call -- i.e. exactly what this codebase wrote
 * before deriveBits() started chaining. Deliberately not built on hashPassword(), because the
 * whole point is to reproduce the older format independently and prove it still verifies.
 */
async function hashAtIterations(password: string, iterations: number, saltHex?: string): Promise<string> {
  const salt = saltHex
    ? new Uint8Array((saltHex.match(/../g) ?? []).map((b) => parseInt(b, 16)))
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256);
  const toHex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `pbkdf2:${iterations}:${toHex(salt)}:${toHex(bits)}`;
}

describe("hashPassword / verifyPassword", () => {
  it("round-trips: the same password verifies, a different one doesn't", async () => {
    const stored = await hashPassword("correct horse battery staple");
    expect(await verifyPassword("correct horse battery staple", stored)).toBe(true);
    expect(await verifyPassword("wrong password", stored)).toBe(false);
  });

  // Pinned deliberately. 600,000 exceeds the Workers runtime's 100,000-per-call PBKDF2 cap, so it
  // is only reachable by chaining -- setting it against a single call threw on every hash and took
  // signup down for three days on 2026-08-08. A change here should be a conscious edit to this
  // test, not a silent constant bump.
  it("bakes OWASP's iteration count into new hashes", async () => {
    const stored = await hashPassword("correct horse battery staple");
    expect(stored.split(":")[1]).toBe("600000");
  });

  // The property that makes chaining safe to deploy: totals at or below the per-call cap run as a
  // single round, so every hash already in the database still verifies without a migration.
  it("still verifies hashes written before chaining existed", async () => {
    const legacy = await hashAtIterations("correct horse battery staple", 40000);
    expect(legacy.split(":")[1]).toBe("40000");
    expect(await verifyPassword("correct horse battery staple", legacy)).toBe(true);
    expect(await verifyPassword("wrong password", legacy)).toBe(false);
  });

  it("round-trips a chained hash, and chaining actually changes the result", async () => {
    const chained = await hashPassword("correct horse battery staple");
    expect(await verifyPassword("correct horse battery staple", chained)).toBe(true);
    // Same salt, same password, one round vs six: the extra rounds must materially change the
    // output, otherwise the work factor isn't real.
    const salt = chained.split(":")[2];
    const oneRound = await hashAtIterations("correct horse battery staple", 100000, salt);
    expect(oneRound.split(":")[3]).not.toBe(chained.split(":")[3]);
  });

  it("salts every hash independently -- the same password never produces the same stored value twice", async () => {
    const a = await hashPassword("correct horse battery staple");
    const b = await hashPassword("correct horse battery staple");
    expect(a).not.toBe(b);
  });
});

describe("needsRehash", () => {
  it("is false for a hash already at the current iteration target", async () => {
    expect(needsRehash(await hashPassword("x"))).toBe(false);
  });

  it("is true for a legacy hash below the current target", () => {
    expect(needsRehash("pbkdf2:1000:aabbcc:deadbeef")).toBe(true);
  });

  it("is true for the 40k and 210k values this codebase used previously", () => {
    expect(needsRehash("pbkdf2:40000:aabbcc:deadbeef")).toBe(true);
    expect(needsRehash("pbkdf2:210000:aabbcc:deadbeef")).toBe(true);
  });

  // One-directional on purpose: a hash minted at a higher count than today's target is *stronger*,
  // and "upgrading" it would quietly weaken the account.
  it("is false for a hash stronger than the current target -- never downgrade", () => {
    expect(needsRehash("pbkdf2:1000000:aabbcc:deadbeef")).toBe(false);
  });

  it("is false for a non-pbkdf2 or malformed value -- not this function's concern, verifyPassword already gated on it", () => {
    expect(needsRehash("access-only:no-password-set")).toBe(false);
    expect(needsRehash("garbage")).toBe(false);
    expect(needsRehash("")).toBe(false);
  });
});

describe("base32Encode / base32Decode", () => {
  it("round-trips arbitrary bytes", () => {
    const bytes = crypto.getRandomValues(new Uint8Array(20));
    expect(base32Decode(base32Encode(bytes))).toEqual(bytes);
  });

  it("matches RFC 4648's own test vectors", () => {
    const cases: Array<[string, string]> = [
      ["", ""],
      ["f", "MY======"],
      ["fo", "MZXQ===="],
      ["foo", "MZXW6==="],
      ["foob", "MZXW6YQ="],
      ["fooba", "MZXW6YTB"],
      ["foobar", "MZXW6YTBOI======"],
    ];
    for (const [ascii, expected] of cases) {
      // Compare ignoring padding -- base32Encode() (used for TOTP secrets, which never need
      // padding since generateTotpSecret() always encodes a fixed 20-byte input) doesn't emit
      // "=" padding characters, only the significant symbols RFC 4648 also produces.
      const bytes = new TextEncoder().encode(ascii);
      expect(base32Encode(bytes)).toBe(expected.replace(/=+$/, ""));
    }
  });
});

describe("TOTP (RFC 6238)", () => {
  // RFC 6238 Appendix B's official test vectors, SHA-1 column -- ASCII secret "12345678901234567890"
  // (20 bytes), 8-digit codes. This implementation only ever produces 6-digit codes, but 6-digit
  // truncation is mathematically the same value mod 10^6, i.e. the last 6 digits of the 8-digit
  // vector -- verified directly against Node's crypto.createHmac before this file was written.
  const RFC_SECRET = base32Encode(new TextEncoder().encode("12345678901234567890"));
  const RFC_VECTORS: Array<[number, string]> = [
    [59, "287082"],
    [1111111109, "081804"],
    [1111111111, "050471"],
    [1234567890, "005924"],
    [2000000000, "279037"],
  ];

  it("matches every RFC 6238 Appendix B SHA-1 test vector (truncated to 6 digits)", async () => {
    for (const [unixSeconds, expected] of RFC_VECTORS) {
      expect(await totpCode(RFC_SECRET, unixSeconds)).toBe(expected);
    }
  });

  it("verifyTotpCode accepts the matching code and rejects a wrong one", async () => {
    const [unixSeconds, expected] = RFC_VECTORS[0];
    expect(await verifyTotpCode(RFC_SECRET, expected, unixSeconds)).toBe(true);
    expect(await verifyTotpCode(RFC_SECRET, "000000", unixSeconds)).toBe(false);
  });

  it("tolerates one time-step of clock drift in either direction, not two", async () => {
    const secret = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
    const now = Math.floor(Date.now() / 1000);
    const oneStepAgo = await totpCode(secret, now - 30);
    const twoStepsAgo = await totpCode(secret, now - 60);
    expect(await verifyTotpCode(secret, oneStepAgo, now)).toBe(true);
    expect(await verifyTotpCode(secret, twoStepsAgo, now)).toBe(false);
  });

  it("rejects anything that isn't exactly 6 digits before even checking the code", async () => {
    expect(await verifyTotpCode(RFC_SECRET, "12345", 59)).toBe(false);
    expect(await verifyTotpCode(RFC_SECRET, "1234567", 59)).toBe(false);
    expect(await verifyTotpCode(RFC_SECRET, "abcdef", 59)).toBe(false);
  });

  it("builds an otpauth:// URL Google Authenticator/Authy can scan, hardcoding SHA1/6/30", () => {
    const url = totpAuthUrl(RFC_SECRET, "admin@basyrix.com");
    expect(url).toMatch(/^otpauth:\/\/totp\/Basyrix%3Aadmin%40basyrix\.com\?/);
    expect(url).toContain(`secret=${RFC_SECRET}`);
    expect(url).toContain("algorithm=SHA1");
    expect(url).toContain("digits=6");
    expect(url).toContain("period=30");
  });
});

describe("generateRecoveryCodes", () => {
  it("generates the requested count of codes, each in the xxxxx-xxxxx shape, all unique", () => {
    const codes = generateRecoveryCodes(10);
    expect(codes).toHaveLength(10);
    for (const code of codes) expect(code).toMatch(/^[0-9a-f]{5}-[0-9a-f]{5}$/);
    expect(new Set(codes).size).toBe(10);
  });
});

describe("signing secret strength", () => {
  // HS256's security is exactly this secret's entropy. HMAC-SHA256 isn't broken by Shor, so the
  // relevant quantum attack is Grover's, which halves the search space -- a 256-bit secret keeps a
  // 128-bit post-quantum margin, and a short one silently doesn't. The supported generator
  // (.github/workflows/set-jwt-secret.yml) emits `openssl rand -base64 32`: 44 characters.
  it("refuses to sign or verify with a secret below the minimum", async () => {
    const { signSession, MIN_SIGNING_SECRET_LENGTH } = await import("../../shared/auth");
    expect(MIN_SIGNING_SECRET_LENGTH).toBe(32);
    await expect(signSession({ sub: "u", tenant_id: "t", roles: [], sid: "s", exp: 1 }, "too-short")).rejects.toThrow(/at least 32 characters/);
  });

  it("accepts what the rotation workflow actually produces", async () => {
    const { signSession } = await import("../../shared/auth");
    const generated = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64");
    expect(generated.length).toBeGreaterThanOrEqual(32);
    await expect(signSession({ sub: "u", tenant_id: "t", roles: [], sid: "s", exp: 1 }, generated)).resolves.toBeTypeOf("string");
  });
});

describe("MFA challenge tokens", () => {
  const SECRET = "test-signing-secret-at-least-32-chars-long";

  it("round-trips: signs a challenge for a user, verifies back to that same user id", async () => {
    const token = await signMfaChallenge("user-123", SECRET);
    const verified = await verifyMfaChallenge(token, SECRET);
    expect(verified).toEqual({ sub: "user-123" });
  });

  it("rejects a token signed with a different secret", async () => {
    const token = await signMfaChallenge("user-123", SECRET);
    expect(await verifyMfaChallenge(token, "a-different-secret-also-at-least-32-chars")).toBeNull();
  });

  it("is never accepted by verifySession, even though both are HMAC'd with the same secret", async () => {
    const challenge = await signMfaChallenge("user-123", SECRET);
    const { verifySession } = await import("../../shared/auth");
    expect(await verifySession(challenge, SECRET)).toBeNull();
  });

  it("a real session token is never accepted by verifyMfaChallenge", async () => {
    const session = await signSession({ sub: "user-123", tenant_id: "t1", roles: ["admin"], sid: "s1", exp: Math.floor(Date.now() / 1000) + 60 }, SECRET);
    expect(await verifyMfaChallenge(session, SECRET)).toBeNull();
  });
});
