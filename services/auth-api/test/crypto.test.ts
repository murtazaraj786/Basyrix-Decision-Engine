import { describe, expect, it } from "vitest";
import { hashPassword, verifyPassword, needsRehash } from "../../shared/auth";

describe("hashPassword / verifyPassword", () => {
  it("round-trips: the same password verifies, a different one doesn't", async () => {
    const stored = await hashPassword("correct horse battery staple");
    expect(await verifyPassword("correct horse battery staple", stored)).toBe(true);
    expect(await verifyPassword("wrong password", stored)).toBe(false);
  });

  it("bakes today's target iteration count (600k, OWASP's PBKDF2-HMAC-SHA256 minimum) into new hashes", async () => {
    const stored = await hashPassword("correct horse battery staple");
    expect(stored.split(":")[1]).toBe("600000");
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

  it("is true for a legacy hash below the current target (e.g. the 40k Workers-Free-era value)", () => {
    expect(needsRehash("pbkdf2:40000:aabbcc:deadbeef")).toBe(true);
  });

  it("is true for the previous 210k target, now itself below the 600k target", () => {
    expect(needsRehash("pbkdf2:210000:aabbcc:deadbeef")).toBe(true);
  });

  it("is false for a non-pbkdf2 or malformed value -- not this function's concern, verifyPassword already gated on it", () => {
    expect(needsRehash("access-only:no-password-set")).toBe(false);
    expect(needsRehash("garbage")).toBe(false);
    expect(needsRehash("")).toBe(false);
  });
});
