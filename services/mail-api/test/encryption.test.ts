import { describe, expect, it } from "vitest";
import {
  PASSCODE_KDF_ITERATIONS,
  describeMode,
  generatePasscode,
  generateSecureLinkToken,
  hashSecureLinkToken,
  isEncryptionMode,
  keyFingerprint,
  validateEnvelope,
  type SealedEnvelope,
} from "../src/encryption";

function envelope(overrides: Partial<SealedEnvelope> = {}): unknown {
  return {
    version: 1,
    algorithm: "AES-256-GCM",
    iv: "AAAAAAAAAAAAAAAA",
    ciphertext: "Y2lwaGVydGV4dA==",
    recipients: [
      {
        address: "someone@example.com",
        method: "passcode",
        wrapped_key: "d3JhcHBlZA==",
        kdf: { algorithm: "PBKDF2-SHA256", salt: "c2FsdA==", iterations: PASSCODE_KDF_ITERATIONS },
      },
    ],
    ...overrides,
  };
}

describe("validateEnvelope", () => {
  it("accepts a well-formed passcode envelope", () => {
    expect(() => validateEnvelope(envelope())).not.toThrow();
  });

  it("accepts a public-key slot without KDF parameters", () => {
    expect(() =>
      validateEnvelope(
        envelope({ recipients: [{ address: "a@b.com", method: "public-key", wrapped_key: "d3JhcHBlZA==", key_fingerprint: "AAAA" }] })
      )
    ).not.toThrow();
  });

  it("rejects an unknown version, so a future format cannot be stored as if understood", () => {
    expect(() => validateEnvelope(envelope({ version: 2 as 1 }))).toThrow(/version/i);
  });

  it("rejects an algorithm we do not implement", () => {
    expect(() => validateEnvelope(envelope({ algorithm: "AES-128-CBC" as "AES-256-GCM" }))).toThrow(/algorithm/i);
  });

  it("rejects an envelope with no recipients -- nobody could ever open it", () => {
    expect(() => validateEnvelope(envelope({ recipients: [] }))).toThrow(/at least one recipient/i);
  });

  it("rejects non-base64 ciphertext rather than storing something undecryptable", () => {
    expect(() => validateEnvelope(envelope({ ciphertext: "not base64!!" }))).toThrow(/base64/i);
  });

  /**
   * The security-relevant case. A hostile or buggy client could otherwise hand us a slot whose
   * KDF cost makes the passcode cheap to grind offline against the stored envelope, and we would
   * store it and present the message as encrypted.
   */
  it("rejects a passcode slot that weakens the KDF below the floor", () => {
    expect(() =>
      validateEnvelope(
        envelope({
          recipients: [
            {
              address: "a@b.com",
              method: "passcode",
              wrapped_key: "d3JhcHBlZA==",
              kdf: { algorithm: "PBKDF2-SHA256", salt: "c2FsdA==", iterations: 1000 },
            },
          ],
        })
      )
    ).toThrow(/iterations/i);
  });

  it("rejects a passcode slot with no KDF parameters at all", () => {
    expect(() =>
      validateEnvelope(envelope({ recipients: [{ address: "a@b.com", method: "passcode", wrapped_key: "d3JhcHBlZA==" }] }))
    ).toThrow(/PBKDF2/i);
  });

  it("rejects a recipient slot with no usable address", () => {
    expect(() =>
      validateEnvelope(envelope({ recipients: [{ address: "not-an-address", method: "passcode", wrapped_key: "d3JhcHBlZA==" }] }))
    ).toThrow(/address/i);
  });
});

describe("secure link tokens", () => {
  it("mints distinct, URL-safe tokens", () => {
    const tokens = new Set(Array.from({ length: 200 }, () => generateSecureLinkToken()));
    expect(tokens.size).toBe(200);
    for (const token of tokens) expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it("hashes deterministically, so lookup by hash works and the token is never stored", async () => {
    const token = generateSecureLinkToken();
    const first = await hashSecureLinkToken(token);
    expect(await hashSecureLinkToken(token)).toBe(first);
    expect(first).toMatch(/^[0-9a-f]{64}$/);
    expect(first).not.toContain(token);
  });
});

describe("generatePasscode", () => {
  it("avoids characters that are misread aloud or mistyped (0/O, 1/I/L, U)", () => {
    for (let i = 0; i < 100; i += 1) {
      expect(generatePasscode()).toMatch(/^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{5}-[23456789ABCDEFGHJKMNPQRSTVWXYZ]{5}$/);
    }
  });
});

describe("keyFingerprint", () => {
  it("is stable across PEM armour and whitespace differences", async () => {
    const body = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestkeymaterial";
    const armoured = `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----`;
    expect(await keyFingerprint(armoured)).toBe(await keyFingerprint(body));
  });

  it("renders as readable hex groups, so it can be compared out loud", async () => {
    expect(await keyFingerprint("MIIBIjANBgkq")).toMatch(/^([0-9A-F]{4} ){9}[0-9A-F]{4}$/);
  });
});

describe("describeMode", () => {
  it("stops claiming a label is enforced when the provider cannot enforce it", () => {
    expect(describeMode("label", true).enforcedElsewhere).toBe(true);
    expect(describeMode("label", false).enforcedElsewhere).toBe(false);
  });

  it("marks only the genuinely end-to-end modes as such", () => {
    expect(describeMode("portal", false).endToEnd).toBe(true);
    expect(describeMode("smime", false).endToEnd).toBe(true);
    expect(describeMode("pgp", false).endToEnd).toBe(true);
    expect(describeMode("none", false).endToEnd).toBe(false);
    expect(describeMode("label", true).endToEnd).toBe(false);
  });
});

describe("isEncryptionMode", () => {
  it("accepts the known modes and nothing else", () => {
    expect(isEncryptionMode("portal")).toBe(true);
    expect(isEncryptionMode("rot13")).toBe(false);
    expect(isEncryptionMode(undefined)).toBe(false);
  });
});
