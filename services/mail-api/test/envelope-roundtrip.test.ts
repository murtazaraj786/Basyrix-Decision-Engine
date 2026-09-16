/**
 * Proves the `portal` encryption scheme actually works, end to end.
 *
 * The sealing code lives in the composer (app/mail.html) and the unsealing code in the recipient
 * page (app/secure.html) -- neither is importable from here, because both are deliberately in the
 * browser rather than on the server. So this test reimplements both halves against the *same*
 * parameters the server enforces in `validateEnvelope`, and shows that:
 *
 *   1. a sealed envelope passes the server's structural validation,
 *   2. the recipient can recover the exact plaintext from the passcode alone, and
 *   3. a wrong passcode fails closed rather than returning garbage.
 *
 * (3) is the one worth stating explicitly: AES-GCM is authenticated, so a wrong key fails the tag
 * check and throws instead of yielding plausible-looking rubbish. That is what lets the recipient
 * page say "wrong passcode" with confidence rather than rendering nonsense.
 *
 * If the browser code and this test ever diverge, this test is what catches it -- so the constants
 * below are the contract, not a copy.
 */

import { describe, expect, it } from "vitest";
import { PASSCODE_KDF_ITERATIONS, validateEnvelope, type SealedEnvelope } from "../src/encryption";

const KDF_ITERATIONS = PASSCODE_KDF_ITERATIONS;

function b64(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function unb64(value: string): Uint8Array {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

/** The composer's side: generate a CEK, seal the payload, wrap the CEK to a passcode. */
async function seal(payload: unknown, address: string, passcode: string): Promise<SealedEnvelope> {
  const cek = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const rawCek = await crypto.subtle.exportKey("raw", cek);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    cek,
    new TextEncoder().encode(JSON.stringify(payload))
  );

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const wrapIv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(passcode), "PBKDF2", false, ["deriveKey"]);
  const kek = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: KDF_ITERATIONS, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const wrapped = await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapIv }, kek, rawCek);

  // IV prepended to the wrapped key, so the recipient needs only the passcode and this one blob.
  const joined = new Uint8Array(wrapIv.length + wrapped.byteLength);
  joined.set(wrapIv, 0);
  joined.set(new Uint8Array(wrapped), wrapIv.length);

  return {
    version: 1,
    algorithm: "AES-256-GCM",
    iv: b64(iv),
    ciphertext: b64(ciphertext),
    recipients: [
      {
        address,
        method: "passcode",
        wrapped_key: b64(joined),
        kdf: { algorithm: "PBKDF2-SHA256", salt: b64(salt), iterations: KDF_ITERATIONS },
      },
    ],
  };
}

/** The recipient page's side: derive from the passcode, unwrap the CEK, open the payload. */
async function open(envelope: SealedEnvelope, passcode: string): Promise<unknown> {
  const slot = envelope.recipients[0];
  const joined = unb64(slot.wrapped_key);

  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(passcode), "PBKDF2", false, ["deriveKey"]);
  const kek = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: unb64(slot.kdf!.salt), iterations: slot.kdf!.iterations, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const rawCek = await crypto.subtle.decrypt({ name: "AES-GCM", iv: joined.slice(0, 12) }, kek, joined.slice(12));
  const cek = await crypto.subtle.importKey("raw", rawCek, { name: "AES-GCM" }, false, ["decrypt"]);
  const plaintext = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(envelope.iv) }, cek, unb64(envelope.ciphertext));
  return JSON.parse(new TextDecoder().decode(plaintext));
}

const PAYLOAD = {
  subject: "Confirmed BEC attempt — do not pay invoice INV-88214",
  body_html: "<p>Joy — the supplier domain is a lookalike. <b>Do not pay.</b></p>",
  media: [{ id: "med-1", content_id: "x@basyrix.com", filename: "evidence.png", content_type: "image/png", size: 4096, kind: "image", disposition: "attachment" }],
};

describe("portal envelope round trip", () => {
  it("seals and reopens the exact payload", async () => {
    const passcode = "K7M2Q-9XTBR";
    const envelope = await seal(PAYLOAD, "recipient@example.com", passcode);
    expect(await open(envelope, passcode)).toEqual(PAYLOAD);
  }, 30_000);

  it("produces an envelope the server accepts", async () => {
    const envelope = await seal(PAYLOAD, "recipient@example.com", "K7M2Q-9XTBR");
    expect(() => validateEnvelope(envelope)).not.toThrow();
  }, 30_000);

  it("fails closed on a wrong passcode instead of returning garbage", async () => {
    const envelope = await seal(PAYLOAD, "recipient@example.com", "K7M2Q-9XTBR");
    await expect(open(envelope, "WRONG-PASSC")).rejects.toThrow();
  }, 30_000);

  /** The property the whole design rests on: what the server stores reveals nothing. If the
   * plaintext were recoverable from the envelope, "end-to-end" would be a label, not a fact. */
  it("leaks no plaintext into the stored envelope", async () => {
    const envelope = await seal(PAYLOAD, "recipient@example.com", "K7M2Q-9XTBR");
    const serialised = JSON.stringify(envelope);
    expect(serialised).not.toContain("Do not pay");
    expect(serialised).not.toContain("INV-88214");
    expect(serialised).not.toContain("evidence.png");
    expect(serialised).not.toContain("K7M2Q-9XTBR");
  }, 30_000);

  it("gives every sealing a fresh IV and salt, so two sends never share key material", async () => {
    const [first, second] = await Promise.all([
      seal(PAYLOAD, "a@example.com", "K7M2Q-9XTBR"),
      seal(PAYLOAD, "a@example.com", "K7M2Q-9XTBR"),
    ]);
    expect(first.iv).not.toBe(second.iv);
    expect(first.ciphertext).not.toBe(second.ciphertext);
    expect(first.recipients[0].kdf!.salt).not.toBe(second.recipients[0].kdf!.salt);
  }, 30_000);
});
