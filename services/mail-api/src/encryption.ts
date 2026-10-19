/**
 * Message confidentiality.
 *
 * Four modes, chosen per message in the composer. They are not alternatives to each other so much
 * as answers to different questions about who the recipient is and what their mail client can do:
 *
 * | mode     | recipient needs          | who can read the plaintext       | 365 story                     |
 * |----------|--------------------------|----------------------------------|-------------------------------|
 * | `none`   | nothing                  | anyone with the mailbox + TLS    | ordinary mail                 |
 * | `portal` | a browser                | recipient only                   | survives any gateway          |
 * | `smime`  | an S/MIME cert           | recipient only                   | Outlook/OWA native            |
 * | `pgp`    | an OpenPGP key           | recipient only                   | needs a client add-in         |
 * | `label`  | to be inside the tenant  | tenant + MIP policy holders      | Purview enforces it           |
 *
 * ## What is actually end-to-end here
 *
 * `portal` is, genuinely. The content encryption key (CEK) is generated in the composer's browser
 * by `crypto.subtle`, the body and the attachment manifest are sealed with AES-256-GCM, and only
 * the ciphertext plus per-recipient *wrapped* copies of the CEK ever reach this Worker. There is no
 * code path here that can unwrap one: this module stores envelopes, mints and redeems the links
 * that address them, and enforces expiry and open-count. It cannot decrypt them, which is the
 * property that makes it worth doing rather than "encrypted" meaning "we hold your keys".
 *
 * That is the same shape as Microsoft Purview Message Encryption (OME): the recipient receives a
 * link rather than the content, authenticates, and reads in a portal. The difference is only where
 * the portal lives, which is why a `portal` message written today keeps working unchanged after the
 * 365 cutover -- the delivery provider changes underneath it, the envelope does not.
 *
 * `smime` and `pgp` store the recipient's certificate/key and build the correct MIME structure
 * (see mime.ts). The CMS/PKCS#7 and OpenPGP packet encoding itself is performed in the browser by
 * the composer, for the same reason as above -- a server that assembles the enveloped-data has to
 * hold the plaintext to do it.
 *
 * `label` applies a Purview sensitivity label. Under the `graph` provider that is a real label
 * applied by Microsoft Information Protection, and the encryption and usage rights are enforced by
 * the tenant's own policy. Under the `cloudflare` provider there is no MIP service to enforce
 * anything, so the label is recorded as a header and as message metadata and nothing more -- it is
 * honest classification, not enforcement, and `describeMode` says so to the caller.
 */

import { validatePqcEnvelope } from './pqc';
export type EncryptionMode = "none" | "portal" | "smime" | "pgp" | "label";

export const ENCRYPTION_MODES: readonly EncryptionMode[] = ["none", "portal", "smime", "pgp", "label"];

export function isEncryptionMode(value: unknown): value is EncryptionMode {
  return typeof value === "string" && (ENCRYPTION_MODES as readonly string[]).includes(value);
}

export interface ModeDescription {
  mode: EncryptionMode;
  label: string;
  /** True when the plaintext provably never reaches this server. */
  endToEnd: boolean;
  /** True when something outside this codebase enforces the protection (MIP, the recipient's
   * client). Drives the honest "classified, not enforced" warning in the composer. */
  enforcedElsewhere: boolean;
  requires: string | null;
  summary: string;
}

const MODE_DESCRIPTIONS: Record<EncryptionMode, ModeDescription> = {
  none: {
    mode: "none",
    label: "No encryption",
    endToEnd: false,
    enforcedElsewhere: false,
    requires: null,
    summary: "Ordinary mail, protected in transit by TLS only. Readable by both mail providers.",
  },
  portal: {
    mode: "portal",
    label: "Basyrix Secure Portal",
    endToEnd: true,
    enforcedElsewhere: false,
    requires: "A browser. Nothing installed.",
    summary:
      "Sealed with AES-256-GCM in your browser. The recipient gets a link, not the content. Works for any recipient on any provider, and survives gateways that rewrite mail. Equivalent to Purview Message Encryption.",
  },
  smime: {
    mode: "smime",
    label: "S/MIME",
    endToEnd: true,
    enforcedElsewhere: false,
    requires: "The recipient's S/MIME certificate, registered in the key ring.",
    summary: "Standard enveloped mail. Opens natively in Outlook, OWA and Apple Mail with no portal step.",
  },
  pgp: {
    mode: "pgp",
    label: "PGP/MIME",
    endToEnd: true,
    enforcedElsewhere: false,
    requires: "The recipient's OpenPGP public key, registered in the key ring.",
    summary: "RFC 3156 encrypted mail. Expected by most security researchers and CERT teams; needs an add-in in Outlook.",
  },
  label: {
    mode: "label",
    label: "Sensitivity label",
    endToEnd: false,
    enforcedElsewhere: true,
    requires: "Microsoft 365 with Purview Information Protection, for the label to be enforced.",
    summary:
      "Classifies the message with a Purview sensitivity label. Under Microsoft 365 the label's encryption and usage rights are enforced by MIP. Until 365 is connected the label is recorded and travels as a header, but nothing enforces it.",
  },
};

export function describeMode(mode: EncryptionMode, providerSupportsLabels: boolean): ModeDescription {
  const description = MODE_DESCRIPTIONS[mode];
  if (mode === "label" && !providerSupportsLabels) {
    return { ...description, enforcedElsewhere: false };
  }
  return description;
}

export function describeAllModes(providerSupportsLabels: boolean): ModeDescription[] {
  return ENCRYPTION_MODES.map((mode) => describeMode(mode, providerSupportsLabels));
}

// ---------------------------------------------------------------------------------------------
// Envelope
// ---------------------------------------------------------------------------------------------

/**
 * How one recipient gets at the content encryption key. Exactly one of these per recipient.
 *
 * - `public-key`: the CEK wrapped to a key we hold for that address (RSA-OAEP-256 or ECDH P-256).
 *   Nothing is shared out of band; the recipient's private key unwraps it.
 * - `passcode`: the CEK wrapped with a key derived from a passcode via PBKDF2-SHA256. The passcode
 *   is shown to the *sender* once and delivered by them over a second channel. This is the path for
 *   an external recipient we have no key for, and it is why `portal` works for anyone.
 */
export interface RecipientKeySlot {
  address: string;
  method: "public-key" | "passcode" | "pq-hpke" | "secret-256";
  enc?: string;
  salt?: string;
  iv?: string;
  signature?: string;
  /** Base64. The CEK, encrypted. */
  wrapped_key: string;
  /** Fingerprint of the public key used, when `method` is "public-key". */
  key_fingerprint?: string;
  /** PBKDF2 parameters, when `method` is "passcode". Recorded so the redeeming page can derive the
   * same key without us having to version the algorithm in two places. */
  kdf?: { algorithm: "PBKDF2-SHA256"; salt: string; iterations: number };
}

export interface SealedEnvelope {
  version: 1 | 2;
  suite?: string;
  message_id?: string;
  sender?: { address: string; public_key: string; fingerprint: string };
  signature?: string;
  algorithm: "AES-256-GCM";
  /** Base64 of the 12-byte GCM nonce. */
  iv: string;
  /** Base64 ciphertext of the JSON `{ subject, body_html, body_text, media: [...] }` payload. */
  ciphertext: string;
  recipients: RecipientKeySlot[];
}

/** PBKDF2 cost for passcode-wrapped slots. Stated here so the composer and any future re-wrap path
 * agree, and high enough to make a 10-character passcode expensive to grind offline against a
 * stolen envelope. */
export const PASSCODE_KDF_ITERATIONS = 310_000;

export class EncryptionError extends Error {
  constructor(message: string, readonly status = 400) {
    super(message);
    this.name = "EncryptionError";
  }
}

const MAX_CIPHERTEXT_LENGTH = 8_000_000; // ~6MB of plaintext after base64 expansion

/**
 * Structural validation of an envelope the browser produced. This is a "did the composer send us
 * something coherent" check, not a cryptographic one -- we cannot verify a ciphertext we cannot
 * decrypt. Its real job is to stop a malformed or truncated envelope being *stored*, because the
 * failure would otherwise surface much later, to the recipient, as an undiagnosable decrypt error.
 */
export function validateEnvelope(value: unknown): SealedEnvelope {
  if (typeof value !== "object" || value === null) throw new EncryptionError("envelope must be an object");
  const envelope = value as Partial<SealedEnvelope>;

  if (envelope.version === 2) {
    try { validatePqcEnvelope(value); return value as SealedEnvelope; }
    catch { throw new EncryptionError('invalid version-2 encrypted envelope'); }
  }

  if (envelope.version !== 1) throw new EncryptionError("unsupported envelope version");
  if (envelope.algorithm !== "AES-256-GCM") throw new EncryptionError("unsupported envelope algorithm");
  if (typeof envelope.iv !== "string" || !isBase64(envelope.iv)) throw new EncryptionError("envelope iv must be base64");
  if (typeof envelope.ciphertext !== "string" || !isBase64(envelope.ciphertext)) {
    throw new EncryptionError("envelope ciphertext must be base64");
  }
  if (envelope.ciphertext.length > MAX_CIPHERTEXT_LENGTH) throw new EncryptionError("encrypted message is too large", 413);
  if (!Array.isArray(envelope.recipients) || envelope.recipients.length === 0) {
    throw new EncryptionError("envelope must name at least one recipient");
  }

  for (const slot of envelope.recipients) {
    if (typeof slot?.address !== "string" || !slot.address.includes("@")) {
      throw new EncryptionError("every recipient slot needs an address");
    }
    if (slot.method !== "public-key" && slot.method !== "passcode") {
      throw new EncryptionError(`unknown key wrapping method for ${slot.address}`);
    }
    if (typeof slot.wrapped_key !== "string" || !isBase64(slot.wrapped_key)) {
      throw new EncryptionError(`wrapped key for ${slot.address} must be base64`);
    }
    if (slot.method === "passcode") {
      const kdf = slot.kdf;
      if (!kdf || kdf.algorithm !== "PBKDF2-SHA256" || typeof kdf.salt !== "string" || !isBase64(kdf.salt)) {
        throw new EncryptionError(`passcode slot for ${slot.address} needs PBKDF2-SHA256 parameters`);
      }
      // A slot claiming a low iteration count is the one way a hostile client could weaken an
      // envelope we then store and vouch for, so it is rejected rather than normalised.
      if (!Number.isInteger(kdf.iterations) || kdf.iterations < PASSCODE_KDF_ITERATIONS) {
        throw new EncryptionError(`passcode slot for ${slot.address} must use at least ${PASSCODE_KDF_ITERATIONS} KDF iterations`);
      }
    }
  }

  return envelope as SealedEnvelope;
}

function isBase64(value: string): boolean {
  return value.length > 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(value.replace(/\s/g, ""));
}

// ---------------------------------------------------------------------------------------------
// Secure links
// ---------------------------------------------------------------------------------------------

/** 32 bytes of CSPRNG output, base64url. Long enough that the links are not enumerable, which
 * matters because possession of the link is one of the two factors for a passcode-wrapped message. */
export function generateSecureLinkToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return base64Url(bytes);
}

/**
 * Only the hash is stored. A D1 read replica, a backup, or a support engineer looking at the table
 * therefore cannot mint a working link -- same reasoning as the API-key and password-reset-token
 * handling in services/shared/auth.
 */
export async function hashSecureLinkToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** New passcodes carry 256 uniformly random bits. PBKDF2 cannot turn the old
 * roughly 48-bit generated codes into high-entropy keys. Existing envelopes keep
 * their recorded KDF and passcode unchanged and remain decryptable. */
export function generatePasscode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
  return hex.match(/.{8}/g)!.join("-");
}

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Fingerprint of a registered public key, rendered the way GnuPG and Outlook both show one, so it
 * can be read out and compared against what the holder sees on their side. */
export async function keyFingerprint(publicKey: string): Promise<string> {
  const normalized = publicKey.replace(/-----(BEGIN|END)[^-]+-----/g, "").replace(/\s+/g, "");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(normalized));
  return [...new Uint8Array(digest)]
    .slice(0, 20)
    .map((byte) => byte.toString(16).padStart(2, "0").toUpperCase())
    .join("")
    .replace(/(.{4})/g, "$1 ")
    .trim();
}
