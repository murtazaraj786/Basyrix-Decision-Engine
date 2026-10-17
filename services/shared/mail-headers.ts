/**
 * Display helpers for inbound mail headers, shared by auth-api (which records inbound mail) and
 * mail-api (which shows it). Dependency-free so both Workers can import it directly.
 *
 * Two problems they solve:
 *
 * - Cloudflare Email Routing's `message.from` is the SMTP envelope sender (the Return-Path), which
 *   bulk senders set to a bounce-handling address such as `bounces+123-ab=you@em7846.x.ai`. People
 *   expect the header `From:` (the address and name the sender chose), so that is what the portal
 *   shows. The envelope sender is still kept and shown as "via <domain>" when it differs, because
 *   for a security product the domain that actually delivered the message matters.
 * - Raw header values arrive RFC 2047 encoded (`=?UTF-8?Q?Verify_your=C2=A0Account?=`). Rows
 *   recorded before the header fix only have the raw value, so readers decode at display time.
 */

const ENCODED_WORD = /=\?([^?\s]+)\?([BbQq])\?([^?]*)\?=/g;

function bytesFromQ(text: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "_") out.push(0x20);
    else if (ch === "=" && /^[0-9A-Fa-f]{2}$/.test(text.slice(i + 1, i + 3))) {
      out.push(parseInt(text.slice(i + 1, i + 3), 16));
      i += 2;
    } else out.push(ch.charCodeAt(0) & 0xff);
  }
  return new Uint8Array(out);
}

function bytesFromB(text: string): Uint8Array {
  const clean = text.replace(/[^A-Za-z0-9+/=]/g, "");
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function decodeBytes(bytes: Uint8Array, charset: string): string {
  try {
    return new TextDecoder(charset.toLowerCase().replace(/\*.*$/, ""), { fatal: false, ignoreBOM: false }).decode(bytes);
  } catch {
    return new TextDecoder("utf-8").decode(bytes); // unknown charset label
  }
}

/** Decodes RFC 2047 encoded-words. Whitespace between two adjacent encoded-words is dropped, as
 * the RFC requires, so a subject split across several words reads as one string. Anything that
 * is not an encoded-word, or fails to decode, is returned unchanged. */
export function decodeMimeWords(value: string | null | undefined): string | null {
  if (value == null) return null;
  if (!value.includes("=?")) return value;
  const joined = value.replace(/(\?=)\s+(?==\?)/g, "$1");
  return joined.replace(ENCODED_WORD, (whole, charset: string, encoding: string, text: string) => {
    try {
      const bytes = encoding.toUpperCase() === "B" ? bytesFromB(text) : bytesFromQ(text);
      return decodeBytes(bytes, charset);
    } catch {
      return whole;
    }
  });
}

/** The address part of a single mailbox, lower-cased: `"Ann" <Ann@X.com>` -> `ann@x.com`. */
export function addressOf(value: string | null | undefined): string | null {
  if (!value) return null;
  const angle = value.match(/<([^<>\s]+@[^<>\s]+)>/);
  const bare = angle ? angle[1] : value.match(/[^\s<>"]+@[^\s<>"]+/)?.[0];
  return bare ? bare.trim().toLowerCase() : null;
}

/** The domain an address belongs to, lower-cased, or null. */
export function domainOf(address: string | null | undefined): string | null {
  const at = address ? address.lastIndexOf("@") : -1;
  return address && at > 0 ? address.slice(at + 1).toLowerCase() : null;
}

/** Parses a raw `From:` header value into a name and an address, decoding encoded-words.
 * Used when no structured parse (postal-mime) is available. */
export function parseFromHeader(raw: string | null | undefined): { name: string | null; address: string | null } {
  if (!raw) return { name: null, address: null };
  const address = addressOf(raw);
  let name: string | null = null;
  const lt = raw.indexOf("<");
  if (lt > 0) name = raw.slice(0, lt).trim().replace(/^"(.*)"$/, "$1").replace(/\\(.)/g, "$1").trim() || null;
  return { name: decodeMimeWords(name), address };
}

/**
 * What a message list or reader should show for the sender. Prefers the header From recorded at
 * ingest; falls back to the envelope sender for rows recorded before it was kept. `via` is the
 * envelope domain when it differs from the From domain (the Gmail-style "via" hint), else null.
 */
export function displaySender(row: {
  from_address: string;
  header_from_address?: string | null;
  header_from_name?: string | null;
}): { address: string; name: string | null; via: string | null } {
  const address = row.header_from_address || row.from_address;
  const name = decodeMimeWords(row.header_from_name ?? null);
  const fromDomain = domainOf(address);
  const envelopeDomain = domainOf(addressOf(row.from_address));
  const via = row.header_from_address && envelopeDomain && fromDomain && envelopeDomain !== fromDomain && !envelopeDomain.endsWith(`.${fromDomain}`)
    ? envelopeDomain
    : null;
  return { address, name: name || null, via };
}
