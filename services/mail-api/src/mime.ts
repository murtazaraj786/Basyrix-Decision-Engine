/**
 * RFC 5322 / MIME assembly for outbound mail.
 *
 * The structure this builds is the one that makes a multimedia message actually render in Outlook,
 * Gmail and Apple Mail rather than arriving as a wall of attachments:
 *
 *     multipart/mixed                 <- only when there are ordinary attachments
 *       multipart/related             <- only when there is inline media
 *         multipart/alternative
 *           text/plain                <- always, for text clients and spam scoring
 *           text/html                 <- the composed body
 *         image/png; Content-ID: <..> <- referenced by <img src="cid:..">
 *         video/mp4; Content-ID: <..>
 *       application/pdf               <- a real attachment
 *
 * Each wrapper is omitted when it would hold a single child, because a `multipart/related` with one
 * part inside it is the specific malformation that makes Outlook show an empty message body.
 *
 * Why build this by hand: Cloudflare Email Service's `send()` takes `text`/`html` for simple mail,
 * but inline `cid:` references and S/MIME or PGP structures cannot be expressed that way -- they
 * need real MIME with real Content-IDs and, for the encrypted modes, exact content types and
 * parameter ordering that a convenience API will not emit.
 */

export interface MimeMediaPart {
  /** The `cid:` value the HTML body references, without angle brackets. */
  content_id: string;
  filename: string;
  content_type: string;
  /** Base64 of the part's bytes, already encoded. */
  content_base64: string;
  disposition: "inline" | "attachment";
}

export interface MimeMessageInput {
  from: string;
  to: string[];
  cc?: string[];
  bcc?: string[];
  subject: string;
  body_text: string;
  body_html?: string;
  media?: MimeMediaPart[];
  /** Extra headers -- `In-Reply-To`, `References`, and the sensitivity-label headers. */
  headers?: Record<string, string>;
}

const CRLF = "\r\n";

/** Boundaries must not occur in any part's body. A random suffix makes that collision negligible
 * rather than merely unlikely, which matters because a colliding boundary truncates the message at
 * exactly the point the collision occurs -- silently, and only for that one message. */
function boundary(tag: string): string {
  const random = crypto.getRandomValues(new Uint8Array(12));
  const suffix = [...random].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  return `----=_Basyrix_${tag}_${suffix}`;
}

/**
 * RFC 2047 encoded-word, applied only when needed. A subject containing an emoji or a non-Latin
 * name is the common case this exists for; leaving it raw produces mojibake in Outlook specifically.
 */
export function encodeHeaderValue(value: string): string {
  // eslint-disable-next-line no-control-regex
  if (!/[^\x20-\x7e]/.test(value)) return value;
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return `=?UTF-8?B?${btoa(binary)}?=`;
}

/** Base64 wrapped at 76 characters, as RFC 2045 requires. Unwrapped base64 is accepted by most
 * clients and rejected by some older gateways, which is exactly the population that still runs in
 * the environments this sells into. */
function wrapBase64(value: string): string {
  return (value.replace(/\s/g, "").match(/.{1,76}/g) ?? []).join(CRLF);
}

/**
 * Quoted-printable for text parts. Base64 would be simpler, but a base64-encoded text/plain part
 * is a modest spam-score penalty and makes the message unreadable in a raw-source view, which is
 * the first thing anyone does when debugging a delivery problem.
 */
function quotedPrintable(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let out = "";
  let lineLength = 0;

  const push = (chunk: string) => {
    if (lineLength + chunk.length > 75) {
      out += `=${CRLF}`;
      lineLength = 0;
    }
    out += chunk;
    lineLength += chunk.length;
  };

  for (let index = 0; index < bytes.length; index += 1) {
    const byte = bytes[index];
    if (byte === 0x0d && bytes[index + 1] === 0x0a) {
      out += CRLF;
      lineLength = 0;
      index += 1;
    } else if (byte === 0x0a) {
      out += CRLF;
      lineLength = 0;
    } else if (byte === 0x3d) {
      push("=3D");
    } else if (byte >= 0x20 && byte <= 0x7e) {
      push(String.fromCharCode(byte));
    } else if (byte === 0x09) {
      push("=09");
    } else {
      push(`=${byte.toString(16).padStart(2, "0").toUpperCase()}`);
    }
  }
  return out;
}

function textPart(contentType: string, body: string): string {
  return [
    `Content-Type: ${contentType}; charset=UTF-8`,
    "Content-Transfer-Encoding: quoted-printable",
    "",
    quotedPrintable(body),
  ].join(CRLF);
}

function mediaPart(part: MimeMediaPart): string {
  const lines = [
    `Content-Type: ${part.content_type}; name="${part.filename.replace(/"/g, "")}"`,
    "Content-Transfer-Encoding: base64",
    `Content-Disposition: ${part.disposition}; filename="${part.filename.replace(/"/g, "")}"`,
  ];
  // Only inline parts carry a Content-ID. Giving an ordinary attachment one makes Outlook hide it
  // from the attachment list on the assumption something in the body references it.
  if (part.disposition === "inline") lines.push(`Content-ID: <${part.content_id}>`);
  lines.push("", wrapBase64(part.content_base64));
  return lines.join(CRLF);
}

function multipart(subtype: string, parts: string[], extraParams = ""): { headers: string; body: string } {
  const mark = boundary(subtype.toUpperCase());
  const body = [
    ...parts.map((part) => `--${mark}${CRLF}${part}`),
    `--${mark}--`,
  ].join(CRLF);
  return { headers: `Content-Type: multipart/${subtype}; boundary="${mark}"${extraParams}`, body };
}

/** Builds the complete RFC 5322 message, headers included, ready to hand to a transport. */
export function buildMimeMessage(input: MimeMessageInput): string {
  const media = input.media ?? [];
  const inline = media.filter((part) => part.disposition === "inline");
  const attachments = media.filter((part) => part.disposition === "attachment");

  // --- innermost: the body itself ---
  let contentHeaders: string;
  let contentBody: string;

  if (input.body_html) {
    const alternative = multipart("alternative", [
      textPart("text/plain", input.body_text),
      textPart("text/html", input.body_html),
    ]);
    contentHeaders = alternative.headers;
    contentBody = alternative.body;
  } else {
    contentHeaders = "Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable";
    contentBody = quotedPrintable(input.body_text);
  }

  // --- multipart/related, wrapping the body with the parts its HTML references by cid: ---
  if (inline.length > 0) {
    const related = multipart(
      "related",
      [`${contentHeaders}${CRLF}${CRLF}${contentBody}`, ...inline.map(mediaPart)],
      '; type="multipart/alternative"'
    );
    contentHeaders = related.headers;
    contentBody = related.body;
  }

  // --- multipart/mixed, wrapping all of the above with genuine attachments ---
  if (attachments.length > 0) {
    const mixed = multipart("mixed", [
      `${contentHeaders}${CRLF}${CRLF}${contentBody}`,
      ...attachments.map(mediaPart),
    ]);
    contentHeaders = mixed.headers;
    contentBody = mixed.body;
  }

  const headers = [
    `From: ${input.from}`,
    `To: ${input.to.join(", ")}`,
    ...(input.cc?.length ? [`Cc: ${input.cc.join(", ")}`] : []),
    `Subject: ${encodeHeaderValue(input.subject)}`,
    `Message-ID: <${crypto.randomUUID()}@basyrix.com>`,
    `Date: ${new Date().toUTCString()}`,
    "MIME-Version: 1.0",
    ...Object.entries(input.headers ?? {}).map(([name, value]) => `${name}: ${encodeHeaderValue(value)}`),
    contentHeaders,
  ];

  return `${headers.join(CRLF)}${CRLF}${CRLF}${contentBody}${CRLF}`;
}

/**
 * S/MIME enveloped-data, per RFC 8551. The PKCS#7 blob is produced by the composer in the browser
 * (see encryption.ts on why the server must not be able to build it) and arrives here already
 * base64-encoded; this wraps it in the headers Outlook and OWA look for.
 *
 * `smime-type=enveloped-data` and the `.p7m` filename are both load-bearing: Outlook dispatches on
 * the parameter, and several gateways dispatch on the extension.
 */
export function buildSmimeMessage(input: {
  from: string;
  to: string[];
  cc?: string[];
  subject: string;
  pkcs7_base64: string;
  headers?: Record<string, string>;
}): string {
  return [
    `From: ${input.from}`,
    `To: ${input.to.join(", ")}`,
    ...(input.cc?.length ? [`Cc: ${input.cc.join(", ")}`] : []),
    `Subject: ${encodeHeaderValue(input.subject)}`,
    `Message-ID: <${crypto.randomUUID()}@basyrix.com>`,
    `Date: ${new Date().toUTCString()}`,
    "MIME-Version: 1.0",
    ...Object.entries(input.headers ?? {}).map(([name, value]) => `${name}: ${encodeHeaderValue(value)}`),
    'Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"',
    "Content-Transfer-Encoding: base64",
    'Content-Disposition: attachment; filename="smime.p7m"',
    "",
    wrapBase64(input.pkcs7_base64),
    "",
  ].join(CRLF);
}

/**
 * PGP/MIME, per RFC 3156. The two-part `multipart/encrypted` structure with the
 * `application/pgp-encrypted` version part first is what distinguishes this from inline "PGP in the
 * body text", which modern clients no longer reliably detect.
 */
export function buildPgpMessage(input: {
  from: string;
  to: string[];
  cc?: string[];
  subject: string;
  pgp_armored: string;
  headers?: Record<string, string>;
}): string {
  const mark = boundary("PGP");
  return [
    `From: ${input.from}`,
    `To: ${input.to.join(", ")}`,
    ...(input.cc?.length ? [`Cc: ${input.cc.join(", ")}`] : []),
    `Subject: ${encodeHeaderValue(input.subject)}`,
    `Message-ID: <${crypto.randomUUID()}@basyrix.com>`,
    `Date: ${new Date().toUTCString()}`,
    "MIME-Version: 1.0",
    ...Object.entries(input.headers ?? {}).map(([name, value]) => `${name}: ${encodeHeaderValue(value)}`),
    `Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary="${mark}"`,
    "",
    `--${mark}`,
    "Content-Type: application/pgp-encrypted",
    "Content-Description: PGP/MIME version identification",
    "",
    "Version: 1",
    "",
    `--${mark}`,
    'Content-Type: application/octet-stream; name="encrypted.asc"',
    "Content-Description: OpenPGP encrypted message",
    'Content-Disposition: inline; filename="encrypted.asc"',
    "",
    input.pgp_armored.trim(),
    "",
    `--${mark}--`,
    "",
  ].join(CRLF);
}
