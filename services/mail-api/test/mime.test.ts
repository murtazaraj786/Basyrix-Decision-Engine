import { describe, expect, it } from "vitest";
import { buildMimeMessage, buildPgpMessage, buildSmimeMessage, encodeHeaderValue, type MimeMediaPart } from "../src/mime";

function inlineImage(id = "img1@basyrix.com"): MimeMediaPart {
  return { content_id: id, filename: "diagram.png", content_type: "image/png", content_base64: "aW1hZ2U=", disposition: "inline" };
}
function attachment(): MimeMediaPart {
  return { content_id: "att1@basyrix.com", filename: "report.pdf", content_type: "application/pdf", content_base64: "cGRm", disposition: "attachment" };
}

const base = { from: "soc@basyrix.com", to: ["analyst@example.com"], subject: "Status", body_text: "plain body" };

/** Pulls the value of the outermost Content-Type header -- the one that decides how a client
 * parses everything below it. */
function topContentType(message: string): string {
  const line = message.split("\r\n\r\n")[0].split("\r\n").find((header) => header.toLowerCase().startsWith("content-type:"));
  return line ?? "";
}

describe("buildMimeMessage structure", () => {
  it("sends a text-only message as a bare text/plain part, with no pointless multipart wrapper", () => {
    const message = buildMimeMessage(base);
    expect(topContentType(message)).toContain("text/plain");
    expect(message).not.toContain("multipart/");
  });

  it("wraps text and html in multipart/alternative", () => {
    const message = buildMimeMessage({ ...base, body_html: "<p>rich body</p>" });
    expect(topContentType(message)).toContain("multipart/alternative");
    expect(message).toContain("text/plain");
    expect(message).toContain("text/html");
  });

  /**
   * The structural rule that makes inline media render rather than arriving as loose files:
   * multipart/related wrapping the alternative, with the image as a sibling carrying a Content-ID
   * the HTML references.
   */
  it("wraps inline media in multipart/related with a Content-ID", () => {
    const message = buildMimeMessage({ ...base, body_html: '<p><img src="cid:img1@basyrix.com"></p>', media: [inlineImage()] });
    expect(topContentType(message)).toContain("multipart/related");
    expect(message).toContain("Content-ID: <img1@basyrix.com>");
    expect(message).toContain("Content-Disposition: inline");
  });

  it("wraps genuine attachments in multipart/mixed, outside the related part", () => {
    const message = buildMimeMessage({ ...base, body_html: "<p>hi</p>", media: [inlineImage(), attachment()] });
    expect(topContentType(message)).toContain("multipart/mixed");
    expect(message).toContain("multipart/related");
    expect(message).toContain('filename="report.pdf"');
  });

  /** An ordinary attachment carrying a Content-ID makes Outlook hide it from the attachment list,
   * assuming the body references it. */
  it("gives a Content-ID only to inline parts", () => {
    const message = buildMimeMessage({ ...base, body_html: "<p>hi</p>", media: [attachment()] });
    expect(message).toContain('filename="report.pdf"');
    expect(message).not.toContain("Content-ID: <att1@basyrix.com>");
  });

  it("emits distinct boundaries for nested multiparts, so neither truncates the other", () => {
    const message = buildMimeMessage({ ...base, body_html: "<p>hi</p>", media: [inlineImage(), attachment()] });
    const boundaries = [...message.matchAll(/boundary="([^"]+)"/g)].map((match) => match[1]);
    expect(boundaries.length).toBeGreaterThanOrEqual(3);
    expect(new Set(boundaries).size).toBe(boundaries.length);
  });

  it("closes every boundary it opens", () => {
    const message = buildMimeMessage({ ...base, body_html: "<p>hi</p>", media: [inlineImage(), attachment()] });
    for (const boundary of [...message.matchAll(/boundary="([^"]+)"/g)].map((match) => match[1])) {
      expect(message).toContain(`--${boundary}--`);
    }
  });

  it("writes the standard envelope headers", () => {
    const message = buildMimeMessage({ ...base, cc: ["lead@example.com"], headers: { "X-Basyrix-Classification": "confidential" } });
    expect(message).toContain("From: soc@basyrix.com");
    expect(message).toContain("To: analyst@example.com");
    expect(message).toContain("Cc: lead@example.com");
    expect(message).toContain("MIME-Version: 1.0");
    expect(message).toMatch(/Message-ID: <[^>]+@basyrix\.com>/);
    expect(message).toContain("X-Basyrix-Classification: confidential");
  });

  /** bcc must never appear as a header -- that is the whole of what "blind" means. Delivery to bcc
   * recipients happens per-recipient at the transport, not by listing them here. */
  it("never writes a Bcc header", () => {
    const message = buildMimeMessage({ ...base, bcc: ["hidden@example.com"] });
    expect(message).not.toContain("Bcc:");
    expect(message).not.toContain("hidden@example.com");
  });

  it("quoted-printable encodes non-ASCII body text rather than emitting raw bytes", () => {
    const message = buildMimeMessage({ ...base, body_text: "café" });
    expect(message).toContain("Content-Transfer-Encoding: quoted-printable");
    expect(message).toContain("caf=C3=A9");
  });

  it("escapes a literal '=' so it cannot be read back as an encoding escape", () => {
    expect(buildMimeMessage({ ...base, body_text: "a=b" })).toContain("a=3Db");
  });
});

describe("encodeHeaderValue", () => {
  it("leaves plain ASCII alone -- an encoded-word there is noise in every raw-source view", () => {
    expect(encodeHeaderValue("Quarterly report")).toBe("Quarterly report");
  });

  it("RFC 2047 encodes non-ASCII, which is what stops Outlook showing mojibake", () => {
    const encoded = encodeHeaderValue("Réunion 🔒");
    expect(encoded).toMatch(/^=\?UTF-8\?B\?.+\?=$/);
    expect(encoded).not.toContain("Réunion");
  });
});

describe("buildSmimeMessage", () => {
  it("emits the enveloped-data content type and .p7m filename Outlook dispatches on", () => {
    const message = buildSmimeMessage({ from: "a@b.com", to: ["c@d.com"], subject: "Sealed", pkcs7_base64: "cGtjczc=" });
    expect(message).toContain("Content-Type: application/pkcs7-mime; smime-type=enveloped-data");
    expect(message).toContain('name="smime.p7m"');
    expect(message).toContain("Content-Transfer-Encoding: base64");
  });

  it("carries the sensitivity headers alongside the sealed payload", () => {
    const message = buildSmimeMessage({
      from: "a@b.com", to: ["c@d.com"], subject: "Sealed", pkcs7_base64: "cGtjczc=",
      headers: { "X-Basyrix-Classification": "highly-confidential" },
    });
    expect(message).toContain("X-Basyrix-Classification: highly-confidential");
  });
});

describe("buildPgpMessage", () => {
  it("builds the RFC 3156 two-part structure, not inline PGP in the body", () => {
    const message = buildPgpMessage({
      from: "a@b.com", to: ["c@d.com"], subject: "Sealed",
      pgp_armored: "-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----",
    });
    expect(message).toContain('Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"');
    expect(message).toContain("Content-Type: application/pgp-encrypted");
    expect(message).toContain("Version: 1");
    expect(message).toContain("-----BEGIN PGP MESSAGE-----");
    const boundary = /boundary="([^"]+)"/.exec(message)![1];
    expect(message).toContain(`--${boundary}--`);
  });
});
