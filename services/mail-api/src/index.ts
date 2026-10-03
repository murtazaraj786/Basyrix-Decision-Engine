/**
 * mail-api -- the backend for the Basyrix mail portal (mail.basyrix.com).
 *
 * Every route except `/health` and the secure-link pair authenticates and passes the `mail` surface
 * guard, following the Phase 2 pattern used by secops-api, council-api and automations-api. GET
 * needs `read`, anything mutating needs `write`.
 *
 * The two exceptions are deliberate and are the only unauthenticated routes here:
 * `GET /secure/:token` and its media sibling serve a portal-encrypted message to an *external*
 * recipient, who by definition has no Basyrix account. What protects those is the link's own
 * entropy plus the passcode needed to unwrap the content key -- and critically, the ciphertext they
 * return is one this service cannot read either, so an unauthenticated route handing it out is not
 * handing out plaintext. See encryption.ts.
 */

import { Hono, type Context } from "hono";
import type { Env } from "./env";
import { authenticate, requireSurfaceAccess, tenantFilter, type AuthContext } from "../../shared/auth";
import { resolveProvider, ProviderError } from "./providers";
import {
  ENCRYPTION_MODES,
  EncryptionError,
  describeAllModes,
  generatePasscode,
  generateSecureLinkToken,
  hashSecureLinkToken,
  isEncryptionMode,
  keyFingerprint,
  validateEnvelope,
  type EncryptionMode,
} from "./encryption";
import { SENSITIVITY_LABELS, findLabel, labelHeaders } from "./labels";
import { buildMimeMessage, buildPgpMessage, buildSmimeMessage, type MimeMediaPart } from "./mime";
import { htmlToPlainText, sanitizeComposedHtml, sanitizeInboundHtml } from "./sanitize";
import * as store from "./store";
import { ProvisioningError, reconcileUpstream, resolveProvisioner, validateAddress, type MailboxProvisioner, type UpstreamRoute } from "./provisioning";

/**
 * Mounted at `/mail`, matching auth-api's `/auth` convention: the frontend Worker
 * (frontends/mail/src/index.js) proxies whole path prefixes through to a service binding without
 * rewriting them, so the prefix has to exist on this side too.
 */
const app = new Hono<{ Bindings: Env; Variables: { auth: AuthContext } }>().basePath("/mail");

/** Ceiling on one uploaded media item. Above this, R2 is still fine but the browser's
 * base64-in-memory encode during compose is not, and neither is any mail transport. */
const MAX_MEDIA_BYTES = 25 * 1024 * 1024;

const MAX_SECURE_LINK_DAYS = 90;

app.get("/health", (c) => c.json({ service: "mail-api", status: "ok" }));

// ---------------------------------------------------------------------------------------------
// Secure link redemption -- unauthenticated by design, see the module comment.
// ---------------------------------------------------------------------------------------------

/**
 * Hands an external recipient the sealed envelope their link addresses. Everything that makes this
 * safe is upstream of the response body: the token is unguessable, it is checked against a stored
 * hash rather than a stored token, expiry and open-count are enforced, and the payload is
 * ciphertext whose key this service has never held.
 *
 * The open counter increments before the envelope is returned, and `recordSecureLinkOpen` does the
 * bound check inside its own UPDATE -- two requests racing the last permitted open cannot both win.
 */
app.get("/secure/:token", async (c) => {
  const token = c.req.param("token");
  const link = await store.findSecureLinkByHash(c.env.AUTH_DB, await hashSecureLinkToken(token));

  // One message for every failure mode. Distinguishing "no such link" from "expired" from "already
  // opened" tells someone probing tokens which of their guesses named a real message.
  const refuse = () => c.json({ detail: "This secure message is not available. It may have expired, been opened already, or been revoked." }, 404);

  if (!link) return refuse();
  if (link.revoked_at) return refuse();
  if (new Date(link.expires_at).getTime() < Date.now()) return refuse();
  if (!(await store.recordSecureLinkOpen(c.env.AUTH_DB, link.id))) return refuse();

  const message = await store.getMessage(c.env.AUTH_DB, link.message_id, null);
  if (!message?.envelope) return refuse();

  // Only this recipient's key slot. Handing over every slot would let one recipient grind another
  // recipient's passcode offline against their wrapped key.
  const slot = message.envelope.recipients.find((entry) => entry.address.toLowerCase() === link.recipient_address.toLowerCase());
  if (!slot) return refuse();

  return c.json({
    subject_hint: message.subject ? "(encrypted)" : null,
    from_address: message.from_address,
    sent_at: message.sent_at ?? message.created_at,
    opens_remaining: Math.max(0, link.max_opens - link.opens - 1),
    expires_at: link.expires_at,
    envelope: { ...message.envelope, recipients: [slot] },
    media: message.media.map((item) => ({
      id: item.id,
      content_id: item.content_id,
      filename: item.filename,
      content_type: item.content_type,
      size: item.size,
      kind: item.kind,
      disposition: item.disposition,
      url: `/mail/secure/${encodeURIComponent(token)}/media/${item.id}`,
    })),
  });
});

/** Media for a secure message. Re-validates the link on every fetch rather than trusting that the
 * envelope request already did -- these URLs outlive the page that issued them. Media fetches do
 * not consume an open, or a message with six inline images would exhaust a one-open link. */
app.get("/secure/:token/media/:mediaId", async (c) => {
  const link = await store.findSecureLinkByHash(c.env.AUTH_DB, await hashSecureLinkToken(c.req.param("token")));
  if (!link || link.revoked_at || new Date(link.expires_at).getTime() < Date.now()) {
    return c.json({ detail: "not available" }, 404);
  }
  const media = await store.getMedia(c.env.AUTH_DB, c.req.param("mediaId"), null);
  if (!media || media.message_id !== link.message_id) return c.json({ detail: "not available" }, 404);

  const object = await c.env.MAIL_ATTACHMENTS.get(media.r2_key);
  if (!object) return c.json({ detail: "not available" }, 404);
  return new Response(object.body, {
    headers: {
      "content-type": media.content_type || "application/octet-stream",
      "content-disposition": `${media.disposition}; filename="${media.filename.replace(/"/g, "")}"`,
      "cache-control": "private, no-store",
    },
  });
});

// ---------------------------------------------------------------------------------------------
// Everything below is authenticated and mail-surface gated.
// ---------------------------------------------------------------------------------------------

app.use("*", async (c, next) => {
  if (c.req.method === "OPTIONS") return next();
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  const accessError = requireSurfaceAccess(c, auth, "mail", c.req.method === "GET" ? "read" : "write");
  if (accessError) return accessError;
  c.set("auth", auth);
  await next();
});

/** What the portal renders its provider banner and composer options from, so the UI never hard-codes
 * which encryption modes or labels exist -- it asks. */
app.get("/capabilities", (c) => {
  const provider = resolveProvider(c.env);
  return c.json({
    provider: provider.capabilities,
    encryption: describeAllModes(provider.capabilities.enforcesLabels).map((mode) => ({
      ...mode,
      available: provider.capabilities.supportedEncryption.includes(mode.mode),
    })),
    labels: SENSITIVITY_LABELS,
    limits: { max_media_bytes: MAX_MEDIA_BYTES, max_secure_link_days: MAX_SECURE_LINK_DAYS },
  });
});

app.get("/folders", async (c) => {
  const provider = resolveProvider(c.env);
  const tenant = tenantFilter(c.get("auth"));
  const [remote, drafts, sent, failed] = await Promise.all([
    provider.listFolders(),
    store.listMessages(c.env.AUTH_DB, tenant, "draft", 500),
    store.listMessages(c.env.AUTH_DB, tenant, "sent", 500),
    store.listMessages(c.env.AUTH_DB, tenant, "failed", 500),
  ]);
  // Local folders are appended to the provider's rather than merged into them: a draft that only
  // exists here must not look like something the mailbox holds.
  return c.json([
    ...remote,
    { id: "local:draft", display: "Drafts", unread: 0, total: drafts.length },
    { id: "local:sent", display: "Sent", unread: 0, total: sent.length },
    { id: "local:failed", display: "Failed", unread: 0, total: failed.length },
  ]);
});

app.get("/messages", async (c) => {
  const folder = c.req.query("folder") ?? "inbox";
  const limit = Math.min(Math.max(Number(c.req.query("limit")) || 100, 1), 200);

  if (folder.startsWith("local:")) {
    const local = folder.slice("local:".length) as store.MailFolder;
    const messages = await store.listMessages(c.env.AUTH_DB, tenantFilter(c.get("auth")), local, limit);
    return c.json(
      messages.map((message) => ({
        id: message.id,
        conversation_id: message.conversation_id,
        from_address: message.from_address,
        from_name: null,
        to_addresses: message.to,
        subject: message.subject,
        preview: message.body_text ? message.body_text.slice(0, 200) : null,
        received_at: message.sent_at ?? message.updated_at,
        has_attachments: false,
        is_read: true,
        encryption_hint: message.encryption_mode === "none" ? null : message.encryption_mode,
        local: true,
        error: message.error,
      }))
    );
  }

  const provider = resolveProvider(c.env);
  return c.json((await provider.listMessages(folder, limit)).map((message) => ({ ...message, local: false })));
});

app.get("/messages/:id", async (c) => {
  const id = c.req.param("id");
  const loadRemote = c.req.query("remote") === "1";

  if (id.startsWith("msg-")) {
    const message = await store.getMessage(c.env.AUTH_DB, id, tenantFilter(c.get("auth")));
    if (!message) return c.json({ detail: "no such message" }, 404);
    return c.json({ ...message, local: true });
  }

  const provider = resolveProvider(c.env);
  const message = await provider.getMessage(id);
  if (!message) return c.json({ detail: "no such message" }, 404);

  // Second of the two layers guarding the reading pane -- the first is the sandboxed iframe in
  // app/mail.html. Remote references stay stripped unless the reader explicitly asked for them.
  let blockedRemoteRefs = 0;
  let bodyHtml = message.body_html;
  if (bodyHtml) {
    const sanitized = await sanitizeInboundHtml(bodyHtml, loadRemote);
    bodyHtml = sanitized.html;
    blockedRemoteRefs = sanitized.blockedRemoteRefs;
  }
  return c.json({ ...message, body_html: bodyHtml, blocked_remote_refs: blockedRemoteRefs, local: false });
});

app.get("/messages/:id/attachments/:attachmentId", async (c) => {
  const provider = resolveProvider(c.env);
  const attachment = await provider.getAttachment(c.req.param("id"), c.req.param("attachmentId"));
  if (!attachment) return c.json({ detail: "attachment is no longer available" }, 404);
  return new Response(attachment.body as BodyInit, {
    headers: {
      "content-type": attachment.content_type,
      "content-disposition": `attachment; filename="${attachment.filename.replace(/"/g, "")}"`,
      // Received mail is untrusted; a sniffed content type is how an "image" becomes a document
      // that runs in the portal's origin.
      "x-content-type-options": "nosniff",
    },
  });
});

// ---- drafts and media ------------------------------------------------------------------------

function parseAddresses(value: unknown): string[] {
  if (Array.isArray(value)) return value.filter((entry): entry is string => typeof entry === "string" && entry.includes("@")).map((entry) => entry.trim());
  if (typeof value === "string") {
    return value
      .split(/[,;]/)
      .map((entry) => entry.trim())
      .filter((entry) => entry.includes("@"));
  }
  return [];
}

app.post("/drafts", async (c) => {
  const auth = c.get("auth");
  const body = await c.req.json().catch(() => ({}));
  const provider = resolveProvider(c.env);

  const mode: EncryptionMode = isEncryptionMode(body.encryption_mode) ? body.encryption_mode : "none";
  if (!ENCRYPTION_MODES.includes(mode)) return c.json({ detail: "unknown encryption mode" }, 400);

  // The composer's HTML is sanitised on the way *in*, not only on the way out, so a draft that was
  // tampered with in flight cannot sit in D1 carrying a payload that some later reader renders.
  const rawHtml = typeof body.body_html === "string" ? body.body_html : null;
  const sanitized = rawHtml ? await sanitizeComposedHtml(rawHtml) : null;
  const bodyHtml = sanitized?.html ?? null;
  const bodyText = typeof body.body_text === "string" && body.body_text.trim() ? body.body_text : bodyHtml ? htmlToPlainText(bodyHtml) : "";

  let envelope = null;
  if (body.envelope) {
    try {
      envelope = validateEnvelope(body.envelope);
    } catch (error) {
      if (error instanceof EncryptionError) return c.json({ detail: error.message }, error.status as 400);
      throw error;
    }
  }

  const message = await store.saveMessage(c.env.AUTH_DB, {
    id: typeof body.id === "string" && body.id.startsWith("msg-") ? body.id : undefined,
    tenant_id: auth.tenant_id,
    user_id: auth.subject,
    folder: "draft",
    provider: provider.capabilities.name,
    from_address: typeof body.from === "string" && body.from ? body.from : c.env.MAIL_FROM ?? "no-reply@basyrix.com",
    to: parseAddresses(body.to),
    cc: parseAddresses(body.cc),
    bcc: parseAddresses(body.bcc),
    subject: typeof body.subject === "string" ? body.subject.slice(0, 500) : "",
    // An encrypted draft stores ciphertext only. Keeping a plaintext copy "just for the drafts
    // list" would quietly undo the property the mode exists to provide.
    body_html: mode === "portal" || mode === "smime" || mode === "pgp" ? null : bodyHtml,
    body_text: mode === "portal" || mode === "smime" || mode === "pgp" ? null : bodyText,
    encryption_mode: mode,
    sensitivity_label: typeof body.sensitivity_label === "string" ? body.sensitivity_label : null,
    envelope,
    conversation_id: typeof body.conversation_id === "string" ? body.conversation_id : null,
    in_reply_to: typeof body.in_reply_to === "string" ? body.in_reply_to : null,
  });

  return c.json(message);
});

app.delete("/drafts/:id", async (c) => {
  const deleted = await store.deleteMessage(c.env.AUTH_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  return deleted ? c.json({ deleted: true }) : c.json({ detail: "no such message" }, 404);
});

function mediaKind(contentType: string): store.MailMediaRow["kind"] {
  if (contentType.startsWith("image/")) return "image";
  if (contentType.startsWith("video/")) return "video";
  if (contentType.startsWith("audio/")) return "audio";
  return "file";
}

/**
 * Composer media upload. Raw body rather than multipart: the composer already has the bytes as a
 * Blob (from a paste, a drop, or a file picker) and multipart would mean encoding them, shipping
 * ~33% more, and decoding again for no gain.
 */
app.post("/drafts/:id/media", async (c) => {
  const auth = c.get("auth");
  const messageId = c.req.param("id");
  const draft = await store.getMessage(c.env.AUTH_DB, messageId, tenantFilter(auth));
  if (!draft) return c.json({ detail: "no such draft" }, 404);

  const contentType = c.req.header("content-type") ?? "application/octet-stream";
  const filename = (c.req.header("x-filename") ?? "attachment").replace(/[/\\]+/g, "_").replace(/[\x00-\x1f]/g, "").slice(0, 200) || "attachment";
  const disposition = c.req.header("x-disposition") === "inline" ? "inline" : "attachment";

  const bytes = new Uint8Array(await c.req.arrayBuffer());
  if (bytes.byteLength === 0) return c.json({ detail: "empty upload" }, 400);
  if (bytes.byteLength > MAX_MEDIA_BYTES) {
    return c.json({ detail: `attachments are limited to ${Math.round(MAX_MEDIA_BYTES / 1024 / 1024)} MB` }, 413);
  }

  // The cid: value the composer will reference from the HTML body. Generated here rather than
  // client-side so it is unique against what is actually stored.
  const contentId = `${crypto.randomUUID()}@basyrix.com`;
  const r2Key = `outbound/${messageId}/${contentId}`;
  await c.env.MAIL_ATTACHMENTS.put(r2Key, bytes, { httpMetadata: { contentType } });

  const media = await store.addMedia(c.env.AUTH_DB, {
    message_id: messageId,
    tenant_id: auth.tenant_id,
    content_id: contentId,
    filename,
    content_type: contentType,
    size: bytes.byteLength,
    r2_key: r2Key,
    kind: mediaKind(contentType),
    disposition,
  });

  return c.json({ ...media, url: `/mail/media/${media.id}`, cid: `cid:${contentId}` });
});

app.get("/media/:id", async (c) => {
  const media = await store.getMedia(c.env.AUTH_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  if (!media) return c.json({ detail: "no such media" }, 404);
  const object = await c.env.MAIL_ATTACHMENTS.get(media.r2_key);
  if (!object) return c.json({ detail: "media content is no longer available" }, 404);
  return new Response(object.body, {
    headers: {
      "content-type": media.content_type || "application/octet-stream",
      "content-disposition": `${media.disposition}; filename="${media.filename.replace(/"/g, "")}"`,
      "x-content-type-options": "nosniff",
    },
  });
});

app.delete("/media/:id", async (c) => {
  const media = await store.deleteMedia(c.env.AUTH_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  if (!media) return c.json({ detail: "no such media" }, 404);
  // R2 delete after the D1 row is gone. The other order can leave a row pointing at nothing, which
  // renders as a broken attachment; this order can at worst orphan bytes, which a lifecycle rule
  // reclaims and nobody ever sees.
  await c.env.MAIL_ATTACHMENTS.delete(media.r2_key).catch(() => {});
  return c.json({ deleted: true });
});

// ---- key ring --------------------------------------------------------------------------------

app.get("/keys", async (c) => c.json(await store.listKeys(c.env.AUTH_DB, tenantFilter(c.get("auth")))));

app.post("/keys", async (c) => {
  const auth = c.get("auth");
  const body = await c.req.json().catch(() => ({}));
  const { address, algorithm, public_key } = body as { address?: unknown; algorithm?: unknown; public_key?: unknown };

  if (typeof address !== "string" || !address.includes("@")) return c.json({ detail: "a recipient address is required" }, 400);
  if (typeof public_key !== "string" || public_key.trim().length < 64) return c.json({ detail: "a public key is required" }, 400);
  const algorithms = ["RSA-OAEP-256", "ECDH-P256", "PGP", "SMIME"];
  if (typeof algorithm !== "string" || !algorithms.includes(algorithm)) {
    return c.json({ detail: `algorithm must be one of ${algorithms.join(", ")}` }, 400);
  }

  const key = await store.registerKey(c.env.AUTH_DB, {
    tenant_id: auth.tenant_id,
    address,
    algorithm,
    public_key: public_key.trim(),
    fingerprint: await keyFingerprint(public_key),
    created_by: auth.subject,
  });
  return c.json(key);
});

app.delete("/keys/:id", async (c) => {
  const revoked = await store.revokeKey(c.env.AUTH_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  return revoked ? c.json({ revoked: true }) : c.json({ detail: "no such key" }, 404);
});

/** The composer asks this before sealing, to decide per recipient whether it can wrap to a public
 * key or has to mint a passcode slot. Returns the key material so the wrapping happens in the
 * browser -- the server never assembles the envelope. */
app.post("/keys/lookup", async (c) => {
  const auth = c.get("auth");
  const body = await c.req.json().catch(() => ({}));
  const addresses = parseAddresses(body.addresses);
  const results = await Promise.all(
    addresses.map(async (address) => {
      const key = await store.findActiveKey(c.env.AUTH_DB, auth.tenant_id, address);
      return key
        ? { address, found: true, algorithm: key.algorithm, public_key: key.public_key, fingerprint: key.fingerprint }
        : { address, found: false };
    })
  );
  return c.json(results);
});

// ---- send ------------------------------------------------------------------------------------

/** Rewrites `cid:` references to portal URLs, for transports that cannot carry inline parts (see
 * ProviderCapabilities.inlineMedia). Not a sanitiser -- the body has already been through one. */
function rewriteInlineMedia(html: string, media: store.MailMediaRow[], portalBase: string): string {
  let output = html;
  for (const item of media) {
    if (item.disposition !== "inline") continue;
    output = output.split(`cid:${item.content_id}`).join(`${portalBase}/mail/media/${item.id}`);
  }
  return output;
}

app.post("/send", async (c) => {
  const auth = c.get("auth");
  const body = await c.req.json().catch(() => ({}));
  const provider = resolveProvider(c.env);

  const messageId = typeof body.id === "string" ? body.id : null;
  if (!messageId) return c.json({ detail: "save the draft before sending it" }, 400);

  const draft = await store.getMessage(c.env.AUTH_DB, messageId, tenantFilter(auth));
  if (!draft) return c.json({ detail: "no such draft" }, 404);
  if (draft.to.length === 0 && draft.cc.length === 0 && draft.bcc.length === 0) {
    return c.json({ detail: "a message needs at least one recipient" }, 400);
  }

  const mode = draft.encryption_mode;
  if (!provider.capabilities.supportedEncryption.includes(mode)) {
    return c.json(
      {
        detail: `${provider.capabilities.display} cannot deliver ${mode} encryption. Available modes: ${provider.capabilities.supportedEncryption.join(", ")}.`,
        supported: provider.capabilities.supportedEncryption,
      },
      409
    );
  }

  const label = findLabel(draft.sensitivity_label);
  const headers = { ...labelHeaders(label, auth.tenant_id), "X-Basyrix-Encryption": mode };
  const portalBase = (c.env.MAIL_PORTAL_URL ?? "https://mail.basyrix.com").replace(/\/+$/, "");

  try {
    let result: { provider_message_id: string | null };
    const secureLinks: { address: string; url: string; passcode_required: boolean; expires_at: string }[] = [];

    if (mode === "portal") {
      if (!draft.envelope) return c.json({ detail: "this message is marked encrypted but carries no sealed envelope" }, 400);

      // One link per recipient, each addressing only that recipient's key slot. A shared link would
      // mean any recipient could read another's wrapped key, and revoking one recipient's access
      // would revoke everyone's.
      const days = Math.min(Math.max(Number(body.expires_in_days) || 14, 1), MAX_SECURE_LINK_DAYS);
      const expiresAt = new Date(Date.now() + days * 86_400_000).toISOString();
      const maxOpens = Math.min(Math.max(Number(body.max_opens) || 10, 1), 100);

      const notifications: string[] = [];
      for (const slot of draft.envelope.recipients) {
        const token = generateSecureLinkToken();
        await store.createSecureLink(c.env.AUTH_DB, {
          message_id: draft.id,
          tenant_id: auth.tenant_id,
          recipient_address: slot.address,
          token_hash: await hashSecureLinkToken(token),
          expires_at: expiresAt,
          max_opens: maxOpens,
        });
        // Canonical extensionless path on purpose: Workers Assets 307s /secure.html to
        // /secure, and a redirect would leave this one-time link depending on the browser
        // re-applying the #fragment to the new target. It does, but the token is the whole
        // security of the link -- no reason to route it through a hop that can drop it.
        const url = `${portalBase}/secure#${token}`;
        secureLinks.push({ address: slot.address, url, passcode_required: slot.method === "passcode", expires_at: expiresAt });
        notifications.push(slot.address);
      }

      // What actually leaves is a notification, not the content. Subject line included: the sender
      // chose it, and a notification with no subject is indistinguishable from spam.
      for (const link of secureLinks) {
        const notice = [
          `${draft.from_address} has sent you a secure message.`,
          "",
          `Subject: ${draft.subject || "(no subject)"}`,
          "",
          "Open it here:",
          link.url,
          "",
          link.passcode_required
            ? "You will need the passcode the sender gave you separately."
            : "It will open with the private key registered for your address.",
          "",
          `This link expires ${new Date(link.expires_at).toUTCString()}.`,
        ].join("\n");

        await provider.send({
          from: draft.from_address,
          to: [link.address],
          cc: [],
          bcc: [],
          subject: `Secure message: ${draft.subject || "(no subject)"}`,
          body_text: notice,
          body_html: null,
          raw_mime: null,
          headers,
        });
      }
      result = { provider_message_id: null };
      void notifications;
    } else if (mode === "smime" || mode === "pgp") {
      const blob = typeof body.encrypted_blob === "string" ? body.encrypted_blob : null;
      if (!blob) return c.json({ detail: `${mode} send needs the encrypted payload built by the composer` }, 400);

      const raw =
        mode === "smime"
          ? buildSmimeMessage({ from: draft.from_address, to: draft.to, cc: draft.cc, subject: draft.subject, pkcs7_base64: blob, headers })
          : buildPgpMessage({ from: draft.from_address, to: draft.to, cc: draft.cc, subject: draft.subject, pgp_armored: blob, headers });

      result = await provider.send({
        from: draft.from_address,
        to: draft.to,
        cc: draft.cc,
        bcc: draft.bcc,
        subject: draft.subject,
        body_text: "",
        body_html: null,
        raw_mime: raw,
        headers,
      });
    } else {
      const media = draft.media;
      let html = draft.body_html;
      let raw: string | null = null;

      if (provider.capabilities.acceptsRawMime) {
        const parts: MimeMediaPart[] = [];
        for (const item of media) {
          const object = await c.env.MAIL_ATTACHMENTS.get(item.r2_key);
          if (!object) continue;
          const bytes = new Uint8Array(await object.arrayBuffer());
          let binary = "";
          for (const byte of bytes) binary += String.fromCharCode(byte);
          parts.push({
            content_id: item.content_id,
            filename: item.filename,
            content_type: item.content_type,
            content_base64: btoa(binary),
            disposition: item.disposition,
          });
        }
        raw = buildMimeMessage({
          from: draft.from_address,
          to: draft.to,
          cc: draft.cc,
          bcc: draft.bcc,
          subject: draft.subject,
          body_text: draft.body_text ?? "",
          body_html: html ?? undefined,
          media: parts,
          headers,
        });
      } else if (html) {
        html = rewriteInlineMedia(html, media, portalBase);
      }

      result = await provider.send({
        from: draft.from_address,
        to: draft.to,
        cc: draft.cc,
        bcc: draft.bcc,
        subject: draft.subject,
        body_text: draft.body_text ?? "",
        body_html: html,
        raw_mime: raw,
        headers,
      });
    }

    await store.markSent(c.env.AUTH_DB, draft.id, auth.tenant_id, result);
    return c.json({
      sent: true,
      id: draft.id,
      provider: provider.capabilities.name,
      encryption_mode: mode,
      sensitivity_label: draft.sensitivity_label,
      secure_links: secureLinks,
    });
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    // The draft is preserved in `failed` with its body and media -- for an encrypted message we
    // cannot reconstruct the plaintext, so losing it here would be losing it permanently.
    await store.markFailed(c.env.AUTH_DB, draft.id, auth.tenant_id, detail);
    const status = error instanceof ProviderError ? error.status : 502;
    return c.json({ detail, id: draft.id }, status as 502);
  }
});

/** Who can still open a sent secure message, and the ability to cut that off. The audit view an
 * incident responder needs when a message went to the wrong address. */
app.get("/messages/:id/secure-links", async (c) => {
  const message = await store.getMessage(c.env.AUTH_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  if (!message) return c.json({ detail: "no such message" }, 404);
  const links = await store.listSecureLinks(c.env.AUTH_DB, message.id);
  // token_hash is withheld: it is not secret enough to be useful to an attacker, but it is also of
  // no use to a caller, and a hash in an API response invites someone to treat it as an identifier.
  return c.json(links.map(({ token_hash: _drop, ...rest }) => rest));
});

app.delete("/secure-links/:id", async (c) => {
  const revoked = await store.revokeSecureLink(c.env.AUTH_DB, c.req.param("id"), tenantFilter(c.get("auth")));
  return revoked ? c.json({ revoked: true }) : c.json({ detail: "no such link, or it is already revoked" }, 404);
});

/** A passcode the composer can show the sender for out-of-band delivery. Generated server-side so
 * every passcode comes from the same alphabet and length, and so a browser without a good RNG
 * cannot quietly produce a weak one. */
app.post("/passcode", (c) => c.json({ passcode: generatePasscode() }));

// ---------------------------------------------------------------------------------------------
// Admin: mailbox management
// ---------------------------------------------------------------------------------------------

/**
 * Mailbox creation is platform-operator work, so these routes need `admin` specifically -- not
 * merely the `mail` surface. Someone approved for mail reads and sends; they do not get to mint
 * new addresses on the domain or delete existing ones. The surface guard in the middleware above
 * has already run; this narrows it further.
 */
function requireAdmin(c: Context<{ Bindings: Env; Variables: { auth: AuthContext } }>): Response | null {
  const auth = c.get("auth");
  if (!auth.roles.includes("admin")) {
    return c.json({ detail: "managing mailboxes requires a platform admin account" }, 403);
  }
  return null;
}

function provisionerState(env: Env) {
  const provisioner = resolveProvisioner(env);
  if (!provisioner) {
    return {
      available: false as const,
      // Named precisely, because "provisioning unavailable" alone sends people looking in the
      // wrong place -- delivery can be working perfectly while these are missing.
      detail:
        "Mailbox creation is not configured. Cloudflare needs CF_API_TOKEN and CF_ZONE_ID; Microsoft 365 needs the four MS_* values. Reading and sending are unaffected.",
      backend: null,
      display: null,
      supportedKinds: [] as readonly string[],
      fullyAutomated: false,
      notes: [] as string[],
    };
  }
  return {
    available: true as const,
    detail: null,
    backend: provisioner.backend,
    display: provisioner.display,
    supportedKinds: provisioner.supportedKinds,
    fullyAutomated: provisioner.fullyAutomated,
    notes: provisioner.notes,
  };
}

app.get("/admin/mailboxes", async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;
  const domain = c.env.MAIL_DOMAIN ?? "basyrix.com";
  const mailboxes = await store.listMailboxes(c.env.AUTH_DB, tenantFilter(c.get("auth")));

  // What exists upstream but was not made here -- rules from the setup workflow or the dashboard.
  // A listing failure is reported beside the mailboxes rather than failing the page: the portal's
  // own mailboxes are still accurate, and hiding them over a token problem helps nobody.
  const provisioner = resolveProvisioner(c.env);
  const upstream: { external: unknown[]; error: string | null; warnings: string[]; supported: boolean } = {
    external: [],
    error: null,
    warnings: [],
    supported: false,
  };
  let missing = new Set<string>();
  let live = new Map<string, UpstreamRoute>();
  if (provisioner?.listUpstream) {
    upstream.supported = true;
    try {
      const { routes, warnings } = await provisioner.listUpstream();
      const managed = await store.managedProviderIds(c.env.AUTH_DB, provisioner.backend);
      const everyMailbox = await store.allMailboxAddresses(c.env.AUTH_DB, provisioner.backend);
      const result = reconcileUpstream(routes, managed, everyMailbox, domain);
      upstream.warnings = warnings;
      upstream.external = result.external;
      missing = result.missing;
      live = result.live;
    } catch (error) {
      upstream.error = error instanceof Error ? error.message : "could not list upstream routing rules";
    }
  }

  return c.json({
    provisioner: provisionerState(c.env),
    domain,
    mailboxes: mailboxes.map((row) => ({
      ...row,
      manual_steps: row.manual_steps ? JSON.parse(row.manual_steps) : [],
      upstream_missing: Boolean(row.provider_id && missing.has(row.provider_id)),
      // Only reported when the rule was actually seen; absent means "not checked", not "fine".
      upstream_state: row.provider_id && live.has(row.provider_id)
        ? (({ enabled, reaches_portal, destinations }) => ({ enabled, reaches_portal, destinations }))(live.get(row.provider_id)!)
        : null,
    })),
    upstream,
  });
});

/**
 * Brings an upstream rule the portal did not create under management. Nothing changes upstream:
 * the rule keeps delivering exactly as before, and the portal simply starts tracking it -- which
 * means Delete here will from now on remove the rule itself. Release undoes this without touching it.
 */
app.post("/admin/mailboxes/adopt", async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;
  const auth = c.get("auth");
  const provisioner = resolveProvisioner(c.env);
  if (!provisioner) return c.json({ detail: provisionerState(c.env).detail }, 503);
  if (!provisioner.getUpstream) return c.json({ detail: `${provisioner.display} cannot adopt existing mailboxes.` }, 400);

  const body = await c.req.json().catch(() => ({}));
  const providerId = String(body.provider_id ?? "").trim();
  if (!providerId) return c.json({ detail: "provider_id is required" }, 400);

  // Re-read upstream rather than trusting what the page sent: the rule may have changed or gone
  // since the list was rendered, and the address recorded must be the one it actually matches.
  const route = await provisioner.getUpstream(providerId);
  if (!route) return c.json({ detail: "that routing rule no longer exists" }, 404);

  const domain = c.env.MAIL_DOMAIN ?? "basyrix.com";
  const managed = await store.managedProviderIds(c.env.AUTH_DB, provisioner.backend);
  // Both checks span every tenant: the rule and the address it matches are zone-wide.
  const everyMailbox = await store.allMailboxAddresses(c.env.AUTH_DB, provisioner.backend);
  const [candidate] = reconcileUpstream([route], managed, everyMailbox, domain).external;
  if (!candidate) return c.json({ detail: "that rule is already managed by the portal" }, 409);
  if (!candidate.adoptable || !candidate.address) return c.json({ detail: candidate.adopt_blocker ?? "that rule cannot be adopted" }, 400);

  const rawName = typeof body.display_name === "string" && body.display_name.trim() ? body.display_name : route.name.replace(/^Basyrix:\s*/, "");
  const displayName = rawName.trim().slice(0, 200) || candidate.address;

  const enableSteps = route.enabled
    ? []
    : ["Enable this rule in Cloudflare → Email → Email Routing → Routing rules, then mark the mailbox active."];
  const mailbox = await store.createMailbox(c.env.AUTH_DB, {
    tenant_id: auth.tenant_id,
    address: candidate.address,
    display_name: displayName,
    kind: "routing",
    backend: provisioner.backend,
    provider_id: route.provider_id,
    // A disabled rule receives nothing, so it is recorded as needing a manual step rather than as
    // active -- the existing "Mark active" flow then covers enabling it.
    status: route.enabled ? "active" : "pending_manual",
    manual_steps: enableSteps,
    created_by: auth.subject,
  });

  const notes = [`${candidate.address} is now managed here. Deleting it from the portal will delete the routing rule.`];
  if (!route.reaches_portal) {
    notes.push(`The rule delivers to ${route.destinations.join(", ") || "nothing"}, not the inbound Worker, so its mail will not appear in the portal.`);
  }
  return c.json({ mailbox: { ...mailbox, manual_steps: enableSteps }, notes });
});

/** Stops managing a mailbox without touching the upstream rule -- the inverse of adopt. */
app.post("/admin/mailboxes/:id/release", async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;
  const tenant = tenantFilter(c.get("auth"));
  const mailbox = await store.getMailbox(c.env.AUTH_DB, c.req.param("id"), tenant);
  if (!mailbox) return c.json({ detail: "no such mailbox" }, 404);
  await store.deleteMailbox(c.env.AUTH_DB, mailbox.id, tenant);
  return c.json({ released: true, notes: [`${mailbox.address} is no longer managed here. Its routing rule was left as it is.`] });
});

/**
 * The upstream rule already routing `address`, if any. Fails closed: if the rules cannot be listed,
 * the check cannot be made, and creating anyway is exactly how a second competing rule appears.
 * The caller turns the error into a 503 the admin can retry.
 */
async function upstreamRouteFor(provisioner: MailboxProvisioner, address: string) {
  if (!provisioner.listUpstream) return null;
  const found = await findUpstreamByAddress(provisioner, address);
  if (found === undefined) {
    throw new ProvisioningError(`Could not confirm ${address} is not already routed. Nothing was created; try again.`, 503);
  }
  return found;
}

/**
 * The upstream rule for `address`: the route, `null` when the listing confirms there is none, or
 * `undefined` when it cannot be told -- no listing on this backend, or the listing failed. Callers
 * must treat `undefined` as "unknown", never as "absent".
 */
async function findUpstreamByAddress(provisioner: MailboxProvisioner, address: string): Promise<UpstreamRoute | null | undefined> {
  if (!provisioner.listUpstream) return undefined;
  try {
    return (await provisioner.listUpstream()).routes.find((route) => route.address === address) ?? null;
  } catch {
    return undefined;
  }
}

app.get("/admin/licenses", async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;
  const provisioner = resolveProvisioner(c.env);
  if (!provisioner) return c.json([]);
  return c.json(await provisioner.listLicenses());
});

app.post("/admin/mailboxes", async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;
  const auth = c.get("auth");

  const provisioner = resolveProvisioner(c.env);
  if (!provisioner) return c.json({ detail: provisionerState(c.env).detail }, 503);

  const body = await c.req.json().catch(() => ({}));
  const kind = String(body.kind ?? "") as store.MailboxKindRow;
  if (!provisioner.supportedKinds.includes(kind as never)) {
    return c.json(
      { detail: `${provisioner.display} cannot create a ${kind || "(unspecified)"} mailbox. It supports: ${provisioner.supportedKinds.join(", ")}.` },
      400
    );
  }

  const address = validateAddress(String(body.address ?? ""), c.env.MAIL_DOMAIN ?? "basyrix.com");
  const displayName = typeof body.display_name === "string" && body.display_name.trim() ? body.display_name.trim().slice(0, 200) : address;

  // Checked across every tenant, because the address is zone-wide: a second tenant creating it
  // would add a competing upstream rule. This read gives the clean error; the zone-wide unique
  // index on the reservation below is what holds under concurrency.
  const existing = await store.allMailboxAddresses(c.env.AUTH_DB, provisioner.backend);
  if (existing.some((row) => row.address === address)) {
    return c.json({ detail: `${address} already has a mailbox` }, 409);
  }

  // An address already routed by a rule made outside the portal would otherwise get a second,
  // competing rule. Point the admin at adopting the existing one instead.
  const routed = await upstreamRouteFor(provisioner, address);
  if (routed) {
    return c.json(
      { detail: `${address} is already routed by a rule created outside the portal ("${routed.name || routed.provider_id}"). Adopt it from the list above instead.` },
      409
    );
  }

  // Reserve the address before touching the backend. The zone-wide unique index makes this the
  // point where two concurrent creates are serialised -- the loser stops here, before it has made
  // an upstream rule it would then have to clean up.
  const reserved = await store.createMailbox(c.env.AUTH_DB, {
    tenant_id: auth.tenant_id,
    address,
    display_name: displayName,
    kind,
    backend: provisioner.backend,
    provider_id: null,
    status: "provisioning",
    manual_steps: [],
    created_by: auth.subject,
  });

  let result;
  try {
    result = await provisioner.create({
      address,
      display_name: displayName,
      kind,
      license_sku_id: typeof body.license_sku_id === "string" ? body.license_sku_id : null,
    });
  } catch (error) {
    // A failed call does not prove nothing was created: the request may have reached the backend
    // before the connection dropped. Look before releasing the address.
    const detail = error instanceof Error ? error.message : "unknown error";
    const found = await findUpstreamByAddress(provisioner, address);
    if (found === null) {
      // Confirmed absent upstream: releasing the reservation is safe, and the admin can retry.
      await store.deleteMailbox(c.env.AUTH_DB, reserved.id, null);
      throw error;
    }
    if (found) {
      // It reached the backend after all. Record what exists rather than orphaning it.
      const status = found.enabled ? "active" : "pending_manual";
      if (await store.completeMailbox(c.env.AUTH_DB, reserved.id, { provider_id: found.provider_id, status, manual_steps: [] })) {
        return c.json({
          mailbox: { ...reserved, provider_id: found.provider_id, status, manual_steps: [] },
          initial_password: null,
          notes: [`The backend reported an error (${detail}), but the rule for ${address} exists, so it has been recorded.`],
        });
      }
    }
    // Cannot tell what exists. Keep the address reserved and say exactly what to check.
    await store.completeMailbox(c.env.AUTH_DB, reserved.id, {
      provider_id: null,
      status: "failed",
      manual_steps: [
        `Creating ${address} failed partway (${detail}), so something may already exist upstream.`,
        provisioner.backend === "graph"
          ? `Check Entra ID for ${address}; delete the account there if it exists, then Delete this entry and try again.`
          : `Delete this entry to clear it -- that also removes any routing rule for ${address} -- then try again.`,
      ],
    });
    throw error;
  }

  if (!(await store.completeMailbox(c.env.AUTH_DB, reserved.id, result))) {
    // The reservation was deleted while the backend call was in flight. What was just created
    // upstream belongs to nothing now, so roll it back rather than orphan it.
    if (result.provider_id) await provisioner.remove(result.provider_id, kind, address).catch(() => undefined);
    return c.json({ detail: `${address} was removed while it was being created, so the new ${provisioner.display} entry was rolled back.` }, 409);
  }
  const mailbox = { ...reserved, provider_id: result.provider_id, status: result.status };

  // initial_password is returned here and never persisted -- same contract as the secure-link
  // passcodes and the plaintext API key: shown once, at the only moment it is useful.
  return c.json({
    mailbox: { ...mailbox, manual_steps: result.manual_steps },
    initial_password: result.initial_password ?? null,
    notes: result.notes,
  });
});

/** Confirms a `pending_manual` mailbox once the admin has run the PowerShell it handed them. */
app.patch("/admin/mailboxes/:id", async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;
  const body = await c.req.json().catch(() => ({}));
  const status = String(body.status ?? "");
  if (!["active", "pending_manual", "failed"].includes(status)) return c.json({ detail: "unknown status" }, 400);
  const updated = await store.setMailboxStatus(c.env.AUTH_DB, c.req.param("id"), tenantFilter(c.get("auth")), status);
  return updated ? c.json({ updated: true, status }) : c.json({ detail: "no such mailbox" }, 404);
});

app.delete("/admin/mailboxes/:id", async (c) => {
  const forbidden = requireAdmin(c);
  if (forbidden) return forbidden;
  const tenant = tenantFilter(c.get("auth"));
  const mailbox = await store.getMailbox(c.env.AUTH_DB, c.req.param("id"), tenant);
  if (!mailbox) return c.json({ detail: "no such mailbox" }, 404);

  const provisioner = resolveProvisioner(c.env);
  let notes: string[] = [];
  let manual: string[] = [];
  // A reservation whose backend call may still be in flight cannot be deleted yet: the call could
  // still create a rule after the row is gone. Completion would roll that back, but refusing here
  // is simpler and the window is minutes.
  if (store.isInFlight(mailbox)) {
    return c.json({ detail: `${mailbox.address} is still being created. Try again in a few minutes.` }, 409);
  }

  // A routing mailbox with no rule id never recorded one -- a create that failed or was interrupted.
  // That does not prove no rule exists, so look it up by address and remove what is there; if the
  // listing cannot be read, keep the row rather than risk orphaning a live rule.
  if (provisioner && mailbox.kind === "routing" && !mailbox.provider_id) {
    const found = await findUpstreamByAddress(provisioner, mailbox.address);
    if (found === undefined) {
      return c.json({ detail: `Could not check ${provisioner.display} for a rule on ${mailbox.address}, so nothing was deleted. Try again.` }, 503);
    }
    if (found) await provisioner.remove(found.provider_id, mailbox.kind, mailbox.address);
    await store.deleteMailbox(c.env.AUTH_DB, mailbox.id, tenant);
    return c.json({
      deleted: true,
      notes: [found ? `Removed the routing rule ${mailbox.address} had been given, and the entry.` : "Entry removed. No routing rule had been created for it."],
      manual_steps: [],
    });
  }

  if (provisioner) {
    const result = await provisioner.remove(mailbox.provider_id ?? "", mailbox.kind, mailbox.address);
    notes = result.notes;
    manual = result.manual_steps;
  }

  // The local row goes regardless of what the backend said. Leaving it behind after the address is
  // gone upstream would show a mailbox that no longer receives anything; the manual steps are
  // returned so the admin can finish the backend side by hand where Graph cannot.
  await store.deleteMailbox(c.env.AUTH_DB, mailbox.id, tenant);
  return c.json({ deleted: true, notes, manual_steps: manual });
});

app.onError((error, c) => {
  if (error instanceof store.DuplicateMailboxError) return c.json({ detail: error.message }, 409);
  if (error instanceof ProviderError) return c.json({ detail: error.message }, error.status as 502);
  if (error instanceof ProvisioningError) return c.json({ detail: error.message }, error.status as 502);
  if (error instanceof EncryptionError) return c.json({ detail: error.message }, error.status as 400);
  console.error("mail-api error:", error instanceof Error ? error.stack ?? error.message : error);
  return c.json({ detail: "internal error" }, 500);
});

export { app };
export default { fetch: app.fetch };
