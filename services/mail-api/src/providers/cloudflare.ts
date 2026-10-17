/**
 * The provider in service today: Cloudflare Email Routing inbound, Cloudflare Email Service
 * outbound.
 *
 * Reads the `inbound_email` / `inbound_email_attachments` tables that auth-api's `email()` handler
 * writes (services/auth-api/src/inbox.ts). It deliberately only reads them: auth-api owns that
 * schema and the MIME parsing, and duplicating either here would give us two writers to one table
 * and two places for the parsing to drift. The portal is a reader of that mailbox, not a second
 * implementation of it.
 *
 * Its two real limits, both properties of Cloudflare Email Service rather than of this code:
 *
 * 1. `send()` takes `{ subject, text, html }`, not a raw RFC 5322 message. So S/MIME and PGP, which
 *    are defined entirely by their MIME structure, cannot be delivered through it -- they are
 *    excluded from `supportedEncryption` rather than silently mangled. They arrive with the Graph
 *    provider, which does take raw MIME.
 * 2. For the same reason there is no way to attach a `cid:` part, so inline media is `hosted`:
 *    the send path rewrites `cid:` references to signed portal URLs (see rewriteInlineMedia).
 *
 * `portal` encryption is unaffected by either, which is what makes it the recommended mode until
 * the cutover: the message that leaves here is a link and a notification, so the transport's MIME
 * limitations never touch the ciphertext.
 */

import type { Env } from "../env";
import { decodeMimeWords, displaySender } from "../../../shared/mail-headers";
import type {
  MailboxScope,
  MailProvider,
  ProviderAttachment,
  ProviderCapabilities,
  ProviderFolder,
  ProviderMessageDetail,
  ProviderMessageSummary,
  SendRequest,
  SendResult,
} from "./types";
import { ProviderError } from "./types";

const CAPABILITIES: ProviderCapabilities = {
  name: "cloudflare",
  display: "Cloudflare Email Routing",
  serverFolders: false,
  canReceive: true,
  canSendExternal: true,
  acceptsRawMime: false,
  inlineMedia: "hosted",
  enforcesLabels: false,
  supportedEncryption: ["none", "portal", "label"],
  notes: [
    "Inbound mail to @basyrix.com is received, parsed and stored. Free and unlimited.",
    "S/MIME and PGP need a transport that accepts raw MIME — they unlock with the Microsoft 365 provider.",
    "Sensitivity labels are recorded and sent as msip_labels headers, but nothing enforces them until Purview is connected.",
    "Inline images and video are sent as hosted links rather than embedded parts.",
  ],
};

interface InboundRow {
  id: string;
  message_id: string | null;
  /** Envelope sender; see services/shared/mail-headers.ts. */
  from_address: string;
  header_from_address?: string | null;
  header_from_name?: string | null;
  to_address: string;
  subject: string | null;
  raw_size: number;
  received_at: string;
  forwarded_at: string | null;
  body_text: string | null;
  body_html: string | null;
}

/** Header From with a decoded display name, falling back to the envelope sender on rows recorded
 * before the header was kept. `via` names the delivering domain when it differs from the From. */
function senderFields(row: InboundRow): { from_address: string; from_name: string | null; via_domain: string | null } {
  const sender = displaySender(row);
  return { from_address: sender.address, from_name: sender.name, via_domain: sender.via };
}

/** First ~200 characters of the text body, for the message list. Built from `body_text` rather than
 * by stripping the HTML: the text alternative is what the sender wrote for exactly this purpose. */
function preview(row: Pick<InboundRow, "body_text">): string | null {
  if (!row.body_text) return null;
  return row.body_text.replace(/\s+/g, " ").trim().slice(0, 200) || null;
}

/**
 * The WHERE fragment restricting `inbound_email` (aliased `e`) to one scope. `to_address` is the
 * envelope recipient Email Routing delivered to, not the `To:` header. Unassigned is everything no
 * portal mailbox claims, read live from `mail_mailbox` so it never drifts from the admin page.
 */
export function scopeClause(scope: MailboxScope): { sql: string; binds: string[] } {
  if (scope.kind === "mailbox") return { sql: "lower(e.to_address) = ?", binds: [scope.address.trim().toLowerCase()] };
  return { sql: "NOT EXISTS (SELECT 1 FROM mail_mailbox m WHERE m.address = lower(e.to_address))", binds: [] };
}

export class CloudflareMailProvider implements MailProvider {
  readonly capabilities = CAPABILITIES;

  constructor(private readonly env: Env) {}

  /**
   * Synthetic. Email Routing has no folder concept -- everything delivered to the Worker lands in
   * one stream -- so "Inbox" is the whole of the scope, and the counts come from the table. The portal
   * renders this identically to Graph's real folder list, which is the point of returning it at all
   * rather than special-casing the UI.
   */
  async listFolders(scope: MailboxScope): Promise<ProviderFolder[]> {
    const where = scopeClause(scope);
    const row = await this.env.AUTH_DB.prepare(`SELECT COUNT(*) AS total FROM inbound_email e WHERE ${where.sql}`)
      .bind(...where.binds)
      .first<{ total: number }>()
      .catch(() => null); // table does not exist until the first message arrives
    const total = row?.total ?? 0;
    return [{ id: "inbox", display: "Inbox", unread: 0, total }];
  }

  async listMessages(scope: MailboxScope, _folderId: string, limit: number): Promise<ProviderMessageSummary[]> {
    const where = scopeClause(scope);
    // Only the start of each body: the list shows a 200-character preview, and pulling 100 full
    // bodies out of D1 and through JSON was most of what made the inbox slow to open.
    const listSql = (senderColumns: string) =>
      `SELECT e.id, e.message_id, e.from_address${senderColumns}, e.to_address, e.subject, e.raw_size, e.received_at, e.forwarded_at, substr(e.body_text, 1, 600) AS body_text
       FROM inbound_email e WHERE ${where.sql} ORDER BY e.rowid DESC LIMIT ?`;
    const run = (sql: string) => this.env.AUTH_DB.prepare(sql).bind(...where.binds, limit).all<InboundRow>();
    // auth-api adds the header-From columns the next time it records or lists mail. Until then the
    // columns are missing, so fall back to the old shape rather than showing an empty inbox.
    const { results } = await run(listSql(", e.header_from_address, e.header_from_name"))
      .catch((error: unknown) =>
        /no such column/i.test(error instanceof Error ? error.message : String(error)) ? run(listSql("")) : Promise.reject(error)
      )
      .catch(() => ({ results: [] as InboundRow[] }));

    const rows = results ?? [];
    if (rows.length === 0) return [];

    const { results: attachmentRows } = await this.env.AUTH_DB.prepare(
      `SELECT DISTINCT email_id FROM inbound_email_attachments WHERE email_id IN (${rows.map(() => "?").join(",")})`
    )
      .bind(...rows.map((row) => row.id))
      .all<{ email_id: string }>()
      .catch(() => ({ results: [] as { email_id: string }[] }));
    const withAttachments = new Set((attachmentRows ?? []).map((row) => row.email_id));

    return rows.map((row) => ({
      id: row.id,
      conversation_id: null,
      ...senderFields(row),
      to_addresses: [row.to_address],
      subject: decodeMimeWords(row.subject),
      preview: preview(row),
      received_at: row.received_at,
      has_attachments: withAttachments.has(row.id),
      // Email Routing gives us no read state -- there is no client marking anything read. Reported
      // as read rather than unread so the portal does not show a permanently-bold inbox.
      is_read: true,
      encryption_hint: null,
    }));
  }

  async getMessage(scope: MailboxScope, id: string): Promise<ProviderMessageDetail | null> {
    const where = scopeClause(scope);
    const row = await this.env.AUTH_DB.prepare(`SELECT e.* FROM inbound_email e WHERE e.id = ? AND ${where.sql}`)
      .bind(id, ...where.binds)
      .first<InboundRow>()
      .catch(() => null);
    if (!row) return null;

    const { results } = await this.env.AUTH_DB.prepare(
      "SELECT id, filename, content_type, size FROM inbound_email_attachments WHERE email_id = ? ORDER BY rowid ASC"
    )
      .bind(id)
      .all<{ id: string; filename: string; content_type: string; size: number }>()
      .catch(() => ({ results: [] as { id: string; filename: string; content_type: string; size: number }[] }));

    const attachments: ProviderAttachment[] = (results ?? []).map((attachment) => ({
      id: attachment.id,
      filename: attachment.filename,
      content_type: attachment.content_type,
      size: attachment.size,
      download_url: `/mail/messages/${id}/attachments/${attachment.id}`,
      // postal-mime's inline/attachment distinction is not persisted by inbox.ts, so everything
      // received is presented as an attachment. Over-listing is the safe direction: a reader sees
      // an inline image twice at worst, rather than a file they were sent going unmentioned.
      is_inline: false,
      content_id: null,
    }));

    return {
      id: row.id,
      conversation_id: null,
      ...senderFields(row),
      to_addresses: [row.to_address],
      cc_addresses: [],
      subject: decodeMimeWords(row.subject),
      preview: preview(row),
      received_at: row.received_at,
      has_attachments: attachments.length > 0,
      is_read: true,
      encryption_hint: null,
      body_html: row.body_html,
      body_text: row.body_text,
      attachments,
    };
  }

  async getAttachment(scope: MailboxScope, messageId: string, attachmentId: string) {
    // Joined to the message so the scope applies to attachments too: knowing an attachment id is
    // not enough to fetch it from a mailbox you cannot read.
    const where = scopeClause(scope);
    const attachment = await this.env.AUTH_DB.prepare(
      `SELECT a.filename, a.content_type, a.r2_key FROM inbound_email_attachments a
       JOIN inbound_email e ON e.id = a.email_id
       WHERE a.id = ? AND a.email_id = ? AND ${where.sql}`
    )
      .bind(attachmentId, messageId, ...where.binds)
      .first<{ filename: string; content_type: string; r2_key: string }>()
      .catch(() => null);
    if (!attachment) return null;

    const object = await this.env.MAIL_ATTACHMENTS.get(attachment.r2_key);
    if (!object) return null;
    return { body: object.body as ReadableStream, content_type: attachment.content_type || "application/octet-stream", filename: attachment.filename };
  }

  async send(request: SendRequest): Promise<SendResult> {
    if (!this.env.EMAIL) {
      // Loud, unlike the password-reset path in auth-api which swallows this. There a failure is
      // invisible by design; here a human pressed Send and is entitled to know it did not go.
      throw new ProviderError(
        "Outbound mail is not configured: the sending domain has not been onboarded to Cloudflare Email Service. See docs/cloudflare-email-setup.md.",
        503
      );
    }

    const from = request.from || this.env.MAIL_FROM || "no-reply@basyrix.com";
    // Email Service takes one recipient per call, so cc and bcc are additional sends rather than
    // headers. bcc stays genuinely blind because each send names only its own recipient.
    const recipients = [...request.to, ...request.cc, ...request.bcc];
    if (recipients.length === 0) throw new ProviderError("a message needs at least one recipient", 400);

    let lastId: string | null = null;
    for (const recipient of recipients) {
      try {
        const result = await this.env.EMAIL.send({
          from,
          to: recipient,
          subject: request.subject,
          text: request.body_text,
          ...(request.body_html ? { html: request.body_html } : {}),
        });
        lastId = (result && typeof result === "object" && "messageId" in result ? result.messageId : null) ?? lastId;
      } catch (error) {
        throw new ProviderError(
          `delivery to ${recipient} failed: ${error instanceof Error ? error.message : String(error)}`,
          502
        );
      }
    }
    return { provider_message_id: lastId };
  }
}
