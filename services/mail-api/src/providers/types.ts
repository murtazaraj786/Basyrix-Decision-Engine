/**
 * The seam that makes this portal survive the Microsoft 365 cutover.
 *
 * Everything above this interface -- the composer, the encryption envelopes, the media pipeline,
 * the sensitivity labels, the routes -- is written against `MailProvider` and knows nothing about
 * Cloudflare Email Routing or Microsoft Graph. Bringing 365 online is then a provider swap and a
 * set of credentials, not a rewrite, and both providers can run side by side during the migration
 * (read from Graph, still send through Cloudflare, or the reverse) because the interface is the
 * only contract either of them satisfies.
 *
 * The interface is deliberately shaped after Graph's model rather than Cloudflare's, because Graph
 * is the richer of the two and the destination: folders, conversation threading, and server-side
 * message ids all exist here even though the Cloudflare provider synthesises some of them. Shaping
 * it the other way round would mean widening the interface later, which is the migration this seam
 * exists to avoid.
 */

import type { EncryptionMode } from "../encryption";

export interface ProviderCapabilities {
  /** Stable provider key -- "cloudflare" or "graph". Stored on every message row. */
  name: string;
  display: string;
  /** Server-side folders. False for Cloudflare, where "folders" are our own D1 rows. */
  serverFolders: boolean;
  /** Whether the provider can return real received mail. */
  canReceive: boolean;
  /** Whether the provider can deliver to arbitrary external recipients. */
  canSendExternal: boolean;
  /** Whether a raw RFC 5322 message can be handed over verbatim. Required for S/MIME and PGP: both
   * depend on exact MIME structure that a `{to, subject, html}` API re-encodes and breaks. */
  acceptsRawMime: boolean;
  /**
   * How inline images, video and audio reach the recipient.
   *
   * - `cid`: parts travel inside the message and the HTML references them as `cid:`. Renders with
   *   no network fetch, survives offline reading, and is what Outlook expects.
   * - `hosted`: the media stays in R2 and the HTML is rewritten to signed portal URLs before
   *   sending. The fallback when the transport cannot carry raw MIME. Functionally fine, with two
   *   honest costs: the recipient's client may block the images as remote content until they
   *   allow them, and fetching one tells us the message was opened.
   */
  inlineMedia: "cid" | "hosted";
  /** Whether sensitivity labels are enforced rather than merely recorded. True only under MIP. */
  enforcesLabels: boolean;
  /** Encryption modes this provider can actually deliver. */
  supportedEncryption: readonly EncryptionMode[];
  /** Surfaced verbatim in the portal's provider banner, so an operator can see why a mode is
   * unavailable without reading the code. */
  notes: string[];
}

export interface ProviderFolder {
  id: string;
  display: string;
  unread: number;
  total: number;
}

export interface ProviderMessageSummary {
  id: string;
  conversation_id: string | null;
  from_address: string;
  from_name: string | null;
  /** Envelope (delivering) domain when it differs from the From domain, for a "via" hint. */
  via_domain?: string | null;
  to_addresses: string[];
  subject: string | null;
  preview: string | null;
  received_at: string;
  has_attachments: boolean;
  is_read: boolean;
  /** Set when the provider can tell us the message arrived already encrypted or labelled. */
  encryption_hint: EncryptionMode | null;
}

export interface ProviderAttachment {
  id: string;
  filename: string;
  content_type: string;
  size: number;
  /** Portal-relative URL that streams the bytes. */
  download_url: string;
  is_inline: boolean;
  content_id: string | null;
}

export interface ProviderMessageDetail extends ProviderMessageSummary {
  body_html: string | null;
  body_text: string | null;
  cc_addresses: string[];
  attachments: ProviderAttachment[];
}

export interface SendRequest {
  from: string;
  to: string[];
  cc: string[];
  bcc: string[];
  subject: string;
  body_text: string;
  body_html: string | null;
  /** Fully assembled RFC 5322 message. Providers with `acceptsRawMime` should prefer this whenever
   * it is present -- it is the only form that preserves inline `cid:` media and encrypted parts. */
  raw_mime: string | null;
  headers: Record<string, string>;
}

export interface SendResult {
  provider_message_id: string | null;
}

/**
 * Whose mail a read is for. Every read takes one, so no code path can list or fetch mail without
 * naming the mailbox -- which is what makes "can this person see this message" a property of the
 * call rather than a check each route has to remember.
 *
 * - `mailbox`: mail delivered to one address. On Cloudflare that is the *envelope* recipient, so a
 *   forged `To:` header cannot place a message in someone else's mailbox.
 * - `unassigned`: mail delivered to an address no portal mailbox claims. Operator territory -- it
 *   is where `support@` lands before anyone adopts it.
 */
export type MailboxScope = { kind: "mailbox"; address: string } | { kind: "unassigned" };

export interface MailProvider {
  capabilities: ProviderCapabilities;
  listFolders(scope: MailboxScope): Promise<ProviderFolder[]>;
  listMessages(scope: MailboxScope, folderId: string, limit: number): Promise<ProviderMessageSummary[]>;
  /** Null when the message does not exist *in this scope* -- indistinguishable from not existing. */
  getMessage(scope: MailboxScope, id: string): Promise<ProviderMessageDetail | null>;
  /** Streams one attachment's bytes. Null when it is gone, or belongs to a message outside the scope. */
  getAttachment(
    scope: MailboxScope,
    messageId: string,
    attachmentId: string
  ): Promise<{ body: ReadableStream | ArrayBuffer; content_type: string; filename: string } | null>;
  /** Sends as `request.from`, which the caller has already checked the sender may use. */
  send(request: SendRequest): Promise<SendResult>;
}

export class ProviderError extends Error {
  constructor(message: string, readonly status = 502) {
    super(message);
    this.name = "ProviderError";
  }
}
