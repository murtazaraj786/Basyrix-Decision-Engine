/**
 * Microsoft 365 provider, via Microsoft Graph.
 *
 * This is what the portal runs on once real mailboxes exist. Nothing above the `MailProvider`
 * interface changes when it takes over: same composer, same encryption envelopes, same media
 * pipeline, same routes. What changes is what becomes *possible*, and all of it follows from one
 * property the Cloudflare transport does not have -- Graph accepts a raw RFC 5322 message.
 *
 * `POST /users/{mailbox}/sendMail` with `Content-Type: text/plain` and a base64-encoded MIME body
 * hands Exchange the exact bytes we built (confirmed against the Graph reference -- it answers
 * `202 Accepted`, and `400 ErrorMimeContentInvalidBase64String` if the encoding is wrong). Because
 * the structure survives intact, three things start working that could not before:
 *
 * - **S/MIME**: the `application/pkcs7-mime` part reaches Outlook and OWA unmangled, so encrypted
 *   mail opens natively with no portal step. Graph caps S/MIME payloads at 4 MB and answers
 *   `413` past it, which is enforced here rather than discovered by a user.
 * - **PGP/MIME**: the RFC 3156 `multipart/encrypted` structure likewise arrives intact.
 * - **Sensitivity labels**: `msip_labels` is not an `x-` header, and Graph's JSON
 *   `internetMessageHeaders` only accepts `x-` prefixed custom headers -- so the MIME path is the
 *   only way to stamp a real MIP label. Once stamped, Purview enforces it; the same call under the
 *   Cloudflare provider only records it.
 *
 * Inline media also switches from `hosted` to `cid`, so embedded images and video travel inside the
 * message instead of as remote links the recipient's client may block.
 *
 * ## Permissions
 *
 * Application permissions on an Entra app registration, admin-consented: `Mail.Send`,
 * `Mail.ReadWrite` (`Mail.Read` suffices if drafts stay on our side). Application permissions are
 * tenant-wide by default -- every mailbox in the tenant -- which is more reach than this needs, so
 * scope them down with an Exchange application access policy limiting the app to `MS_MAILBOX`.
 * Setup steps are in docs/mail-portal.md.
 */

import type { Env } from "../env";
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

const GRAPH = "https://graph.microsoft.com/v1.0";

/** Graph's documented ceiling for an S/MIME payload. Past it the API answers 413, so the check is
 * here to produce a message that says what to do rather than surfacing a raw Graph error. */
const MAX_SMIME_BYTES = 4 * 1024 * 1024;

export interface GraphConfig {
  tenant_id: string;
  client_id: string;
  client_secret: string;
  mailbox: string;
}

/** Whether this deployment has everything Graph needs. All four or none -- a half-configured
 * provider that fails at send time is worse than one that never claims to be available. */
export function graphConfigFromEnv(env: Env): GraphConfig | null {
  const { MS_TENANT_ID, MS_CLIENT_ID, MS_CLIENT_SECRET, MS_MAILBOX } = env;
  if (!MS_TENANT_ID || !MS_CLIENT_ID || !MS_CLIENT_SECRET || !MS_MAILBOX) return null;
  return { tenant_id: MS_TENANT_ID, client_id: MS_CLIENT_ID, client_secret: MS_CLIENT_SECRET, mailbox: MS_MAILBOX };
}

const CAPABILITIES: ProviderCapabilities = {
  name: "graph",
  display: "Microsoft 365 (Exchange Online)",
  serverFolders: true,
  canReceive: true,
  canSendExternal: true,
  acceptsRawMime: true,
  inlineMedia: "cid",
  enforcesLabels: true,
  supportedEncryption: ["none", "portal", "smime", "pgp", "label"],
  notes: [
    "Raw MIME delivery, so S/MIME and PGP arrive structurally intact and open natively in Outlook.",
    "Sensitivity labels are applied as real MIP labels and enforced by Purview.",
    "Inline images, video and audio travel inside the message as cid: parts.",
    "S/MIME payloads are capped at 4 MB by Graph.",
  ],
};

/**
 * Token cache, per isolate. A client-credentials token is valid for roughly an hour and fetching
 * one costs a round trip to login.microsoftonline.com on the critical path of every request, so it
 * is cached. The 60-second safety margin covers clock skew between us and Entra -- without it a
 * token can be accepted here and rejected by Graph microseconds later.
 */
let cachedToken: { value: string; expiresAt: number } | null = null;

export function resetTokenCacheForTests(): void {
  cachedToken = null;
}

async function accessToken(config: GraphConfig): Promise<string> {
  if (cachedToken && cachedToken.expiresAt > Date.now() + 60_000) return cachedToken.value;

  const response = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(config.tenant_id)}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: config.client_id,
      client_secret: config.client_secret,
      scope: "https://graph.microsoft.com/.default",
      grant_type: "client_credentials",
    }),
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    // Entra's error body names the actual cause (AADSTS code) and is far more useful than the
    // status alone -- consent not granted and a wrong secret both present as 401 otherwise.
    throw new ProviderError(`Microsoft 365 sign-in failed (${response.status}): ${detail.slice(0, 300)}`, 502);
  }

  const body = (await response.json()) as { access_token?: string; expires_in?: number };
  if (!body.access_token) throw new ProviderError("Microsoft 365 sign-in returned no access token", 502);

  cachedToken = { value: body.access_token, expiresAt: Date.now() + (body.expires_in ?? 3600) * 1000 };
  return cachedToken.value;
}

/** Graph's error envelope is `{ error: { code, message } }`. Surfacing `code` matters because
 * several distinct failures share a status -- `ErrorAccessDenied` (no application access policy)
 * and `MailboxNotEnabledForRESTAPI` are both 403 with very different fixes. */
async function graphError(response: Response): Promise<ProviderError> {
  const body = await response.json().catch(() => null) as { error?: { code?: string; message?: string } } | null;
  const code = body?.error?.code ? `${body.error.code}: ` : "";
  const message = body?.error?.message ?? (await response.text().catch(() => "")) ?? "unknown error";
  return new ProviderError(`Microsoft Graph ${response.status} -- ${code}${message}`.slice(0, 400), response.status === 404 ? 404 : 502);
}

interface GraphRecipient {
  emailAddress?: { address?: string; name?: string };
}

interface GraphMessage {
  id: string;
  conversationId?: string;
  subject?: string;
  bodyPreview?: string;
  receivedDateTime?: string;
  isRead?: boolean;
  hasAttachments?: boolean;
  from?: GraphRecipient;
  sender?: GraphRecipient;
  toRecipients?: GraphRecipient[];
  ccRecipients?: GraphRecipient[];
  body?: { contentType?: string; content?: string };
}

function addressesOf(recipients: GraphRecipient[] | undefined): string[] {
  return (recipients ?? []).map((entry) => entry.emailAddress?.address).filter((value): value is string => Boolean(value));
}

/**
 * Detects mail that arrived already protected, so the reading pane can say so rather than showing
 * an apparently-empty body. The three content types are the wire signatures of S/MIME
 * enveloped-data, PGP/MIME and Purview's own OME wrapper respectively.
 */
function encryptionHint(message: GraphMessage): ProviderMessageSummary["encryption_hint"] {
  const contentType = message.body?.contentType?.toLowerCase() ?? "";
  const subject = message.subject?.toLowerCase() ?? "";
  if (contentType.includes("pkcs7")) return "smime";
  if (contentType.includes("pgp")) return "pgp";
  if (subject.includes("encrypted message") || message.bodyPreview?.includes("message.rpmsg")) return "portal";
  return null;
}

function toSummary(message: GraphMessage): ProviderMessageSummary {
  return {
    id: message.id,
    conversation_id: message.conversationId ?? null,
    from_address: message.from?.emailAddress?.address ?? message.sender?.emailAddress?.address ?? "(unknown)",
    from_name: message.from?.emailAddress?.name ?? null,
    to_addresses: addressesOf(message.toRecipients),
    subject: message.subject ?? null,
    preview: message.bodyPreview ?? null,
    received_at: message.receivedDateTime ?? new Date().toISOString(),
    has_attachments: Boolean(message.hasAttachments),
    is_read: Boolean(message.isRead),
    encryption_hint: encryptionHint(message),
  };
}

function base64Encode(value: string): string {
  // The MIME string may contain non-ASCII (an encoded-word's raw bytes, a UTF-8 body part), and
  // btoa throws on any code point above 0xFF. Encoding to UTF-8 bytes first is what makes this
  // correct rather than intermittently broken on accented names.
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export class GraphMailProvider implements MailProvider {
  readonly capabilities = CAPABILITIES;

  constructor(private readonly config: GraphConfig) {}

  private async request(path: string, init: RequestInit = {}): Promise<Response> {
    const token = await accessToken(this.config);
    const response = await fetch(`${GRAPH}${path}`, {
      ...init,
      headers: { authorization: `Bearer ${token}`, ...(init.headers ?? {}) },
    });
    if (!response.ok) throw await graphError(response);
    return response;
  }

  /**
   * The Graph path segment for a scope. Each portal mailbox is its own Exchange mailbox, so reads
   * go to `/users/{address}` -- the application access policy (docs/mail-portal.md §3.2) must
   * include every mailbox the portal serves, or Graph answers 403 and nothing is exposed.
   * Unassigned has no meaning on Exchange: undeliverable mail bounces rather than pooling.
   */
  private mailboxPath(scope: MailboxScope): string | null {
    return scope.kind === "mailbox" ? encodeURIComponent(scope.address) : null;
  }

  async listFolders(scope: MailboxScope): Promise<ProviderFolder[]> {
    const mailbox = this.mailboxPath(scope);
    if (!mailbox) return [];
    const response = await this.request(`/users/${mailbox}/mailFolders?$top=50`);
    const body = (await response.json()) as {
      value?: { id: string; displayName?: string; unreadItemCount?: number; totalItemCount?: number }[];
    };
    return (body.value ?? []).map((folder) => ({
      id: folder.id,
      display: folder.displayName ?? folder.id,
      unread: folder.unreadItemCount ?? 0,
      total: folder.totalItemCount ?? 0,
    }));
  }

  async listMessages(mailboxScope: MailboxScope, folderId: string, limit: number): Promise<ProviderMessageSummary[]> {
    const mailbox = this.mailboxPath(mailboxScope);
    if (!mailbox) return [];
    // $select keeps the response small -- without it Graph returns the full body of every message
    // in the list, which for a 100-message page is megabytes for something the list never renders.
    const select = "id,conversationId,subject,bodyPreview,receivedDateTime,isRead,hasAttachments,from,sender,toRecipients";
    const scope = folderId && folderId !== "inbox" ? `/mailFolders/${encodeURIComponent(folderId)}` : "/mailFolders/inbox";
    const response = await this.request(
      `/users/${mailbox}${scope}/messages?$top=${Math.min(limit, 200)}&$select=${select}&$orderby=receivedDateTime desc`
    );
    const body = (await response.json()) as { value?: GraphMessage[] };
    return (body.value ?? []).map(toSummary);
  }

  async getMessage(scope: MailboxScope, id: string): Promise<ProviderMessageDetail | null> {
    const mailbox = this.mailboxPath(scope);
    if (!mailbox) return null;
    let response: Response;
    try {
      // Addressed through the mailbox, so a message id from another mailbox is a 404 here.
      response = await this.request(`/users/${mailbox}/messages/${encodeURIComponent(id)}`);
    } catch (error) {
      if (error instanceof ProviderError && error.status === 404) return null;
      throw error;
    }
    const message = (await response.json()) as GraphMessage;

    let attachments: ProviderAttachment[] = [];
    if (message.hasAttachments) {
      const list = await this.request(
        `/users/${mailbox}/messages/${encodeURIComponent(id)}/attachments?$select=id,name,contentType,size,isInline,contentId`
      );
      const body = (await list.json()) as {
        value?: { id: string; name?: string; contentType?: string; size?: number; isInline?: boolean; contentId?: string }[];
      };
      attachments = (body.value ?? []).map((attachment) => ({
        id: attachment.id,
        filename: attachment.name ?? "attachment",
        content_type: attachment.contentType ?? "application/octet-stream",
        size: attachment.size ?? 0,
        download_url: `/mail/messages/${encodeURIComponent(id)}/attachments/${encodeURIComponent(attachment.id)}`,
        is_inline: Boolean(attachment.isInline),
        content_id: attachment.contentId ?? null,
      }));
    }

    const isHtml = (message.body?.contentType ?? "").toLowerCase() === "html";
    return {
      ...toSummary(message),
      cc_addresses: addressesOf(message.ccRecipients),
      body_html: isHtml ? message.body?.content ?? null : null,
      body_text: isHtml ? null : message.body?.content ?? null,
      attachments,
    };
  }

  async getAttachment(scope: MailboxScope, messageId: string, attachmentId: string) {
    const mailbox = this.mailboxPath(scope);
    if (!mailbox) return null;
    const metaResponse = await this.request(
      `/users/${mailbox}/messages/${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(attachmentId)}?$select=name,contentType`
    ).catch((error) => {
      if (error instanceof ProviderError && error.status === 404) return null;
      throw error;
    });
    if (!metaResponse) return null;
    const meta = (await metaResponse.json()) as { name?: string; contentType?: string };

    // `/$value` streams the raw bytes. The alternative -- reading `contentBytes` off the JSON
    // representation -- would buffer a base64 string of the whole file in the isolate's memory.
    const contentResponse = await this.request(
      `/users/${mailbox}/messages/${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(attachmentId)}/$value`
    );
    return {
      body: contentResponse.body as ReadableStream,
      content_type: meta.contentType ?? "application/octet-stream",
      filename: meta.name ?? "attachment",
    };
  }

  async send(request: SendRequest): Promise<SendResult> {
    // Sent from the mailbox it is from, so it lands in that mailbox's Sent Items. The route has
    // already checked the sender may send as it.
    const mailbox = encodeURIComponent(request.from || this.config.mailbox);
    if (request.raw_mime) {
      const encoded = base64Encode(request.raw_mime);
      if (encoded.length > MAX_SMIME_BYTES) {
        throw new ProviderError(
          "Message exceeds the 4 MB limit Microsoft Graph applies to MIME payloads. Send large files as a link rather than an attachment.",
          413
        );
      }
      // 202 Accepted, with no body. Graph has accepted the message for delivery; it has not
      // delivered it, and there is no id to return -- Exchange assigns one asynchronously.
      await this.request(`/users/${mailbox}/sendMail`, {
        method: "POST",
        headers: { "content-type": "text/plain" },
        body: encoded,
      });
      return { provider_message_id: null };
    }

    // JSON path: only reachable for an unencrypted message with no inline media, since everything
    // else needs the MIME structure above. Custom headers here are restricted by Graph to the `x-`
    // prefix, so the label headers are filtered rather than sent and silently rejected.
    const message = {
      subject: request.subject,
      body: request.body_html ? { contentType: "HTML", content: request.body_html } : { contentType: "Text", content: request.body_text },
      toRecipients: request.to.map((address) => ({ emailAddress: { address } })),
      ccRecipients: request.cc.map((address) => ({ emailAddress: { address } })),
      bccRecipients: request.bcc.map((address) => ({ emailAddress: { address } })),
      ...(Object.keys(request.headers).length
        ? {
            internetMessageHeaders: Object.entries(request.headers)
              .filter(([name]) => name.toLowerCase().startsWith("x-"))
              .slice(0, 5) // Graph caps custom headers at five
              .map(([name, value]) => ({ name, value })),
          }
        : {}),
    };

    await this.request(`/users/${mailbox}/sendMail`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ message, saveToSentItems: true }),
    });
    return { provider_message_id: null };
  }
}
