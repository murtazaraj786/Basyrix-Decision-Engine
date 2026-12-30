import type { AuthEnv } from "../../shared/auth";
import type { RateLimitEnv } from "../../shared/rate-limit";

/** Shape of the Cloudflare `send_email` binding. Structurally typed rather than importing Workers
 * types, mirroring services/auth-api/src/mailer.ts so the two stay swappable. */
export interface EmailBinding {
  send(message: { from: string; to: string; subject: string; text?: string; html?: string; raw?: string }): Promise<{ messageId?: string } | void>;
}

export interface Env extends AuthEnv, RateLimitEnv {
  /** Review/canary gate. Unset keeps new PQ writes and enrollment disabled. */
  MAIL_PQC_ENABLED?: string;
  /** Enable only after the PQ mail protocol/runtime release gates pass. */
  MAIL_PQC_STRICT?: string;
  /**
   * The mail surface reuses AUTH_DB rather than taking an eleventh database. This account is at
   * Cloudflare's 10-D1 limit (the same constraint documented in services/auth-api/src/inbox.ts),
   * and the inbound tables this service reads -- `inbound_email`, `inbound_email_attachments` --
   * already live there. Every table this service owns is prefixed `mail_` so the two sets of
   * tables never collide in the shared database.
   */
  AUTH_DB: D1Database;

  /**
   * The same bucket auth-api's email() handler writes inbound attachments into. Composer media
   * (inline images, video, audio, ordinary attachments) is written here too, under a distinct
   * `outbound/` key prefix, so one lifecycle rule covers all mail binaries.
   */
  MAIL_ATTACHMENTS: R2Bucket;

  /** Cloudflare Email Service, used by the `cloudflare` provider to actually deliver. Absent until
   * the sending domain is onboarded -- send then fails loudly rather than silently, because unlike
   * a password-reset the caller is a human who pressed Send and needs to know it didn't go. */
  EMAIL?: EmailBinding;

  /** Envelope sender for provider `cloudflare`, e.g. "no-reply@basyrix.com". */
  MAIL_FROM?: string;

  /** Public origin of the portal, used to build secure-link URLs handed to external recipients. */
  MAIL_PORTAL_URL?: string;

  // ---- Microsoft 365 (provider `graph`) -------------------------------------------------------
  // All four are required together; any missing one leaves the Graph provider unconfigured and the
  // service falls back to `cloudflare`. See docs/mail-portal.md for the app-registration steps.

  /** Entra ID tenant GUID or verified domain, e.g. "contoso.onmicrosoft.com". */
  MS_TENANT_ID?: string;
  /** Application (client) ID of the Entra app registration. */
  MS_CLIENT_ID?: string;
  /** Client secret for that registration. Set via `wrangler secret put`, never in [vars]. */
  MS_CLIENT_SECRET?: string;
  /** The mailbox this deployment operates on, e.g. "soc@basyrix.com". Graph application
   * permissions are tenant-wide, so this is what scopes us to one mailbox. */
  MS_MAILBOX?: string;

  /** Forces a provider regardless of what is configured. "cloudflare" | "graph". Mostly a testing
   * and cutover-rehearsal lever -- normal operation auto-detects. */
  MAIL_PROVIDER?: string;

  // ---- Mailbox provisioning (the admin portal) ------------------------------------------------
  // Creating mailboxes needs credentials that plain delivery does not, so these are separate from
  // the delivery config above. Without them the portal still reads and sends; only mailbox
  // *creation* is unavailable, and the admin UI says so rather than offering a dead button.

  /** Cloudflare API token with the zone-level "Email Routing Rules" permission. Note that this
   * permission covers /email/routing/rules but NOT the top-level enable endpoint -- see
   * docs/cloudflare-email-setup.md, where that exact distinction cost a day. */
  CF_API_TOKEN?: string;
  /** Zone id for the mail domain. */
  CF_ZONE_ID?: string;
  /** Worker that inbound routing rules deliver into. auth-api owns the email() handler today. */
  MAIL_INBOUND_WORKER?: string;
  /** The only domain mailboxes may be created on. Guards against an operator pointing a routing
   * rule at a domain this deployment does not own. */
  MAIL_DOMAIN?: string;
  /** "true" lets platform admins read every mailbox, read-only and logged. Off by default: admins
   * manage mailboxes and read the unassigned stream, but not other people's mail. See src/access.ts. */
  MAIL_ADMIN_OVERSIGHT?: string;
}
