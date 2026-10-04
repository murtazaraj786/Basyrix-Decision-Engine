import type { AuthEnv } from "../../shared/auth";
import type { MailerEnv } from "./mailer";

export interface Env extends AuthEnv, MailerEnv {
  /** Team domain for Cloudflare Access JWT verification, e.g. "yourteam.cloudflareaccess.com" --
   * unset until Access is configured in the Cloudflare dashboard, at which point GET /access-login
   * starts working (it 500s clearly until then, same pattern as a missing JWT_SIGNING_SECRET). */
  ACCESS_TEAM_DOMAIN?: string;
  /** The Access application's Audience (AUD) tag, from the Access application's Overview page. */
  ACCESS_AUD?: string;
  /** Test/staging escape hatch: when set to "true", reset-request responses include the plaintext
   * reset token. Leave unset in production until email delivery is wired. */
  DEBUG_RETURN_PASSWORD_RESET_TOKEN?: string;
  /** Attachment binary storage for the admin webmail tool (GET /inbound-email/*), bound only to
   * auth-api -- see [[r2_buckets]] in wrangler.toml. */
  MAIL_ATTACHMENTS: R2Bucket;
  /** Safety-net destination for every inbound @basyrix.com message, forwarded via
   * message.forward() in the email() handler. Must already be a verified Email Routing
   * destination address (a separate verification step from Email Sending domain onboarding --
   * see docs/cloudflare-email-setup.md) or every forward attempt fails (logged, non-fatal). */
  FORWARD_TO_ADDRESS?: string;
  /** OAuth (src/oauth.ts). All optional; the defaults are the production Basyrix Shield values.
   * OAUTH_ISSUER: issuer base URL. OAUTH_RESOURCES: comma-separated resource identifiers tokens may
   * be issued for (the plugin's MCP endpoint). OAUTH_REDIRECT_HOSTS: comma-separated hostnames a
   * registered client may redirect to. */
  OAUTH_ISSUER?: string;
  OAUTH_RESOURCES?: string;
  OAUTH_REDIRECT_HOSTS?: string;
}
