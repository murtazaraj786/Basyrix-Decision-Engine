import type { AuthEnv } from "../../shared/auth";
import type { MailerEnv } from "./mailer";
import type { TurnstileEnv } from "./turnstile";
import type { SignupGuardEnv } from "./signup-guard";
import type { RateLimitEnv } from "../../shared/rate-limit";

export interface Env extends AuthEnv, MailerEnv, TurnstileEnv, SignupGuardEnv, RateLimitEnv {
  /** Extra links for platform admins' settings page (GET /admin-links): a JSON array of
   * { label, url }. A Worker secret, because this repo is public. */
  ADMIN_LINKS?: string;
  SETUP_VAULT_KEY?: string;
  /** Base URL for verification links sent to Basyrix Shield signups. Defaults to
   * https://spyshield.basyrix.com. */
  SHIELD_BASE_URL?: string;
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
}
