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
}
