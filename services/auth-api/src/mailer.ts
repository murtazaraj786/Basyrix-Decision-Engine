/**
 * Outbound transactional email via Cloudflare Email Service (the `send_email` binding).
 *
 * Deliberately Cloudflare-native rather than a third-party provider (Resend/SendGrid/SES), matching
 * the platform's "stay on Cloudflare" constraint. Sending mail from a Worker by hand isn't an
 * option: Workers can't open outbound connections on port 25, and even if they could, they run on
 * shared anycast IPs with no controllable reverse-DNS record, so Gmail/Outlook would reject or
 * spam-folder everything. Email Service handles the MTA, DKIM signing and IP reputation.
 *
 * The account is on Workers Paid (since 2026-07-26), so sending to arbitrary recipients is allowed
 * (3,000/month included). Delivery still depends on basyrix.com being onboarded to Email Sending
 * in the dashboard (docs/cloudflare-email-setup.md, step 1); until then, and on any transient send
 * error, sends fail -- which is why every failure here is non-fatal (see sendPasswordResetEmail).
 */

/** Shape of the Cloudflare `send_email` binding. Structurally typed rather than importing Workers
 * types, so this module stays dependency-free like the rest of the shared auth code. */
export interface EmailBinding {
  send(message: {
    from: string;
    to: string;
    subject: string;
    text?: string;
    html?: string;
  }): Promise<{ messageId?: string } | void>;
}

export interface MailerEnv {
  /** Bound in wrangler.toml via [[send_email]]. Absent until Email Service is configured. */
  EMAIL?: EmailBinding;
  /** Envelope sender, e.g. "no-reply@basyrix.com". Must be on an onboarded sending domain. */
  EMAIL_FROM?: string;
  /** Base URL used to build the reset link, e.g. "https://secops.basyrix.com". */
  APP_BASE_URL?: string;
}

export type MailResult = { sent: true } | { sent: false; reason: string };

const DEFAULT_FROM = "no-reply@basyrix.com";
const DEFAULT_BASE_URL = "https://secops.basyrix.com";

function resetLink(env: MailerEnv, token: string, email: string): string {
  const base = (env.APP_BASE_URL ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  return `${base}/login?reset_token=${encodeURIComponent(token)}&email=${encodeURIComponent(email)}`;
}

function resetText(link: string, ttlMinutes: number): string {
  return [
    "Someone requested a password reset for your Basyrix account.",
    "",
    "Set a new password:",
    link,
    "",
    `This link expires in ${ttlMinutes} minutes and can only be used once.`,
    "If you didn't request this, you can ignore this email -- your password won't change.",
  ].join("\n");
}

function resetHtml(link: string, ttlMinutes: number): string {
  return `<!doctype html>
<html><body style="margin:0;padding:24px;background:#0A0C10;color:#E2E8F0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif">
  <div style="max-width:480px;margin:0 auto;background:#161B26;border:1px solid #1E2D40;border-radius:12px;padding:28px">
    <div style="font-weight:700;font-size:15px;color:#37C3EC;letter-spacing:-.02em;margin-bottom:18px">BASYRIX</div>
    <h1 style="font-size:17px;margin:0 0 10px">Reset your password</h1>
    <p style="color:#94A3B8;font-size:13px;line-height:1.6;margin:0 0 20px">
      Someone requested a password reset for your Basyrix account.
    </p>
    <a href="${link}" style="display:inline-block;padding:11px 18px;border-radius:6px;background:#37C3EC;color:#000;font-weight:700;font-size:13px;text-decoration:none">Set a new password</a>
    <p style="color:#64748B;font-size:11.5px;line-height:1.6;margin:20px 0 0">
      This link expires in ${ttlMinutes} minutes and can only be used once.<br>
      If you didn't request this, you can ignore this email &mdash; your password won't change.
    </p>
  </div>
</body></html>`;
}

/**
 * Never throws. A mail failure must not change what /password-reset/request returns: that route
 * answers identically whether or not the account exists, and a delivery error surfacing to the
 * caller would leak exactly that. Callers log the reason and carry on.
 */
export async function sendPasswordResetEmail(
  env: MailerEnv,
  input: { to: string; token: string; ttlSeconds: number }
): Promise<MailResult> {
  if (!env.EMAIL) return { sent: false, reason: "EMAIL binding not configured" };

  const ttlMinutes = Math.max(1, Math.round(input.ttlSeconds / 60));
  const link = resetLink(env, input.token, input.to);

  try {
    await env.EMAIL.send({
      from: env.EMAIL_FROM ?? DEFAULT_FROM,
      to: input.to,
      subject: "Reset your Basyrix password",
      text: resetText(link, ttlMinutes),
      html: resetHtml(link, ttlMinutes),
    });
    return { sent: true };
  } catch (error) {
    // E.g. the sending domain isn't onboarded to Email Sending yet, or a transient send error.
    return { sent: false, reason: error instanceof Error ? error.message : String(error) };
  }
}

/** The invite link lands on the same set-password form as a reset -- an invite token is a password
 * reset token with a longer life -- but under its own parameter so the page can say "set up your
 * account" rather than "reset your password" to someone who never had one. */
export function inviteLink(env: MailerEnv, token: string, email: string): string {
  const base = (env.APP_BASE_URL ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  return `${base}/login?invite_token=${encodeURIComponent(token)}&email=${encodeURIComponent(email)}`;
}

function inviteText(link: string, ttlHours: number): string {
  return [
    "You've been invited to a Basyrix workspace.",
    "",
    "Choose a password to finish setting up your account:",
    link,
    "",
    `This link expires in ${ttlHours} hours and can only be used once.`,
    "If you weren't expecting this, you can ignore this email -- no account access is possible without it.",
  ].join("\n");
}

function inviteHtml(link: string, ttlHours: number): string {
  return `<!doctype html>
<html><body style="margin:0;padding:24px;background:#0A0C10;color:#E2E8F0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif">
  <div style="max-width:480px;margin:0 auto;background:#161B26;border:1px solid #1E2D40;border-radius:12px;padding:28px">
    <div style="font-weight:700;font-size:15px;color:#37C3EC;letter-spacing:-.02em;margin-bottom:18px">BASYRIX</div>
    <h1 style="font-size:17px;margin:0 0 10px">You've been invited</h1>
    <p style="color:#94A3B8;font-size:13px;line-height:1.6;margin:0 0 20px">
      An administrator added you to a Basyrix workspace. Choose a password to finish setting up your account.
    </p>
    <a href="${link}" style="display:inline-block;padding:11px 18px;border-radius:6px;background:#37C3EC;color:#000;font-weight:700;font-size:13px;text-decoration:none">Set up your account</a>
    <p style="color:#64748B;font-size:11.5px;line-height:1.6;margin:20px 0 0">
      This link expires in ${ttlHours} hours and can only be used once.<br>
      If you weren't expecting this, you can ignore this email.
    </p>
  </div>
</body></html>`;
}

/** Never throws, like sendPasswordResetEmail. The caller decides what to do with a failure. */
export async function sendInviteEmail(env: MailerEnv, input: { to: string; token: string; ttlSeconds: number }): Promise<MailResult> {
  if (!env.EMAIL) return { sent: false, reason: "EMAIL binding not configured" };

  const ttlHours = Math.max(1, Math.round(input.ttlSeconds / 3600));
  const link = inviteLink(env, input.token, input.to);

  try {
    await env.EMAIL.send({
      from: env.EMAIL_FROM ?? DEFAULT_FROM,
      to: input.to,
      subject: "You've been invited to Basyrix",
      text: inviteText(link, ttlHours),
      html: inviteHtml(link, ttlHours),
    });
    return { sent: true };
  } catch (error) {
    return { sent: false, reason: error instanceof Error ? error.message : String(error) };
  }
}

/** Where a verification link lands: the login page of the app the person signed up on (Shield
 * signups go back to spyshield.basyrix.com, everything else to APP_BASE_URL). The page posts the
 * token to POST /auth/verify-email; nothing is verified by merely loading the URL, so a mail
 * scanner that prefetches links cannot verify an address on someone's behalf. */
export function verificationLink(baseUrl: string, token: string, email: string): string {
  const base = baseUrl.replace(/\/+$/, "");
  return `${base}/login?verify_token=${encodeURIComponent(token)}&email=${encodeURIComponent(email)}`;
}

function verificationText(link: string, ttlHours: number): string {
  return [
    "Confirm the email address for your new Basyrix account.",
    "",
    "Confirm your email:",
    link,
    "",
    `This link expires in ${ttlHours} hours and can only be used once.`,
    "After you confirm, you can sign in with basic access (Basyrix Shield scans and Atlas). An administrator reviews new accounts before anything else is switched on.",
    "If you didn't create this account, ignore this email. Nobody can sign in to it until the address is confirmed.",
  ].join("\n");
}

function verificationHtml(link: string, ttlHours: number): string {
  return `<!doctype html>
<html><body style="margin:0;padding:24px;background:#0A0C10;color:#E2E8F0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif">
  <div style="max-width:480px;margin:0 auto;background:#161B26;border:1px solid #1E2D40;border-radius:8px;padding:28px">
    <div style="font-weight:700;font-size:15px;color:#37C3EC;margin-bottom:16px">BASYRIX</div>
    <h1 style="font-size:17px;margin:0 0 8px">Confirm your email</h1>
    <p style="color:#94A3B8;font-size:13px;line-height:1.6;margin:0 0 20px">
      Confirm this address to finish creating your Basyrix account.
    </p>
    <a href="${link}" style="display:inline-block;padding:12px 16px;border-radius:6px;background:#37C3EC;color:#000;font-weight:700;font-size:13px;text-decoration:none">Confirm email</a>
    <p style="color:#8391A7;font-size:12px;line-height:1.6;margin:20px 0 0">
      This link expires in ${ttlHours} hours and can only be used once.<br>
      After you confirm, you can sign in with basic access (Basyrix Shield scans and Atlas). An administrator reviews new accounts before anything else is switched on.<br>
      If you didn't create this account, ignore this email.
    </p>
  </div>
</body></html>`;
}

/** Never throws, like sendPasswordResetEmail. */
export async function sendVerificationEmail(
  env: MailerEnv,
  input: { to: string; token: string; ttlSeconds: number; baseUrl?: string }
): Promise<MailResult> {
  if (!env.EMAIL) return { sent: false, reason: "EMAIL binding not configured" };
  const ttlHours = Math.max(1, Math.round(input.ttlSeconds / 3600));
  const link = verificationLink(input.baseUrl ?? env.APP_BASE_URL ?? DEFAULT_BASE_URL, input.token, input.to);
  try {
    await env.EMAIL.send({
      from: env.EMAIL_FROM ?? DEFAULT_FROM,
      to: input.to,
      subject: "Confirm your Basyrix email",
      text: verificationText(link, ttlHours),
      html: verificationHtml(link, ttlHours),
    });
    return { sent: true };
  } catch (error) {
    return { sent: false, reason: error instanceof Error ? error.message : String(error) };
  }
}
