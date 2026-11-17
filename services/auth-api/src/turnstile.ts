/**
 * Cloudflare Turnstile (CAPTCHA) for the two self-service signup routes and the verification
 * resend. The browser renders the widget with TURNSTILE_SITE_KEY (public, served by
 * GET /auth/signup-config) and sends the token it produces as `turnstile_token`; this module checks
 * that token with Cloudflare's siteverify API using TURNSTILE_SECRET_KEY (a Worker secret).
 *
 * Fails closed. With no secret configured, signup is refused rather than silently running without
 * a CAPTCHA: an open signup endpoint is what let an automated run create 21 accounts on
 * 2026-11-14. Each token is single-use and Cloudflare rejects a replay, so a solved challenge
 * cannot be reused for a second account.
 */
export interface TurnstileEnv {
  TURNSTILE_SECRET_KEY?: string;
  TURNSTILE_SITE_KEY?: string;
}

const SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const MAX_TOKEN_LENGTH = 2048; // Cloudflare documents tokens up to 2048 characters.

export type TurnstileResult = { ok: true } | { ok: false; status: 400 | 503; detail: string };

export async function verifyTurnstile(env: TurnstileEnv, token: unknown, ip: string | undefined, action?: string): Promise<TurnstileResult> {
  if (!env.TURNSTILE_SECRET_KEY) return { ok: false, status: 503, detail: "signup is temporarily unavailable (CAPTCHA is not configured)" };
  if (typeof token !== "string" || !token || token.length > MAX_TOKEN_LENGTH) return { ok: false, status: 400, detail: "complete the CAPTCHA check" };
  const form = new FormData();
  form.append("secret", env.TURNSTILE_SECRET_KEY);
  form.append("response", token);
  if (ip) form.append("remoteip", ip);
  form.append("idempotency_key", crypto.randomUUID());
  try {
    const response = await fetch(SITEVERIFY_URL, { method: "POST", body: form });
    const outcome = (await response.json().catch(() => ({}))) as { success?: boolean; action?: string; "error-codes"?: string[] };
    if (!outcome.success) return { ok: false, status: 400, detail: "CAPTCHA check failed; try again" };
    // The widget is rendered with an action name; a token minted for a different form is refused.
    if (action && outcome.action && outcome.action !== action) return { ok: false, status: 400, detail: "CAPTCHA check failed; try again" };
    return { ok: true };
  } catch (error) {
    console.error("turnstile siteverify failed:", error instanceof Error ? error.message : error);
    return { ok: false, status: 503, detail: "could not check the CAPTCHA right now; try again" };
  }
}
