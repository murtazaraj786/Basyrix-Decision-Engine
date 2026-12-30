import { ensureSchema } from "../../shared/auth/store";
import { SETUP_PROVIDERS, saveSetupCredential, scrubSetupSettings, setupOwner, type SetupProvider } from "../../shared/auth/setup-vault";
import { Hono, type Context } from "hono";
import PostalMime from "postal-mime";
import { addressOf, decodeMimeWords, parseFromHeader } from "../../shared/mail-headers";
import {
  hashPassword,
  verifyPassword,
  generatePasswordResetToken,
  hashSecret,
  signSessionCookie,
  tokenKey,
  tokenKeyConfigured,
  verifySessionCookie,
  generateApiKey,
  hashApiKey,
  createTenant,
  deleteEmptyTenant,
  deleteUserAccount,
  deleteManagedUser,
  deleteTenantCascade,
  listTenantDeletions,
  markTenantDeletionPurged,
  listTenantsWithUserCounts,
  renameTenant,
  createUser,
  countUsers,
  getUserByEmail,
  getUserById,
  getTenantById,
  getTenantSettings,
  getLoginAttempt,
  listUsers,
  recordFailedLoginAttempt,
  resetPasswordWithToken,
  clearLoginAttempts,
  createPasswordResetToken,
  updateTenantSettings,
  updateUserAccess,
  updatePasswordHash,
  isAssignableRole,
  ASSIGNABLE_ROLES,
  createSession,
  revokeSession,
  createApiKey,
  listApiKeys,
  revokeApiKey,
  revokeApiKeysForUser,
  revokeOtherSessions,
  revokeExcessSessions,
  createEmailVerificationToken,
  verifyEmailWithToken,
  canAccess,
  isPendingApproval,
  recordSettingsChange,
  listSettingsAudit,
  isCrossTenant,
  canManageUsers,
  tenantFilter,
  grantsForRoles,
  expandGrants,
  authenticate,
  AuthStoreError,
  needsRehash,
  signMfaChallenge,
  verifyMfaChallenge,
  signMfaEnrollment,
  verifyMfaEnrollment,
  credentialFingerprint,
  generateTotpSecret,
  totpAuthUrl,
  qrRows,
  QrTooLongError,
  matchingTotpCounter,
  consumeTotpCounter,
  generateRecoveryCodes,
  setMfaSecret,
  confirmMfaEnabled,
  disableMfa,
  replaceMfaRecoveryCodes,
  consumeMfaRecoveryCode,
} from "../../shared/auth";
import type { Env } from "./env";
import { sendPasswordResetEmail, sendInviteEmail, sendVerificationEmail, inviteLink } from "./mailer";
import { verifyTurnstile } from "./turnstile";
import { domainAcceptsMail, intVar, isBlockedDomain, parseAddress } from "./signup-guard";
import {
  recordInboundEmail,
  recordInboundEmailAttachment,
  markInboundEmailForwarded,
  listInboundEmail,
  getInboundEmail,
  getInboundEmailAttachment,
} from "./inbox";
import { limitAccount, rateLimit } from "../../shared/rate-limit";
import { inputGuard } from "../../shared/validate";

// Frontend Workers forward requests under /auth/* to this service's binding without stripping
// the prefix (see frontends/shared/frontend.js -- apiRoutes hands the raw Request straight to
// service.fetch()), so this app has to answer at /auth/* itself rather than at its own root.
const app = new Hono<{ Bindings: Env }>().basePath("/auth");
app.use("*", rateLimit());
app.use("*", inputGuard());

const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days
const SESSIONS_MAX_PER_NETWORK_HOUR = 30;
const MAX_LIVE_SESSIONS = 10;
const MAX_LIVE_SESSIONS_PENDING = 3;
const PASSWORD_RESET_TTL_SECONDS = 60 * 30; // 30 minutes
// Longer than a reset: an invite is sent by someone else and may sit in an inbox over a weekend.
const INVITE_TTL_SECONDS = 60 * 60 * 72; // 72 hours
const LOGIN_MAX_FAILED_ATTEMPTS = 5;
/** After this many wrong passwords for an address, the next login attempt must carry a solved
 * Turnstile token. A person who types their password right never sees a CAPTCHA; a guessing run
 * against one address has to solve one per guess for the rest of the window before the lockout. */
const LOGIN_CAPTCHA_AFTER_FAILURES = 2;
const LOGIN_LOCKOUT_SECONDS = 60 * 15; // 15 minutes
/** Password re-checks before deleting users or workspaces -- same budget as login, own key. */
const REAUTH_MAX_FAILED_ATTEMPTS = 5;
const REAUTH_LOCKOUT_SECONDS = 60 * 15;
/** Reset mail is the abusable side of this route -- a handful per window is ample for a real user
 * who mistyped or lost the first message, and far below what an inbox-bombing attempt needs. */
const PASSWORD_RESET_MAX_REQUESTS = 3;
const PASSWORD_RESET_LOCKOUT_SECONDS = 60 * 15; // 15 minutes
const COOKIE_DOMAIN = ".basyrix.com";

async function redeemTotp(c: Context<{ Bindings: Env }>, user: { id: string; mfa_secret: string | null }, code: string): Promise<boolean> {
  if (!user.mfa_secret) return false;
  const counter = await matchingTotpCounter(user.mfa_secret, code);
  return counter !== null && await consumeTotpCounter(c.env.AUTH_DB, user.id, user.mfa_secret, counter);
}

function setSessionCookie(value: string, maxAgeSeconds: number): string {
  // ML-DSA signatures stay server-side; only a compact opaque handle reaches cookies.
  if (value.length > 3900) throw new Error("session exceeds cookie size budget");
  return `session=${encodeURIComponent(value)}; Domain=${COOKIE_DOMAIN}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

// D1 queries here are all parameterized (.bind(), never string concatenation), so none of this is
// about SQL injection -- these bounds exist so a client can't force expensive work (PBKDF2 over a
// multi-MB "password", a giant tenant name bloating every row that references it) just by sending
// an oversized field.
const MAX_EMAIL_LENGTH = 254; // RFC 5321
const MAX_PASSWORD_LENGTH = 256;
const MAX_NAME_LENGTH = 200;

function isValidEmail(email: unknown): email is string {
  return typeof email === "string" && email.length <= MAX_EMAIL_LENGTH && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isValidPassword(password: unknown): password is string {
  return typeof password === "string" && password.length >= 8 && password.length <= MAX_PASSWORD_LENGTH;
}

const USER_STATUSES = ["active", "pending", "disabled"] as const;

function rateLimitKey(email: string): string {
  return email.trim().toLowerCase();
}

function secondsUntil(value: string): number {
  return Math.max(1, Math.ceil((Date.parse(value) - Date.now()) / 1000));
}

function genericPasswordResetResponse(c: Context<{ Bindings: Env }>, resetToken?: string) {
  const body: Record<string, unknown> = {
    detail: "If an active account exists for that email, password reset instructions have been issued.",
  };
  if (c.env.DEBUG_RETURN_PASSWORD_RESET_TOKEN === "true" && resetToken) body.reset_token = resetToken;
  return c.json(body, 202);
}
// What a *manager* may hand out, which is strictly more than self-service signup (ASSIGNABLE_ROLES)
// and still not everything: see MANAGER_ONLY_ROLES for the two that need a manager of the right
// tier behind them.
// Signup now offers one role, so everything else a manager may hand out is listed here. `customer`
// stays although signup no longer offers it, so managers can still edit the accounts that hold it;
// `demo`, `atlas` and `soc` are no longer self-service but are still valid roles to grant.
const ADMIN_ASSIGNABLE_ROLES = [...ASSIGNABLE_ROLES, "demo", "atlas", "soc", "customer", "enterprise_customer", "mail", "spyshield", "spyshield_pro", "atlas_pro", "operate", "operate_approver", "code", "code_approver", "tenant_admin", "admin"] as const;

/** Granting these confers authority over other people's accounts, so each has a floor:
 * `admin` (platform-wide reach) may only be granted by an existing platform admin, and
 * `tenant_admin` only by a manager -- never by self-service signup. */
const MANAGER_ONLY_ROLES = ["admin", "tenant_admin"];

function isUserStatus(value: unknown): value is (typeof USER_STATUSES)[number] {
  return typeof value === "string" && (USER_STATUSES as readonly string[]).includes(value);
}

/** The role an approved signup receives. A request filed before `customer` left self-service signup
 * is approved as the basic `shield_atlas` role, never as the all-access legacy role; a manager can
 * still grant `enterprise_customer` explicitly afterwards. */
function roleForApproval(requested: unknown): string {
  if (requested === "customer") return "shield_atlas";
  return isAdminAssignableRole(requested) ? requested : "demo";
}

function isAdminAssignableRole(value: unknown): value is (typeof ADMIN_ASSIGNABLE_ROLES)[number] {
  return typeof value === "string" && (ADMIN_ASSIGNABLE_ROLES as readonly string[]).includes(value);
}

function publicUser(user: {
  id: string;
  tenant_id: string;
  email: string;
  roles: string[];
  status?: string;
  requested_role?: string | null;
  approved_at?: string | null;
  approved_by?: string | null;
  created_at?: string;
  mfa_enabled_at?: string | null;
  mfa_required?: boolean;
  password_hash?: string;
}) {
  return {
    id: user.id,
    tenant_id: user.tenant_id,
    email: user.email,
    roles: user.roles,
    status: user.status,
    requested_role: user.requested_role ?? null,
    approved_at: user.approved_at ?? null,
    approved_by: user.approved_by ?? null,
    created_at: user.created_at,
    // Never the secret itself -- just whether it's on, same "derive a boolean, never leak the
    // underlying credential material" rule password_hash already follows here.
    mfa_enabled: Boolean(user.mfa_enabled_at),
    mfa_required: Boolean(user.mfa_required),
    // Same rule: whether they've accepted their invite yet, never the hash it is derived from.
    invite_pending: user.password_hash === INVITE_PENDING_PASSWORD_HASH,
    // Historical passwordless accounts and unaccepted invites must set a password
    // through the existing reset flow; no alternative login path is retained.
    password_setup_required: Boolean(user.password_hash && !user.password_hash.startsWith("pbkdf2:")),
  };
}

// Sentinel password_hash for an invited account that has not chosen a password yet.
// It is not in verifyPassword()'s "pbkdf2:..." format, so it can never
// verify: until the invitee follows their link, no password -- not even one the inviting manager
// picked -- opens the account. Following the link replaces it through resetPasswordWithToken().
const INVITE_PENDING_PASSWORD_HASH = "invite-pending:no-password-set";

/**
 * Mints a single-use invite token (a password reset token with INVITE_TTL_SECONDS of life; minting
 * one voids any earlier invite) and emails the link. The link is a bearer credential for an account
 * with no password yet, so it is only ever handed back to the manager when the email could not be
 * sent -- otherwise the invitee's inbox is the one place it exists.
 */
// Every invite and resend sends real mail from the shared Email Sending quota, so it's capped twice:
// per recipient (nobody gets inbox-bombed by a resend loop) and per manager (no single tenant admin
// can burn the platform-wide monthly quota). Same login_attempts table as the other limiters, in
// their own namespaces, and checked before anything is created or sent.
const INVITE_MAX_PER_RECIPIENT = 5;
const INVITE_RECIPIENT_WINDOW_SECONDS = 60 * 60 * 24;
const INVITE_MAX_PER_MANAGER = 50;
const INVITE_MANAGER_WINDOW_SECONDS = 60 * 60;

async function inviteRateLimited(c: Context<{ Bindings: Env }>, managerId: string, recipient: string): Promise<Response | null> {
  const limits = [
    { key: `invite:${rateLimitKey(recipient)}`, max: INVITE_MAX_PER_RECIPIENT, window: INVITE_RECIPIENT_WINDOW_SECONDS, detail: "too many invites sent to this address; try again later" },
    { key: `invite-by:${managerId}`, max: INVITE_MAX_PER_MANAGER, window: INVITE_MANAGER_WINDOW_SECONDS, detail: "you've sent too many invites; try again later" },
  ];
  for (const limit of limits) {
    const prior = await getLoginAttempt(c.env.AUTH_DB, limit.key);
    if (prior?.locked_until && Date.parse(prior.locked_until) > Date.now()) {
      c.header("Retry-After", String(secondsUntil(prior.locked_until)));
      return c.json({ detail: limit.detail }, 429);
    }
  }
  for (const limit of limits) {
    await recordFailedLoginAttempt(c.env.AUTH_DB, { email: limit.key, maxAttempts: limit.max, lockoutSeconds: limit.window });
  }
  return null;
}

async function issueInvite(c: Context<{ Bindings: Env }>, user: { id: string; email: string }) {
  const token = generatePasswordResetToken();
  await createPasswordResetToken(c.env.AUTH_DB, { user_id: user.id, token_hash: await hashSecret(token), ttlSeconds: INVITE_TTL_SECONDS });
  const mail = await sendInviteEmail(c.env, { to: user.email, token, ttlSeconds: INVITE_TTL_SECONDS });
  if (mail.sent) return { invite_sent: true as const };
  console.warn("invite email not delivered:", mail.reason);
  return { invite_sent: false as const, invite_url: inviteLink(c.env, token, user.email), invite_expires_in_seconds: INVITE_TTL_SECONDS };
}

async function requireAdmin(c: Context<{ Bindings: Env }>) {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session" || !auth.roles.includes("admin")) return c.json({ detail: "admin access required" }, 403);
  return auth;
}

/**
 * User management, which `tenant_admin` holds inside its own tenant and `admin` holds everywhere.
 *
 * Session-only, like requireAdmin: an API key's subject is "api-key:<label>" rather than a user id,
 * and the self-demotion guard in PATCH /users/:id depends on being able to recognise the caller by
 * id. Admitting keys here would silently break that guard.
 */
async function requireUserManager(c: Context<{ Bindings: Env }>) {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session" || !canManageUsers(auth.roles)) return c.json({ detail: "user management access required" }, 403);
  return auth;
}

/**
 * Whether `auth` may act on `target`, and what they may turn them into. Every rule that stops a
 * tenant admin becoming a platform admin lives here, in one place, rather than being re-derived per
 * route:
 *
 *  - a tenant admin only sees and touches users in their own tenant (the cross-tenant IDOR guard);
 *  - only a platform admin may grant or revoke `admin`, so a tenant admin cannot escalate itself
 *    or anyone else out of its tenant;
 *  - a tenant admin may still appoint further tenant admins beside it, which is the whole point --
 *    customers manage their own joiners without coming to us.
 */
function assertManageable(
  c: Context<{ Bindings: Env }>,
  auth: { roles: string[]; tenant_id: string },
  target: { tenant_id: string; roles: string[] },
  nextRoles: string[]
): Response | null {
  const isPlatformAdmin = isCrossTenant(auth.roles);
  if (!isPlatformAdmin && target.tenant_id !== auth.tenant_id) {
    // Deliberately 404, not 403: confirming "that user exists, just not yours" would turn this
    // endpoint into a cross-tenant account probe.
    return c.json({ detail: "no such user" }, 404);
  }
  if (!isPlatformAdmin && (nextRoles.includes("admin") || target.roles.includes("admin"))) {
    return c.json({ detail: "only a platform admin can grant or remove platform admin" }, 403);
  }
  return null;
}

async function requireSettingsManager(c: Context<{ Bindings: Env }>) {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to manage settings" }, 403);
  if (!auth.roles.some((role) => role === "admin" || role === "customer" || role === "enterprise_customer")) return c.json({ detail: "customer or admin access required" }, 403);
  return auth;
}

/**
 * API keys are long-lived credentials that inherit the creator's roles, so minting and revoking them
 * is a privileged action rather than something any signed-in account should do: a read-only `demo`
 * (trial) account must not be able to mint itself a permanent credential.
 *
 * Ownership: every key records `created_by_user_id`. A user manager (`admin`, `tenant_admin`) sees
 * and can revoke every key in its tenant -- that is how a workspace cleans up after someone -- but
 * anyone else sees and revokes only the keys they minted themselves. Before tenants could hold more
 * than one user this didn't matter; once managers could add people (POST /users) it meant any
 * `customer` could list and revoke a colleague's keys.
 */
async function requireKeyManager(c: Context<{ Bindings: Env }>) {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to manage API keys" }, 403);
  if (!auth.roles.some((role) => role === "admin" || role === "tenant_admin" || role === "customer" || role === "enterprise_customer")) {
    return c.json({ detail: "customer or admin access required to manage API keys" }, 403);
  }
  return auth;
}

function rolesFromBody(value: unknown): string[] | null {
  if (value === undefined) return null;
  const values = Array.isArray(value) ? value : [value];
  const roles: string[] = [];
  for (const role of values) {
    if (!isAdminAssignableRole(role)) return null;
    roles.push(role);
  }
  return roles.length > 0 ? [...new Set(roles)] : null;
}

function isPlainSettings(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

app.get("/health", (c) => c.json({ service: "auth-api", status: "ok" }));

// ---- Self-service signup ------------------------------------------------------------------------
//
// Both public signup routes (the workspace signup and the Basyrix Shield one) share one gate,
// tightened after an automated run created 21 accounts on 2026-11-14:
//
//  1. Cloudflare Turnstile (CAPTCHA), checked server-side. Fails closed when unconfigured.
//  2. A per-network signup budget shared by both routes, so alternating between them buys nothing.
//     IPv6 is bucketed by /64: a single host is routinely handed a whole /64, so a per-address limit
//     there is no limit at all.
//  3. The account is created `pending` with email verification required. It cannot sign in until
//     the emailed link is followed, and once it can, the middleware clamps it to the `pending` role:
//     Shield's basic plan and read-only Atlas. No mail, no other app, no API keys, no settings, no
//     user or workspace management, until an admin approves it (PATCH /users/:id).
//
// The very first account on an empty deployment is the exception (it bootstraps the platform
// admin): there is nobody to approve it and no mail domain may be set up yet.
const SIGNUP_MAX_PER_NETWORK_HOUR = 3;
const SIGNUP_MAX_PER_NETWORK_DAY = 10;
// A company domain that is not a shared webmail provider: a handful of colleagues a day is normal,
// twenty random mailboxes at one domain is a script. Overridable per deploy (SIGNUP_MAX_PER_DOMAIN_*);
// a larger team is added by a manager invite (POST /users), which no budget limits.
const SIGNUP_MAX_PER_DOMAIN_DAY = 3;
const SIGNUP_MAX_PER_DOMAIN_MONTH = 10;
const SIGNUP_MAX_PER_MAILBOX_DAY = 3;
const EMAIL_VERIFICATION_TTL_SECONDS = 60 * 60 * 24; // 24 hours
const VERIFY_RESEND_MAX = 3;
const VERIFY_RESEND_WINDOW_SECONDS = 60 * 60;
const DEFAULT_SHIELD_BASE_URL = "https://spyshield.basyrix.com";

function clientIp(c: Context<{ Bindings: Env }>): string {
  return c.req.header("cf-connecting-ip") ?? "unknown";
}

/** The network a request comes from, for rate limits: the IPv4 address, or the /64 of an IPv6 one. */
export function networkBucket(ip: string): string {
  if (!ip.includes(":")) return ip;
  const [head, tail = ""] = ip.toLowerCase().split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const groups = ip.includes("::") ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right] : left;
  return `${groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}

/** Counts against a budget and answers 429 once it is spent. Same login_attempts table and
 * semantics as the login limiter: `max` requests per window, then locked for the window. */
async function spendBudget(c: Context<{ Bindings: Env }>, key: string, max: number, windowSeconds: number, detail: string): Promise<Response | null> {
  const prior = await getLoginAttempt(c.env.AUTH_DB, key);
  if (prior?.locked_until && Date.parse(prior.locked_until) > Date.now()) {
    c.header("Retry-After", String(secondsUntil(prior.locked_until)));
    return c.json({ detail }, 429);
  }
  await recordFailedLoginAttempt(c.env.AUTH_DB, { email: key, maxAttempts: max, lockoutSeconds: windowSeconds });
  return null;
}

/** CAPTCHA, the email-domain checks, then the budgets: per network, per email domain and per
 * mailbox (see src/signup-guard.ts). Budgets are spent only after the CAPTCHA and the domain checks
 * pass, so a flood of unsolved or junk requests cannot lock a shared office network or a real
 * company domain out of signing up. Blocked and undeliverable domains get one generic message, so
 * the response does not teach a script which check it tripped. */
async function signupGate(c: Context<{ Bindings: Env }>, turnstileToken: unknown, action: string, email: string): Promise<Response | null> {
  const ip = clientIp(c);
  const captcha = await verifyTurnstile(c.env, turnstileToken, ip === "unknown" ? undefined : ip, action);
  if (!captcha.ok) return c.json({ detail: captcha.detail, captcha_required: true }, captcha.status);

  const parsed = parseAddress(email);
  const refused = () => c.json({ detail: "sign up with an email address you can receive mail at; this one is not accepted" }, 400);
  if (isBlockedDomain(parsed.domain, c.env.SIGNUP_BLOCKED_DOMAINS)) {
    console.warn(`signup refused: blocked domain ${parsed.domain}`);
    return refused();
  }
  if (c.env.SIGNUP_CHECK_MAIL_DNS !== "false" && (await domainAcceptsMail(parsed.domain)) === "no") {
    console.warn(`signup refused: domain cannot receive mail ${parsed.domain}`);
    return refused();
  }

  const network = networkBucket(ip);
  const limited = "too many accounts created from this network, try again later";
  const domainLimited = "too many accounts created for this email domain, try again later or ask your administrator to invite you";
  return (
    (await spendBudget(c, `signup-ip:${network}`, SIGNUP_MAX_PER_NETWORK_HOUR, 60 * 60, limited)) ??
    (await spendBudget(c, `signup-ip-day:${network}`, SIGNUP_MAX_PER_NETWORK_DAY, 60 * 60 * 24, limited)) ??
    (parsed.domainLimited
      ? (await spendBudget(c, `signup-domain-day:${parsed.domain}`, intVar(c.env.SIGNUP_MAX_PER_DOMAIN_DAY, SIGNUP_MAX_PER_DOMAIN_DAY), 60 * 60 * 24, domainLimited)) ??
        (await spendBudget(c, `signup-domain-month:${parsed.domain}`, intVar(c.env.SIGNUP_MAX_PER_DOMAIN_MONTH, SIGNUP_MAX_PER_DOMAIN_MONTH), 60 * 60 * 24 * 30, domainLimited))
      : null) ??
    // One signup attempt per real inbox per day, whatever +tag, dots or capitals it is dressed in.
    (await spendBudget(c, `signup-mailbox:${parsed.mailbox}`, SIGNUP_MAX_PER_MAILBOX_DAY, 60 * 60 * 24, "an account was already requested for this email address today; check your inbox for the confirmation link"))
  );
}

/** Mints a verification token and emails it. Returns whether the mail went out; the token itself
 * is only ever returned to the caller under DEBUG_RETURN_PASSWORD_RESET_TOKEN (tests/staging). */
async function issueEmailVerification(c: Context<{ Bindings: Env }>, user: { id: string; email: string }, baseUrl: string): Promise<{ sent: boolean; token?: string }> {
  const token = generatePasswordResetToken();
  await createEmailVerificationToken(c.env.AUTH_DB, { user_id: user.id, token_hash: await hashSecret(token), ttlSeconds: EMAIL_VERIFICATION_TTL_SECONDS });
  const result = await sendVerificationEmail(c.env, { to: user.email, token, ttlSeconds: EMAIL_VERIFICATION_TTL_SECONDS, baseUrl });
  if (!result.sent) console.error("email verification not sent:", result.reason);
  return { sent: result.sent, token: c.env.DEBUG_RETURN_PASSWORD_RESET_TOKEN === "true" ? token : undefined };
}

function shieldBaseUrl(env: Env): string {
  return env.SHIELD_BASE_URL ?? DEFAULT_SHIELD_BASE_URL;
}

function appBaseUrl(env: Env): string {
  return env.APP_BASE_URL ?? "https://secops.basyrix.com";
}

function pendingSignupResponse(c: Context<{ Bindings: Env }>, user: Parameters<typeof publicUser>[0], tenant: unknown, verification: { sent: boolean; token?: string }) {
  return c.json(
    {
      user: publicUser(user),
      tenant,
      approval_required: true,
      email_verification_required: true,
      verification_email_sent: verification.sent,
      detail: "check your email to confirm your address, then sign in. You get Basyrix Shield and Atlas straight away; an admin reviews the account before anything else is switched on.",
      ...(verification.token ? { verification_token: verification.token } : {}),
    },
    202
  );
}

/** What a signup form needs before it can render: the public Turnstile site key. */
app.get("/signup-config", (c) => c.json({ turnstile_site_key: c.env.TURNSTILE_SITE_KEY ?? null }));

// Every self-service signup creates a brand-new tenant, so "sign up" and "create a workspace" are
// the same action, same as most SaaS onboarding. Adding someone to an *existing* tenant is a
// manager action instead -- see POST /users.
app.post("/signup", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { email: rawEmail, password, tenant_name, role, turnstile_token } = body as {
    email?: unknown;
    password?: unknown;
    tenant_name?: unknown;
    role?: unknown;
    turnstile_token?: unknown;
  };

  if (!isValidEmail(rawEmail)) return c.json({ detail: "a valid email is required" }, 400);
  // Stored lower-cased and trimmed, so "Victim@x" cannot be registered beside "victim@x".
  const email = rawEmail.trim().toLowerCase();
  const accountLimited = await limitAccount(c.env, "signup", email);
  if (accountLimited) return accountLimited;
  if (!isValidPassword(password)) return c.json({ detail: `password must be between 8 and ${MAX_PASSWORD_LENGTH} characters` }, 400);
  if (typeof tenant_name === "string" && tenant_name.length > MAX_NAME_LENGTH) return c.json({ detail: "tenant_name is too long" }, 400);
  // isAssignableRole rejects "admin" by construction -- self-service admin signup would let anyone
  // grant themselves cross-tenant access to every other customer's data.
  if (role !== undefined && !isAssignableRole(role)) return c.json({ detail: "unknown role" }, 400);

  if (!tokenKeyConfigured(c.env, true)) return c.json({ detail: "server is not configured for auth (missing JWT_SIGNING_SECRET or ML-DSA issuer keys)" }, 500);

  // Bootstrap: the very first account on a fresh deployment becomes the platform admin, so the
  // operator can get in without a manual D1 edit. Every later self-service signup is pending until
  // an existing admin approves it -- no exceptions.
  const isFirstUser = (await countUsers(c.env.AUTH_DB)) === 0;
  if (!isFirstUser) {
    const gated = await signupGate(c, turnstile_token, "signup", email);
    if (gated) return gated;
  }
  // No role chosen means the customer offer: Atlas and Shield (see shield_atlas in permissions.ts).
  const requestedRole = isAssignableRole(role) ? role : "shield_atlas";
  const roles = isFirstUser ? ["admin"] : ["pending"];
  const status = isFirstUser ? "active" : "pending";

  const tenant = await createTenant(c.env.AUTH_DB, typeof tenant_name === "string" && tenant_name.trim() ? tenant_name.trim() : `${email}'s workspace`);

  let user;
  try {
    user = await createUser(c.env.AUTH_DB, {
      tenant_id: tenant.id,
      email,
      password_hash: await hashPassword(password),
      roles,
      status,
      requested_role: isFirstUser ? null : requestedRole,
      approved_by: isFirstUser ? "bootstrap" : null,
      // Every workspace account enrolls MFA at its first password login (see POST /login). The
      // bootstrap admin included: its signup session is the only one it gets without a second factor.
      mfa_required: true,
      email_verify_required: !isFirstUser,
    });
  } catch (error) {
    // Signup is two writes -- the tenant, then its first user -- and D1 gives us no transaction we
    // can hold open across the await between them. Without this rollback a failed user insert
    // strands a tenant with no members: invisible in every UI (which lists users, not tenants),
    // impossible to sign into, and accumulating one row per failed attempt. That is exactly what
    // happened on 2026-08-11, when a signup fault left 14 orphans behind before anyone noticed.
    //
    // Best-effort on purpose: if the cleanup itself fails, the caller still gets the real error
    // rather than having it masked by a secondary failure in the rollback.
    await deleteEmptyTenant(c.env.AUTH_DB, tenant.id).catch(() => {});
    if (error instanceof AuthStoreError) return c.json({ detail: error.message }, 409);
    throw error;
  }

  if (!isFirstUser) {
    return pendingSignupResponse(c, user, tenant, await issueEmailVerification(c, user, appBaseUrl(c.env)));
  }

  const session = await createSession(c.env.AUTH_DB, { user_id: user.id, tenant_id: tenant.id, roles: user.roles, ttlSeconds: SESSION_TTL_SECONDS });
  const token = await signSessionCookie(c.env.AUTH_DB,
    { sub: user.id, tenant_id: tenant.id, roles: user.roles, sid: session.id, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS },
    tokenKey(c.env)
  );

  c.header("Set-Cookie", setSessionCookie(token, SESSION_TTL_SECONDS));
  return c.json({ user: publicUser(user), tenant });
});

// Basyrix Shield (the public mobile-spyware scanner) signup. Same gate as POST /signup (CAPTCHA,
// per-network budget, email verification, pending until approved): a pending account still gets
// Shield's basic scanner the moment its email is confirmed, which is what someone worried about
// their phone needs, while everything beyond it waits for an admin. Never takes a role from the
// request body, never bootstraps the first admin, and always creates a fresh single-user tenant so a
// consumer's scans are isolated from every other account's. Approval grants `spyshield`.
app.post("/signup/spyshield", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { email: rawEmail, password, turnstile_token } = body as { email?: unknown; password?: unknown; turnstile_token?: unknown };
  if (!isValidEmail(rawEmail)) return c.json({ detail: "a valid email is required" }, 400);
  const email = rawEmail.trim().toLowerCase();
  const accountLimited = await limitAccount(c.env, "signup", email);
  if (accountLimited) return accountLimited;
  if (!isValidPassword(password)) return c.json({ detail: `password must be between 8 and ${MAX_PASSWORD_LENGTH} characters` }, 400);
  if (!tokenKeyConfigured(c.env, true)) return c.json({ detail: "server is not configured for auth (missing JWT_SIGNING_SECRET or ML-DSA issuer keys)" }, 500);

  const gated = await signupGate(c, turnstile_token, "spyshield-signup", email);
  if (gated) return gated;

  const tenant = await createTenant(c.env.AUTH_DB, `${email} (Basyrix Shield)`);
  let user;
  try {
    user = await createUser(c.env.AUTH_DB, {
      tenant_id: tenant.id,
      email,
      password_hash: await hashPassword(password),
      roles: ["pending"],
      status: "pending",
      requested_role: "spyshield",
      approved_by: null,
      email_verify_required: true,
    });
  } catch (error) {
    // Same two-write rollback as POST /signup -- never strand an empty tenant.
    await deleteEmptyTenant(c.env.AUTH_DB, tenant.id).catch(() => {});
    if (error instanceof AuthStoreError) return c.json({ detail: error.message }, 409);
    throw error;
  }

  return pendingSignupResponse(c, user, tenant, await issueEmailVerification(c, user, shieldBaseUrl(c.env)));
});

/** Redeems the emailed link. Deliberately a POST from the login page, never a GET on the link
 * itself, so a mail scanner prefetching URLs cannot verify an address. Does not sign in: the
 * person signs in with their password next, which keeps the link from being a login credential. */
app.post("/verify-email", async (c) => {
  const body = (await c.req.json().catch(() => ({}))) as { token?: unknown };
  if (typeof body.token !== "string" || !body.token || body.token.length > 512) return c.json({ detail: "verification link is invalid or expired" }, 400);
  const user = await verifyEmailWithToken(c.env.AUTH_DB, await hashSecret(body.token));
  if (!user) return c.json({ detail: "verification link is invalid or expired; sign in to get a new one" }, 400);
  return c.json({ verified: true, email: user.email, approval_required: user.status === "pending" });
});

/** Sends a fresh verification link. Answers the same way whether or not the address has an
 * unverified account (no enumeration), behind the CAPTCHA and a per-address budget. */
app.post("/verify-email/resend", async (c) => {
  const body = (await c.req.json().catch(() => ({}))) as { email?: unknown; turnstile_token?: unknown };
  if (!isValidEmail(body.email)) return c.json({ detail: "a valid email is required" }, 400);
  const ip = clientIp(c);
  const captcha = await verifyTurnstile(c.env, body.turnstile_token, ip === "unknown" ? undefined : ip, "verify-resend");
  if (!captcha.ok) return c.json({ detail: captcha.detail, captcha_required: true }, captcha.status);
  const generic = { detail: "If that address has an account waiting for confirmation, a new link is on its way." };
  const limited = await spendBudget(c, `verify:${rateLimitKey(body.email)}`, VERIFY_RESEND_MAX, VERIFY_RESEND_WINDOW_SECONDS, "too many confirmation emails requested; try again later");
  if (limited) return limited;
  const user = await getUserByEmail(c.env.AUTH_DB, body.email);
  if (!user || !user.email_verify_required || user.status === "disabled") return c.json(generic, 202);
  const baseUrl = user.requested_role === "spyshield" ? shieldBaseUrl(c.env) : appBaseUrl(c.env);
  const issued = await issueEmailVerification(c, user, baseUrl);
  return c.json({ ...generic, ...(issued.token ? { verification_token: issued.token } : {}) }, 202);
});

/** Shared by POST /login (non-MFA accounts) and POST /login/mfa (after a correct code) -- the
 * only two places that actually mint a session, so the cookie/claims shape can't drift between
 * them. */
async function issueSessionResponse(
  c: Context<{ Bindings: Env }>,
  user: { id: string; email: string; tenant_id: string; roles: string[] },
  options: { extra?: Record<string, unknown>; revokeOtherSessions?: boolean } = {}
) {
  // New sessions per network per hour. Generous enough for an office behind one NAT signing in
  // through the day, far below what a credential-stuffing or account-farming run needs.
  const limited = await spendBudget(c, `session-ip:${networkBucket(clientIp(c))}`, SESSIONS_MAX_PER_NETWORK_HOUR, 60 * 60, "too many sign-ins from this network; try again later");
  if (limited) return limited;
  const session = await createSession(c.env.AUTH_DB, { user_id: user.id, tenant_id: user.tenant_id, roles: user.roles, ttlSeconds: SESSION_TTL_SECONDS });
  if (options.revokeOtherSessions) await revokeOtherSessions(c.env.AUTH_DB, user.id, session.id);
  // Live sessions per account: the oldest beyond the cap are revoked. Tighter for an account still
  // waiting on approval, which has no reason to be signed in on many devices at once.
  await revokeExcessSessions(c.env.AUTH_DB, user.id, isPendingApproval(user.roles) ? MAX_LIVE_SESSIONS_PENDING : MAX_LIVE_SESSIONS);
  const token = await signSessionCookie(c.env.AUTH_DB,
    { sub: user.id, tenant_id: user.tenant_id, roles: user.roles, sid: session.id, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS },
    tokenKey(c.env)
  );
  c.header("Set-Cookie", setSessionCookie(token, SESSION_TTL_SECONDS));
  return c.json({ user: { id: user.id, email: user.email, tenant_id: user.tenant_id, roles: user.roles }, ...options.extra });
}

app.post("/login", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { email, password, turnstile_token } = body as { email?: unknown; password?: unknown; turnstile_token?: unknown };
  if (!isValidEmail(email) || typeof password !== "string" || password.length > MAX_PASSWORD_LENGTH) {
    return c.json({ detail: "email and password are required" }, 400);
  }
  if (!tokenKeyConfigured(c.env, true)) return c.json({ detail: "server is not configured for auth (missing JWT_SIGNING_SECRET or ML-DSA issuer keys)" }, 500);
  // Edge budget per mailbox, before any D1 work: guesses spread across many addresses still land on one account.
  const accountLimited = await limitAccount(c.env, "login", email);
  if (accountLimited) return accountLimited;

  const attemptEmail = rateLimitKey(email);
  const existingAttempt = await getLoginAttempt(c.env.AUTH_DB, attemptEmail);
  if (existingAttempt?.locked_until && Date.parse(existingAttempt.locked_until) > Date.now()) {
    c.header("Retry-After", String(secondsUntil(existingAttempt.locked_until)));
    return c.json({ detail: "too many failed login attempts; try again later" }, 429);
  }
  // Same rule whether or not the address has an account, so the CAPTCHA reveals nothing about it.
  if (!existingAttempt?.locked_until && (existingAttempt?.failed_count ?? 0) >= LOGIN_CAPTCHA_AFTER_FAILURES) {
    const ip = clientIp(c);
    const captcha = await verifyTurnstile(c.env, turnstile_token, ip === "unknown" ? undefined : ip, "login");
    if (!captcha.ok) return c.json({ detail: captcha.status === 503 ? captcha.detail : "too many wrong passwords: complete the security check to try again", captcha_required: true }, captcha.status);
  }

  const user = await getUserByEmail(c.env.AUTH_DB, email);
  // Deliberately identical response whether the email doesn't exist or the password is wrong --
  // distinguishing the two lets an attacker enumerate registered emails.
  if (!user || !(await verifyPassword(password, user.password_hash))) {
    const attempt = await recordFailedLoginAttempt(c.env.AUTH_DB, {
      email: attemptEmail,
      maxAttempts: LOGIN_MAX_FAILED_ATTEMPTS,
      lockoutSeconds: LOGIN_LOCKOUT_SECONDS,
    });
    if (attempt.locked_until && Date.parse(attempt.locked_until) > Date.now()) {
      c.header("Retry-After", String(secondsUntil(attempt.locked_until)));
      return c.json({ detail: "too many failed login attempts; try again later" }, 429);
    }
    return c.json({
      detail: "invalid email or password",
      attempts_remaining: Math.max(0, LOGIN_MAX_FAILED_ATTEMPTS - attempt.failed_count),
      ...(attempt.failed_count >= LOGIN_CAPTCHA_AFTER_FAILURES ? { captcha_required: true } : {}),
    }, 401);
  }
  if (user.status === "disabled") return c.json({ detail: "account disabled" }, 403);
  // The password was right, so saying why sign-in stops here leaks nothing a guesser didn't have.
  if (user.email_verify_required) {
    return c.json({ detail: "confirm your email address before signing in; check your inbox for the link", email_verification_required: true }, 403);
  }

  // Opportunistic upgrade for accounts still on a weaker iteration count (40k from the brief
  // Workers-Free period, or a previous PBKDF2_ITERATIONS value) -- transparent to the user, never
  // blocks login on failure. Only reachable here because verifyPassword() already succeeded above,
  // so the plaintext is in hand for exactly as long as this request lives.
  if (needsRehash(user.password_hash)) {
    try {
      const upgraded = await hashPassword(password);
      await updatePasswordHash(c.env.AUTH_DB, user.id, upgraded);
      // Keep the in-hand row current: an MFA enrollment token minted below is bound to this hash.
      user.password_hash = upgraded;
    } catch (error) {
      console.error("opportunistic password rehash failed:", error instanceof Error ? error.message : error);
    }
  }

  if (user.mfa_enabled_at) {
    // No session yet -- mfa_token is deliberately not a session (see verifyMfaChallenge()'s doc
    // comment in crypto.ts) and proves nothing beyond "this caller knew the password a moment
    // ago." POST /login/mfa is the only route that can turn it into a real session.
    return c.json({ mfa_required: true, mfa_token: await signMfaChallenge(user.id, tokenKey(c.env), await credentialFingerprint(user.password_hash)) });
  }

  if (user.mfa_required) {
    // Mandatory MFA that hasn't been set up yet. Still no session: the enrollment token is good
    // only for the two /login/mfa-enroll routes below, and the session is minted only once a
    // working authenticator has produced a correct code. Enforced here, at the one place that turns
    // a password into a session, so no other service has to know MFA is mandatory.
    const enrollment_token = await signMfaEnrollment(user.id, tokenKey(c.env), await credentialFingerprint(user.password_hash));
    return c.json({ mfa_enrollment_required: true, enrollment_token });
  }

  // Clear only after all required factors succeed. Clearing before an MFA
  // challenge lets a caller who knows the password reset the MFA guess budget.
  await clearLoginAttempts(c.env.AUTH_DB, attemptEmail);
  return issueSessionResponse(c, user);
});

/** Shared by both enrollment steps: the token must be valid, and the account must still be one
 * that needs enrolling -- active, MFA mandatory, not yet on. */
async function userForEnrollment(c: Context<{ Bindings: Env }>, token: unknown) {
  if (typeof token !== "string") return c.json({ detail: "enrollment_token is required" }, 400);
  if (!tokenKeyConfigured(c.env, true)) return c.json({ detail: "server is not configured for auth (missing JWT_SIGNING_SECRET or ML-DSA issuer keys)" }, 500);
  const claims = await verifyMfaEnrollment(token, tokenKey(c.env));
  const user = claims ? await getUserById(c.env.AUTH_DB, claims.sub) : null;
  // The password must still be the one the token was issued for: a reset since then voids it.
  const samePassword = Boolean(user && claims?.credential && claims.credential === (await credentialFingerprint(user.password_hash)));
  if (!user || !samePassword || user.status === "disabled" || user.email_verify_required || !user.mfa_required || user.mfa_enabled_at) {
    return c.json({ detail: "MFA setup link is invalid or expired -- log in again" }, 401);
  }
  return user;
}

app.post("/login/mfa-enroll", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const user = await userForEnrollment(c, (body as { enrollment_token?: unknown }).enrollment_token);
  if (user instanceof Response) return user;
  const ineligible = requireMfaEligible(c, user);
  if (ineligible) return ineligible;

  // Same pending-secret model as POST /mfa/enroll: calling again just replaces the secret.
  const secret = generateTotpSecret();
  await setMfaSecret(c.env.AUTH_DB, user.id, secret);
  const otpauthUrl = totpAuthUrl(secret, user.email);
  return c.json({ secret, otpauth_url: otpauthUrl, otpauth_qr: otpauthQr(otpauthUrl) });
});

app.post("/login/mfa-enroll/confirm", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { enrollment_token, code } = body as { enrollment_token?: unknown; code?: unknown };
  const user = await userForEnrollment(c, enrollment_token);
  if (user instanceof Response) return user;
  if (typeof code !== "string" || !/^\d{6}$/.test(code)) return c.json({ detail: "a 6-digit code is required" }, 400);
  if (!user.mfa_secret) return c.json({ detail: "start MFA setup first" }, 400);

  // Same failed-attempt budget as the password and /login/mfa steps, keyed by email.
  const attemptEmail = rateLimitKey(user.email);
  const existingAttempt = await getLoginAttempt(c.env.AUTH_DB, attemptEmail);
  if (existingAttempt?.locked_until && Date.parse(existingAttempt.locked_until) > Date.now()) {
    c.header("Retry-After", String(secondsUntil(existingAttempt.locked_until)));
    return c.json({ detail: "too many failed attempts; try again later" }, 429);
  }
  if (!(await redeemTotp(c, user, code))) {
    const attempt = await recordFailedLoginAttempt(c.env.AUTH_DB, {
      email: attemptEmail,
      maxAttempts: LOGIN_MAX_FAILED_ATTEMPTS,
      lockoutSeconds: LOGIN_LOCKOUT_SECONDS,
    });
    if (attempt.locked_until && Date.parse(attempt.locked_until) > Date.now()) {
      c.header("Retry-After", String(secondsUntil(attempt.locked_until)));
      return c.json({ detail: "too many failed attempts; try again later" }, 429);
    }
    return c.json({ detail: "invalid or already used code; use a fresh authenticator code or an unused recovery code" }, 401);
  }
  await clearLoginAttempts(c.env.AUTH_DB, attemptEmail);

  await confirmMfaEnabled(c.env.AUTH_DB, user.id);
  const recoveryCodes = generateRecoveryCodes();
  await replaceMfaRecoveryCodes(c.env.AUTH_DB, user.id, await Promise.all(recoveryCodes.map((rc) => hashSecret(rc))));
  // Same rule as POST /mfa/confirm: turning MFA on evicts every other live session -- here, e.g.,
  // the bootstrap admin's signup session that predates its second factor.
  return issueSessionResponse(c, user, { extra: { recovery_codes: recoveryCodes }, revokeOtherSessions: true });
});

app.post("/login/mfa", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { mfa_token, code } = body as { mfa_token?: unknown; code?: unknown };
  if (typeof mfa_token !== "string" || typeof code !== "string" || !code.trim()) {
    return c.json({ detail: "mfa_token and code are required" }, 400);
  }
  if (!tokenKeyConfigured(c.env, true)) return c.json({ detail: "server is not configured for auth (missing JWT_SIGNING_SECRET or ML-DSA issuer keys)" }, 500);

  const challenge = await verifyMfaChallenge(mfa_token, tokenKey(c.env));
  if (!challenge) return c.json({ detail: "MFA challenge is invalid or expired -- log in again" }, 401);

  const user = await getUserById(c.env.AUTH_DB, challenge.sub);
  // Re-check mfa_enabled_at (not just that the token verified): it could have been disabled in the
  // few minutes between POST /login and this call, and status could have changed too.
  const samePassword = Boolean(user && challenge.credential && challenge.credential === await credentialFingerprint(user.password_hash));
  if (!user || !samePassword || !user.mfa_enabled_at || !user.mfa_secret || user.status === "disabled" || user.email_verify_required) {
    return c.json({ detail: "MFA challenge is invalid or expired -- log in again" }, 401);
  }

  // Same failed-attempt budget as the password step (services/shared/auth's login_attempts,
  // keyed by email) -- a correct password doesn't grant unlimited guesses at the second factor.
  const attemptEmail = rateLimitKey(user.email);
  const existingAttempt = await getLoginAttempt(c.env.AUTH_DB, attemptEmail);
  if (existingAttempt?.locked_until && Date.parse(existingAttempt.locked_until) > Date.now()) {
    c.header("Retry-After", String(secondsUntil(existingAttempt.locked_until)));
    return c.json({ detail: "too many failed attempts; try again later" }, 429);
  }

  // Accept either a live 6-digit TOTP code or a one-time recovery code (including legacy short codes) -- whichever
  // shape the input matches. user.mfa_secret is guaranteed non-null here since mfa_enabled_at is
  // only ever set by POST /mfa/confirm right after a secret was already stored.
  const validTotp = /^\d{6}$/.test(code) && (await redeemTotp(c, user, code));
  const validRecovery = !validTotp && (await consumeMfaRecoveryCode(c.env.AUTH_DB, user.id, await hashSecret(code.trim().toLowerCase())));

  if (!validTotp && !validRecovery) {
    const attempt = await recordFailedLoginAttempt(c.env.AUTH_DB, {
      email: attemptEmail,
      maxAttempts: LOGIN_MAX_FAILED_ATTEMPTS,
      lockoutSeconds: LOGIN_LOCKOUT_SECONDS,
    });
    if (attempt.locked_until && Date.parse(attempt.locked_until) > Date.now()) {
      c.header("Retry-After", String(secondsUntil(attempt.locked_until)));
      return c.json({ detail: "too many failed attempts; try again later" }, 429);
    }
    return c.json({ detail: "invalid or already used code; use a fresh authenticator code or an unused recovery code" }, 401);
  }

  await clearLoginAttempts(c.env.AUTH_DB, attemptEmail);
  return issueSessionResponse(c, user);
});

app.post("/password-reset/request", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { email, turnstile_token } = body as { email?: unknown; turnstile_token?: unknown };
  // Turnstile first, for every caller and every address: a reset sends mail, so a script must not
  // be able to aim it at addresses for free (the 2026-11-19 probe tried exactly this). Checked
  // before the address is looked at, so the answer says nothing about whether an account exists.
  const ip = clientIp(c);
  const captcha = await verifyTurnstile(c.env, turnstile_token, ip === "unknown" ? undefined : ip, "password-reset");
  if (!captcha.ok) return c.json({ detail: captcha.detail, captcha_required: true }, captcha.status);
  if (!isValidEmail(email)) return genericPasswordResetResponse(c);
  // Over the per-mailbox edge budget: answer exactly as for any other address and send nothing.
  if (await limitAccount(c.env, "reset", email)) return genericPasswordResetResponse(c);

  // Rate limited because every call mints a token and sends mail: unlimited, it's an inbox-bombing
  // tool aimed at any address the caller names, and it burns the account's monthly email quota.
  //
  // Two deliberate details:
  //  - A separate key namespace from login (`reset:`), so spamming resets can't lock someone out
  //    of signing in -- that would turn this limiter into its own denial-of-service.
  //  - The attempt is recorded *before* the account is looked up, and a limited caller still gets
  //    the same generic 202. Returning 429 only for real accounts would confirm which addresses
  //    exist, which is exactly what this route's uniform response exists to prevent.
  const resetKey = `reset:${rateLimitKey(email)}`;
  const priorAttempt = await getLoginAttempt(c.env.AUTH_DB, resetKey);
  const limited = Boolean(priorAttempt?.locked_until && Date.parse(priorAttempt.locked_until) > Date.now());
  if (limited) return genericPasswordResetResponse(c);
  await recordFailedLoginAttempt(c.env.AUTH_DB, {
    email: resetKey,
    maxAttempts: PASSWORD_RESET_MAX_REQUESTS,
    lockoutSeconds: PASSWORD_RESET_LOCKOUT_SECONDS,
  });

  const user = await getUserByEmail(c.env.AUTH_DB, email);
  if (!user || user.status === "disabled") return genericPasswordResetResponse(c);

  const resetToken = generatePasswordResetToken();
  await createPasswordResetToken(c.env.AUTH_DB, {
    user_id: user.id,
    token_hash: await hashSecret(resetToken),
    ttlSeconds: PASSWORD_RESET_TTL_SECONDS,
  });

  // Delivery failure is logged but never surfaced: this route returns the same generic body whether
  // or not the account exists, so propagating a send error would leak exactly that. See
  // src/mailer.ts for when sends can fail.
  const mail = await sendPasswordResetEmail(c.env, {
    to: user.email,
    token: resetToken,
    ttlSeconds: PASSWORD_RESET_TTL_SECONDS,
  });
  if (!mail.sent) console.warn("password reset email not delivered:", mail.reason);

  return genericPasswordResetResponse(c, resetToken);
});

app.post("/password-reset/confirm", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { token, password } = body as { token?: unknown; password?: unknown };
  if (typeof token !== "string" || !token.startsWith("bxr_") || !isValidPassword(password)) {
    return c.json({ detail: `valid reset token and password between 8 and ${MAX_PASSWORD_LENGTH} characters are required` }, 400);
  }

  const user = await resetPasswordWithToken(c.env.AUTH_DB, {
    token_hash: await hashSecret(token),
    passwordHash: () => hashPassword(password),
  });
  if (!user) return c.json({ detail: "password reset token is invalid or expired" }, 400);

  // Clear both counters: the login lockout (so a user who reset *because* they were locked out can
  // get straight back in) and the reset-request limiter keyed separately above.
  await clearLoginAttempts(c.env.AUTH_DB, rateLimitKey(user.email));
  await clearLoginAttempts(c.env.AUTH_DB, `reset:${rateLimitKey(user.email)}`);
  return c.json({ reset: true });
});

/**
 * The session id behind the current request, re-derived from the cookie. AuthContext deliberately
 * doesn't carry `sid` -- almost no caller needs it -- so the two routes that operate on *this
 * specific session* (logout, and MFA-enable revoking its siblings) share this instead of each
 * re-implementing the cookie parse.
 */
async function currentSessionId(c: Context<{ Bindings: Env }>): Promise<string | null> {
  const cookie = c.req.header("cookie") ?? "";
  const match = cookie.split(";").map((p) => p.trim()).find((p) => p.startsWith("session="));
  if (!match || !tokenKeyConfigured(c.env, true)) return null;
  const claims = await verifySessionCookie(c.env.AUTH_DB, decodeURIComponent(match.slice("session=".length)), tokenKey(c.env));
  return claims ? claims.sid : null;
}

// Self-service account deletion. Requires a real session *and* the password again, so a stolen
// cookie (or an API key) can't destroy an account. Product data held by other services (e.g.
// Basyrix Shield scans) is deleted by those services first -- see spyshield-api POST
// /spyshield/account/delete, which the Basyrix Shield web and Android apps call before this.
app.post("/account/delete", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to delete your account" }, 401);
  const body = (await c.req.json().catch(() => ({}))) as { password?: unknown };
  const reauth = await reauthenticate(c, auth.subject, body.password);
  if (reauth) return reauth;
  const outcome = await deleteUserAccount(c.env.AUTH_DB, auth.subject);
  if (outcome === "tenant_has_members") {
    return c.json({ detail: "you manage a workspace other people use; hand it over to another admin before deleting your account" }, 409);
  }
  c.header("Set-Cookie", setSessionCookie("", 0));
  return c.json({ deleted: outcome === "deleted" });
});

app.post("/logout", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind === "session") {
    const sid = await currentSessionId(c);
    if (sid) await revokeSession(c.env.AUTH_DB, sid);
  }
  c.header("Set-Cookie", setSessionCookie("", 0));
  return c.json({ logged_out: true });
});

app.get("/me", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  return c.json(auth);
});

app.get("/profile", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to view profile" }, 403);

  const current = await getUserById(c.env.AUTH_DB, auth.subject);
  if (!current) return c.json({ detail: "profile not found" }, 404);
  const tenant = await getTenantById(c.env.AUTH_DB, current.tenant_id);
  return c.json({ user: publicUser(current), tenant });
});

// Accounts without a password must complete the normal reset flow before MFA setup.
function requireMfaEligible(c: Context<{ Bindings: Env }>, user: { password_hash: string }): Response | null {
  if (!user.password_hash.startsWith("pbkdf2:")) {
    return c.json({ detail: "set a password with a password reset before configuring MFA" }, 409);
  }
  return null;
}

// The otpauth:// URI as a scannable grid, so enrolling doesn't mean hand-typing a 32-character
// base32 secret into a phone. Returned as a bitmap of "0"/"1" rows rather than rendered SVG: the
// settings page builds every node it displays (see frontends/shared/frontend.js), and shipping it
// markup to inject would be the one exception.
//
// A QR is a convenience on top of the secret, never a prerequisite -- so if the URI somehow can't
// be encoded (only reachable via an absurdly long email address, ~230+ characters), enrollment
// still succeeds and the page falls back to manual entry.
function otpauthQr(otpauthUrl: string): { size: number; rows: string[] } | null {
  try {
    return qrRows(otpauthUrl);
  } catch (error) {
    if (error instanceof QrTooLongError) return null;
    throw error;
  }
}

app.post("/mfa/enroll", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to enable MFA" }, 403);

  const user = await getUserById(c.env.AUTH_DB, auth.subject);
  if (!user) return c.json({ detail: "profile not found" }, 404);
  const ineligible = requireMfaEligible(c, user);
  if (ineligible) return ineligible;
  if (user.mfa_enabled_at) return c.json({ detail: "MFA is already enabled -- disable it first to re-enroll" }, 409);

  // Stored as pending immediately (setMfaSecret), before the user has proven they can produce a
  // valid code -- login behavior is unaffected until POST /mfa/confirm sets mfa_enabled_at.
  const secret = generateTotpSecret();
  await setMfaSecret(c.env.AUTH_DB, user.id, secret);
  const otpauthUrl = totpAuthUrl(secret, user.email);
  return c.json({ secret, otpauth_url: otpauthUrl, otpauth_qr: otpauthQr(otpauthUrl) });
});

app.post("/mfa/confirm", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to enable MFA" }, 403);

  const body = await c.req.json().catch(() => ({}));
  const { code } = body as { code?: unknown };
  if (typeof code !== "string" || !/^\d{6}$/.test(code)) return c.json({ detail: "a 6-digit code is required" }, 400);

  const user = await getUserById(c.env.AUTH_DB, auth.subject);
  if (!user) return c.json({ detail: "profile not found" }, 404);
  if (user.mfa_enabled_at) return c.json({ detail: "MFA is already enabled" }, 409);
  if (!user.mfa_secret) return c.json({ detail: "call POST /mfa/enroll first" }, 400);
  if (!(await redeemTotp(c, user, code))) return c.json({ detail: "invalid or already used code; use the next authenticator code" }, 401);

  await confirmMfaEnabled(c.env.AUTH_DB, user.id);
  // Shown to the user exactly once, right here -- only the hashes are ever persisted (see
  // replaceMfaRecoveryCodes), same as an API key's plaintext.
  const recoveryCodes = generateRecoveryCodes();
  await replaceMfaRecoveryCodes(c.env.AUTH_DB, user.id, await Promise.all(recoveryCodes.map((rc) => hashSecret(rc))));

  // Turning MFA on has to evict every *other* live session. Someone enabling a second factor is
  // often doing it precisely because they suspect their account is compromised -- leaving an
  // already-stolen session alive would defeat the point. The current session is kept so the user
  // isn't logged out of the flow they're in the middle of.
  let revoked_other_sessions = 0;
  const currentSid = await currentSessionId(c);
  if (currentSid) revoked_other_sessions = await revokeOtherSessions(c.env.AUTH_DB, user.id, currentSid);

  return c.json({ enabled: true, recovery_codes: recoveryCodes, ...(revoked_other_sessions > 0 ? { revoked_other_sessions } : {}) });
});

app.post('/mail-key-approval', async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== 'session') return c.json({ detail: 'Sign in to approve mail key enrollment.' }, 403);
  // Mail is never reachable before approval, and is granted per person afterwards (the `mail` role).
  if (!canAccess(auth.roles, 'mail', 'write')) return c.json({ detail: 'your account does not have access to mail' }, 403);
  const body = await c.req.json().catch(() => ({}));
  if (typeof body.challenge_id !== 'string' || !/^[a-f0-9-]{36}$/.test(body.challenge_id)) return c.json({ detail: 'Invalid mail enrollment challenge.' }, 400);
  const user = await getUserById(c.env.AUTH_DB, auth.subject);
  if (!user?.mfa_enabled_at || !user.mfa_secret) return c.json({ detail: 'Enable MFA before enrolling mail encryption keys.' }, 409);
  // mail-api creates this purpose-bound record. No key material enters auth-api.
  let challenge: { id: string; purpose: string } | null;
  try {
    challenge = await c.env.AUTH_DB.prepare('SELECT id, purpose FROM mail_pq_challenge WHERE id = ? AND owner = ? AND tenant_id = ? AND expires > ? AND commit_token IS NULL').bind(body.challenge_id, auth.subject, auth.tenant_id, Date.now()).first<{ id: string; purpose: string }>();
  } catch (error) {
    if (error instanceof Error && /no such table: mail_pq_challenge/i.test(error.message)) return c.json({ detail: 'No mail key enrollment is pending.' }, 409);
    throw error;
  }
  if (!challenge || challenge.purpose !== body.purpose) return c.json({ detail: 'Mail key challenge unavailable or purpose mismatch.' }, 409);
  const key = `mail-key-approval:${user.id}`;
  const attempt = await getLoginAttempt(c.env.AUTH_DB, key);
  if (attempt?.locked_until && Date.parse(attempt.locked_until) > Date.now()) return c.json({ detail: 'Too many failed approvals. Try again later.' }, 429);
  const denied = await reauthenticate(c, user.id, body.password);
  if (denied) return denied;
  if (typeof body.code !== 'string' || !(await redeemTotp(c, user, body.code))) {
    await recordFailedLoginAttempt(c.env.AUTH_DB, { email: key, maxAttempts: LOGIN_MAX_FAILED_ATTEMPTS, lockoutSeconds: LOGIN_LOCKOUT_SECONDS });
    return c.json({ detail: 'Invalid or already used authenticator code. Wait for a fresh code.' }, 401);
  }
  const approval = generatePasswordResetToken();
  const result = await c.env.AUTH_DB.prepare('UPDATE mail_pq_challenge SET approval_hash = ?, approval_expires = ? WHERE id = ? AND owner = ? AND tenant_id = ? AND expires > ? AND commit_token IS NULL').bind(await hashSecret(approval), Date.now() + 60000, body.challenge_id, auth.subject, auth.tenant_id, Date.now()).run();
  await clearLoginAttempts(c.env.AUTH_DB, key);
  if (result.meta.changes !== 1) return c.json({ detail: 'Mail enrollment challenge expired.' }, 409);
  c.header('Cache-Control', 'no-store');
  return c.json({ approval, expires_in: 60 });
});

app.post("/mfa/recovery-codes", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to replace recovery codes" }, 403);
  const body = await c.req.json().catch(() => ({}));
  const { password, code } = body as { password?: unknown; code?: unknown };
  const user = await getUserById(c.env.AUTH_DB, auth.subject);
  if (!user?.mfa_enabled_at || !user.mfa_secret) return c.json({ detail: "enable MFA first" }, 409);
  const key = `mfa-recovery:${user.id}`;
  const attempt = await getLoginAttempt(c.env.AUTH_DB, key);
  if (attempt?.locked_until && Date.parse(attempt.locked_until) > Date.now()) {
    c.header("Retry-After", String(secondsUntil(attempt.locked_until)));
    return c.json({ detail: "too many failed attempts; try again later" }, 429);
  }
  const reauth = await reauthenticate(c, user.id, password);
  if (reauth) return reauth;
  if (typeof code !== "string" || !(await redeemTotp(c, user, code))) {
    const failure = await recordFailedLoginAttempt(c.env.AUTH_DB, { email: key, maxAttempts: LOGIN_MAX_FAILED_ATTEMPTS, lockoutSeconds: LOGIN_LOCKOUT_SECONDS });
    if (failure.locked_until) c.header("Retry-After", String(secondsUntil(failure.locked_until)));
    return c.json({ detail: "invalid or already used authenticator code; wait for the next code" }, failure.locked_until ? 429 : 401);
  }
  const sid = await currentSessionId(c);
  if (!sid) return c.json({ detail: "session invalid" }, 401);
  const recoveryCodes = generateRecoveryCodes();
  await replaceMfaRecoveryCodes(c.env.AUTH_DB, user.id, await Promise.all(recoveryCodes.map(rc => hashSecret(rc))));
  await clearLoginAttempts(c.env.AUTH_DB, key);
  const revoked = await revokeOtherSessions(c.env.AUTH_DB, user.id, sid);
  return c.json({ recovery_codes: recoveryCodes, revoked_other_sessions: revoked });
});

app.post("/mfa/disable", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to disable MFA" }, 403);

  const body = await c.req.json().catch(() => ({}));
  const { password } = body as { password?: unknown };
  if (typeof password !== "string") return c.json({ detail: "current password is required" }, 400);

  const user = await getUserById(c.env.AUTH_DB, auth.subject);
  if (!user) return c.json({ detail: "profile not found" }, 404);
  // Re-proving the password (rather than trusting the session alone) keeps a hijacked/left-open
  // session from silently turning off the user's own second factor.
  const denied = await reauthenticate(c, user.id, password, 401);
  if (denied) return denied;
  // Checked after the password so this can't be used to learn the account's MFA policy cheaply.
  // Mandatory means mandatory: switching it off would only send the user back through enrollment
  // at their next login, and leave a session without a second factor until then.
  if (user.mfa_required) return c.json({ detail: "MFA is required for this account and can't be turned off" }, 409);

  await disableMfa(c.env.AUTH_DB, user.id);
  return c.json({ disabled: true });
});

app.get("/users", async (c) => {
  const auth = await requireUserManager(c);
  if (auth instanceof Response) return auth;
  // tenantFilter() returns null only for a platform admin; every other manager is pinned to their
  // own tenant here rather than at the call site, so this list can never become a directory of
  // every customer's staff.
  const scope = tenantFilter(auth);
  const users = await listUsers(c.env.AUTH_DB);
  const visible = scope === null ? users : users.filter((user) => user.tenant_id === scope);
  return c.json(visible.map(publicUser));
});

// A manager adding someone to a workspace, rather than that person self-signing-up into a fresh
// tenant of their own and waiting for approval. The account is `active` with the role the manager
// chose, because the manager *is* the approval -- the same authority PATCH /users/:id uses to
// activate a pending account. But it has no password: the invitee chooses one by following the
// emailed link, so no credential ever passes through the manager.
//
// Scoping is the same as everywhere else in user management: a tenant_admin creates only inside its
// own tenant and never `admin`; only a platform admin may name a different tenant_id.
app.post("/users", async (c) => {
  const auth = await requireUserManager(c);
  if (auth instanceof Response) return auth;

  const body = await c.req.json().catch(() => ({}));
  const { email, role, roles, tenant_id } = body as {
    email?: unknown;
    role?: unknown;
    roles?: unknown;
    tenant_id?: unknown;
  };

  if (!isValidEmail(email)) return c.json({ detail: "a valid email is required" }, 400);
  if (tenant_id !== undefined && typeof tenant_id !== "string") return c.json({ detail: "tenant_id must be a string" }, 400);

  // Least privilege by default: a manager who doesn't pick a role gets the read-only trial role,
  // the same fallback PATCH /users/:id uses when activating an account with no requested role.
  const requestedRoles = rolesFromBody(roles !== undefined ? roles : role);
  if ((roles !== undefined || role !== undefined) && !requestedRoles) return c.json({ detail: "unknown role" }, 400);
  const nextRoles = requestedRoles ?? ["demo"];

  const isPlatformAdmin = isCrossTenant(auth.roles);
  const targetTenantId = tenant_id ?? auth.tenant_id;
  // Refused before looking the tenant up, so a tenant_admin can't use this to probe which tenant
  // ids exist.
  if (!isPlatformAdmin && targetTenantId !== auth.tenant_id) {
    return c.json({ detail: "you can only create users in your own workspace" }, 403);
  }

  // Tenant scoping and the platform-admin ceiling, the same rules PATCH /users/:id applies -- a new
  // user is just a target with no roles yet.
  const forbidden = assertManageable(c, auth, { tenant_id: targetTenantId, roles: [] }, nextRoles);
  if (forbidden) return forbidden;

  if (targetTenantId !== auth.tenant_id && !(await getTenantById(c.env.AUTH_DB, targetTenantId))) {
    return c.json({ detail: "no such tenant" }, 404);
  }
  const limited = await inviteRateLimited(c, auth.subject, email);
  if (limited) return limited;

  let user;
  try {
    user = await createUser(c.env.AUTH_DB, {
      tenant_id: targetTenantId,
      email,
      password_hash: INVITE_PENDING_PASSWORD_HASH,
      roles: nextRoles,
      status: "active",
      requested_role: null,
      approved_by: auth.subject,
      mfa_required: true,
    });
  } catch (error) {
    if (error instanceof AuthStoreError) return c.json({ detail: error.message }, 409);
    throw error;
  }
  return c.json({ user: publicUser(user), ...(await issueInvite(c, user)) }, 201);
});

// Re-sends an invite that was lost or expired. Only for accounts that still haven't chosen a
// password -- for anyone else this would be a manager-initiated password reset, which is a
// different (and more dangerous) capability than inviting someone.
app.post("/users/:id/invite", async (c) => {
  const auth = await requireUserManager(c);
  if (auth instanceof Response) return auth;

  const existing = await getUserById(c.env.AUTH_DB, c.req.param("id"));
  if (!existing) return c.json({ detail: "no such user" }, 404);
  const forbidden = assertManageable(c, auth, existing, existing.roles);
  if (forbidden) return forbidden;
  if (existing.password_hash !== INVITE_PENDING_PASSWORD_HASH) return c.json({ detail: "this user has already accepted their invite" }, 409);
  if (existing.status !== "active") return c.json({ detail: "re-enable this user before re-sending their invite" }, 409);
  const limited = await inviteRateLimited(c, auth.subject, existing.email);
  if (limited) return limited;

  return c.json({ user: publicUser(existing), ...(await issueInvite(c, existing)) });
});

// Tenant management is platform-operator work, so these three are requireAdmin (cross-tenant) and
// not requireUserManager: a tenant_admin manages the people inside its workspace, not the set of
// workspaces. Listing tenants at all is new -- until now nothing in any UI showed them, which is
// why 14 empty ones sat unnoticed.
app.get("/tenants", async (c) => {
  const auth = await requireAdmin(c);
  if (auth instanceof Response) return auth;
  return c.json(await listTenantsWithUserCounts(c.env.AUTH_DB));
});

app.patch("/tenants/:id", async (c) => {
  const auth = await requireAdmin(c);
  if (auth instanceof Response) return auth;

  const body = await c.req.json().catch(() => ({}));
  const { name } = body as { name?: unknown };
  if (typeof name !== "string" || !name.trim()) return c.json({ detail: "name is required" }, 400);
  if (name.length > MAX_NAME_LENGTH) return c.json({ detail: "name is too long" }, 400);

  const tenant = await renameTenant(c.env.AUTH_DB, c.req.param("id"), name.trim());
  if (!tenant) return c.json({ detail: "no such tenant" }, 404);
  return c.json(tenant);
});

app.delete("/tenants/:id", async (c) => {
  const auth = await requireAdmin(c);
  if (auth instanceof Response) return auth;

  const id = c.req.param("id");
  if (!(await getTenantById(c.env.AUTH_DB, id))) return c.json({ detail: "no such tenant" }, 404);
  // deleteEmptyTenant() carries the "has no members" condition in the statement itself rather than
  // checking first and deleting after -- a workspace with people in it can't be removed here even
  // if someone signs up into it between the two calls.
  if (!(await deleteEmptyTenant(c.env.AUTH_DB, id))) {
    return c.json({ detail: "this workspace still has users -- move or disable them first" }, 409);
  }
  return c.json({ deleted: true });
});

// Deleting a workspace that still has people in it -- the whole tenant, irreversibly. DELETE
// /tenants/:id above stays the cheap cleanup path for empty ones; this is the deliberate one.
//
// Who: a platform admin for any workspace but their own, or a tenant_admin for their own
// workspace only (anything else is 404, so this can't probe which tenant ids exist). Both must
// re-enter their password and type the workspace's exact name. A workspace holding a platform
// admin is refused for everyone: that account's admin role has to be removed first, so no single
// click can take the platform's operators with it.
app.post("/tenants/:id/delete", async (c) => {
  const auth = await requireUserManager(c);
  if (auth instanceof Response) return auth;
  const body = (await c.req.json().catch(() => ({}))) as { password?: unknown; confirm_name?: unknown };
  const id = c.req.param("id");
  const isPlatformAdmin = isCrossTenant(auth.roles);

  if (!isPlatformAdmin && id !== auth.tenant_id) return c.json({ detail: "no such tenant" }, 404);
  const tenant = await getTenantById(c.env.AUTH_DB, id);
  if (!tenant) return c.json({ detail: "no such tenant" }, 404);
  if (isPlatformAdmin && id === auth.tenant_id) {
    return c.json({ detail: "a platform admin can't delete the workspace they sign in through" }, 409);
  }

  const reauth = await reauthenticate(c, auth.subject, body.password);
  if (reauth) return reauth;
  if (typeof body.confirm_name !== "string" || body.confirm_name !== tenant.name) {
    return c.json({ detail: "type the workspace name exactly to confirm" }, 400);
  }

  // The "no platform admin inside" rule is enforced by the batch itself (see deleteTenantCascade),
  // not by a read here that a concurrent promotion could slip past.
  const result = await deleteTenantCascade(c.env.AUTH_DB, id, { user_id: auth.subject, tenant_id: auth.tenant_id });
  if (result.outcome !== "deleted") {
    return result.outcome === "not_found"
      ? c.json({ detail: "no such tenant" }, 404)
      : c.json({ detail: "this workspace contains a platform admin -- remove their admin role first" }, 409);
  }
  const deletion = result.deletion;
  // The caller's own session row went with the batch; drop the cookie too so the browser stops
  // presenting a token that can no longer authenticate.
  if (id === auth.tenant_id) c.header("Set-Cookie", setSessionCookie("", 0));
  return c.json({ deleted: true, tenant_id: id, user_count: deletion.user_count, deletion_id: deletion.id });
});

// The downstream purge queue: workspaces whose auth side is gone but whose product data in other
// services' databases may not be yet. Pending only (oldest first, uncapped) unless
// ?include_purged=true. Platform-operator only.
app.get("/tenant-deletions", async (c) => {
  const auth = await requireAdmin(c);
  if (auth instanceof Response) return auth;
  return c.json(await listTenantDeletions(c.env.AUTH_DB, { includePurged: c.req.query("include_purged") === "true" }));
});

app.post("/tenant-deletions/:id/purged", async (c) => {
  const auth = await requireAdmin(c);
  if (auth instanceof Response) return auth;
  const row = await markTenantDeletionPurged(c.env.AUTH_DB, c.req.param("id"));
  if (!row) return c.json({ detail: "no such deletion" }, 404);
  return c.json(row);
});

// Log of mail received at @basyrix.com addresses -- see src/inbox.ts and the email() handler at
// the bottom of this file. Admin-only: sender/recipient/subject/body of inbound mail is exactly
// the kind of thing that shouldn't be readable tenant-wide. Lightweight columns only (no body) to
// keep list responses small -- see GET /inbound-email/:id for full detail.
app.get("/inbound-email", async (c) => {
  const auth = await requireAdmin(c);
  if (auth instanceof Response) return auth;
  const limit = Math.min(Math.max(Number(c.req.query("limit")) || 100, 1), 500);
  return c.json(await listInboundEmail(c.env.AUTH_DB, limit));
});

app.get("/inbound-email/:id", async (c) => {
  const auth = await requireAdmin(c);
  if (auth instanceof Response) return auth;
  const email = await getInboundEmail(c.env.AUTH_DB, c.req.param("id"));
  if (!email) return c.json({ detail: "no such message" }, 404);

  const { attachments, ...rest } = email;
  return c.json({
    ...rest,
    attachments: attachments.map((attachment) => ({
      id: attachment.id,
      filename: attachment.filename,
      content_type: attachment.content_type,
      size: attachment.size,
      download_url: `/auth/inbound-email/${email.id}/attachments/${attachment.id}`,
    })),
  });
});

app.get("/inbound-email/:id/attachments/:attachmentId", async (c) => {
  const auth = await requireAdmin(c);
  if (auth instanceof Response) return auth;

  const attachment = await getInboundEmailAttachment(c.env.AUTH_DB, c.req.param("id"), c.req.param("attachmentId"));
  if (!attachment) return c.json({ detail: "no such attachment" }, 404);

  const object = await c.env.MAIL_ATTACHMENTS.get(attachment.r2_key);
  if (!object) return c.json({ detail: "attachment content is no longer available" }, 404);

  return new Response(object.body, {
    headers: {
      "content-type": attachment.content_type || "application/octet-stream",
      "content-disposition": `attachment; filename="${attachment.filename.replace(/"/g, "")}"`,
      "content-length": String(attachment.size),
    },
  });
});

app.patch("/users/:id", async (c) => {
  const auth = await requireUserManager(c);
  if (auth instanceof Response) return auth;

  const body = await c.req.json().catch(() => ({}));
  const { status, role, roles } = body as { status?: unknown; role?: unknown; roles?: unknown };
  if (status !== undefined && !isUserStatus(status)) return c.json({ detail: "unknown user status" }, 400);

  const allUsers = await listUsers(c.env.AUTH_DB);
  const existing = allUsers.find((user) => user.id === c.req.param("id"));
  if (!existing) return c.json({ detail: "no such user" }, 404);

  const requestedRoles = rolesFromBody(roles !== undefined ? roles : role);
  if ((roles !== undefined || role !== undefined) && !requestedRoles) return c.json({ detail: "unknown role" }, 400);

  let nextRoles = requestedRoles ?? existing.roles;
  const nextStatus = status ?? existing.status;
  if (nextStatus === "pending") nextRoles = ["pending"];
  if (nextStatus === "active" && nextRoles.includes("pending")) nextRoles = [roleForApproval(existing.requested_role)];

  // Tenant scoping and the platform-admin ceiling, both defined once in assertManageable().
  const forbidden = assertManageable(c, auth, existing, nextRoles);
  if (forbidden) return forbidden;

  // Losing your own management access here is a one-way door: this route requires it, so a manager
  // who strips their own -- by picking another role, or by deactivating themselves -- cannot undo
  // it through the API. On 2026-08-11 exactly that happened: one click on "demo" demoted the
  // platform's only admin, and restoring it took a manual D1 edit.
  //
  // Only the self case needs guarding. requireUserManager() admits sessions alone, so the caller
  // is always an active manager with a real user id -- meaning demoting *someone else* can never
  // strand a tenant with nobody to manage it, because the caller still holds that authority (and a
  // platform admin can always reach in regardless). Checked in the API rather than by hiding the
  // button, because the endpoint is reachable whatever the page chooses to render.
  if (existing.id === auth.subject && !(canManageUsers(nextRoles) && nextStatus === "active")) {
    return c.json({ detail: "you can't remove your own admin access -- another admin has to do it for you" }, 409);
  }

  const updated = await updateUserAccess(c.env.AUTH_DB, existing.id, {
    status: nextStatus,
    roles: nextRoles,
    approved_by: auth.subject,
  });

  // Disabling an account has to take its credentials with it. The api_key auth path already
  // rejects keys whose owner isn't active, so this is belt-and-braces -- but it also means the
  // keys show as revoked in GET /api-keys rather than silently lingering as live-looking rows.
  let revoked_api_keys = 0;
  if (nextStatus === "disabled" && existing.status !== "disabled") {
    revoked_api_keys = await revokeApiKeysForUser(c.env.AUTH_DB, existing.id);
  }
  return c.json({ user: publicUser(updated!), ...(revoked_api_keys > 0 ? { revoked_api_keys } : {}) });
});

/**
 * Re-proves the caller's password before an irreversible action. A session alone isn't enough for
 * deleting people or workspaces: a cookie left open on a shared machine, or lifted by XSS, would
 * otherwise be sufficient to destroy a customer's tenant. Same rule as /account/delete and
 * /mfa/disable.
 */
//
// Wrong passwords are budgeted per user under their own `reauth:<user id>` key, separate from the
// login lockout: otherwise a stolen session would be an unlimited password oracle (with PBKDF2
// work per guess), and sharing the login key would let that same session lock the owner out of
// signing in.
//
// Accounts with no password must complete the ordinary password reset flow first.
async function reauthenticate(c: Context<{ Bindings: Env }>, userId: string, password: unknown, incorrectStatus: 401 | 403 = 403): Promise<Response | null> {
  const caller = await getUserById(c.env.AUTH_DB, userId);
  if (!caller) return c.json({ detail: "account not found" }, 404);
  if (!caller.password_hash.startsWith("pbkdf2:")) {
    return c.json({ detail: "this account has no password to confirm with -- set one with a password reset first" }, 409);
  }
  const key = `reauth:${caller.id}`;
  const attempt = await getLoginAttempt(c.env.AUTH_DB, key);
  if (attempt?.locked_until && Date.parse(attempt.locked_until) > Date.now()) {
    c.header("Retry-After", String(secondsUntil(attempt.locked_until)));
    return c.json({ detail: "too many incorrect passwords; try again later" }, 429);
  }
  if (typeof password !== "string" || !password || password.length > MAX_PASSWORD_LENGTH || !(await verifyPassword(password, caller.password_hash))) {
    await recordFailedLoginAttempt(c.env.AUTH_DB, { email: key, maxAttempts: REAUTH_MAX_FAILED_ATTEMPTS, lockoutSeconds: REAUTH_LOCKOUT_SECONDS });
    return c.json({ detail: "password is incorrect" }, incorrectStatus);
  }
  await clearLoginAttempts(c.env.AUTH_DB, key);
  return null;
}

// Permanent removal of someone from a workspace -- the irreversible sibling of PATCH status
// "disabled". Same scoping as every other user-management route (assertManageable): a tenant_admin
// reaches only its own tenant and never a platform admin. Yourself is refused: that's
// /account/delete, which carries its own "you still manage people" check.
app.delete("/users/:id", async (c) => {
  const auth = await requireUserManager(c);
  if (auth instanceof Response) return auth;
  const body = (await c.req.json().catch(() => ({}))) as { password?: unknown };

  const existing = await getUserById(c.env.AUTH_DB, c.req.param("id"));
  if (!existing) return c.json({ detail: "no such user" }, 404);
  const forbidden = assertManageable(c, auth, existing, []);
  if (forbidden) return forbidden;
  if (existing.id === auth.subject) return c.json({ detail: "use Delete my account to remove your own account" }, 409);

  const reauth = await reauthenticate(c, auth.subject, body.password);
  if (reauth) return reauth;

  // The authorisation above ran against a snapshot taken before the password check's await; the
  // guard re-asserts tenant and platform-admin ceiling inside the delete itself.
  const deleted = await deleteManagedUser(c.env.AUTH_DB, existing.id, {
    tenant_id: existing.tenant_id,
    allowPlatformAdmin: isCrossTenant(auth.roles),
  });
  if (!deleted) return c.json({ detail: "this user changed while you were deleting them -- reload and try again" }, 409);
  return c.json({ deleted: true, id: existing.id });
});

app.get("/setup-credentials", async (c) => {
  const auth = await requireSettingsManager(c);
  if (auth instanceof Response) return auth;
  await ensureSchema(c.env.AUTH_DB);
  const rows = await c.env.AUTH_DB.prepare(
    "SELECT provider FROM setup_credentials WHERE tenant_id = ? AND (owner = ? OR (owner = '' AND provider = 'torq'))",
  ).bind(auth.tenant_id, auth.subject).all<{ provider: string }>();
  return c.json({ configured: rows.results.map((row) => row.provider) }, 200, { "Cache-Control": "no-store" });
});

app.on(["PUT", "DELETE"], "/setup-credentials/:provider", async (c) => {
  const auth = await requireSettingsManager(c);
  if (auth instanceof Response) return auth;
  const origin = c.req.header("origin");
  if (origin && origin !== new URL(c.req.url).origin) return c.json({ detail: "Cross-origin credential changes are forbidden" }, 403);
  const provider = c.req.param("provider") as SetupProvider;
  if (!SETUP_PROVIDERS.includes(provider)) return c.json({ detail: "Unknown credential provider" }, 404);
  const owner = setupOwner(provider, auth.subject);
  await ensureSchema(c.env.AUTH_DB);
  if (c.req.method === "DELETE") {
    await c.env.AUTH_DB.prepare("DELETE FROM setup_credentials WHERE tenant_id = ? AND owner = ? AND provider = ?")
      .bind(auth.tenant_id, owner, provider).run();
    return c.body(null, 204);
  }
  const body = await c.req.json().catch(() => null);
  if (typeof body?.value !== "string" || !body.value.trim() || body.value.length > 4096 || /[\r\n]/.test(body.value)) {
    return c.json({ detail: "Enter a valid credential" }, 400);
  }
  try {
    await saveSetupCredential(c.env.AUTH_DB, c.env.SETUP_VAULT_KEY, auth.tenant_id, owner, provider, body.value.trim());
  } catch {
    return c.json({ detail: "Encrypted credential storage is unavailable" }, 503);
  }
  return c.body(null, 204);
});

/** Only https links on basyrix.com hosts are passed on, so a bad value can't send an admin elsewhere. */
function adminLinks(raw: string | undefined): { label: string; url: string }[] {
  try {
    const list: unknown = JSON.parse(raw || "[]");
    if (!Array.isArray(list)) return [];
    return list.flatMap((item: { label?: unknown; url?: unknown } | null) => {
      if (typeof item?.label !== "string" || !item.label.trim() || typeof item.url !== "string") return [];
      const url = new URL(item.url);
      return url.protocol === "https:" && url.hostname.endsWith(".basyrix.com") ? [{ label: item.label.trim(), url: url.href }] : [];
    });
  } catch {
    console.error("ADMIN_LINKS is not valid"); // Never log the value.
    return [];
  }
}

/** Links shown on the settings page to platform admins only. */
app.get("/admin-links", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session" || !auth.roles.includes("admin")) return c.json({ detail: "admin access required" }, 403);
  return c.json({ links: adminLinks(c.env.ADMIN_LINKS) });
});

app.get("/settings", async (c) => {
  const auth = await requireSettingsManager(c);
  if (auth instanceof Response) return auth;
  // isCrossTenant() rather than a second, hand-rolled roles.includes("admin") -- cross-tenant
  // reach should have exactly one definition (CROSS_TENANT_ROLES), not a copy per call site that
  // can drift when the role set changes.
  const tenantId = isCrossTenant(auth.roles) && c.req.query("tenant_id") ? c.req.query("tenant_id")! : auth.tenant_id;
  const settings = await getTenantSettings(c.env.AUTH_DB, tenantId);
  return c.json(settings);
});

/** Who changed whose settings. Cross-tenant edits are the reason this exists, so an operator
 * reaching into a customer's Council keys or Torq config leaves a record. */
app.get("/settings/audit", async (c) => {
  const auth = await requireSettingsManager(c);
  if (auth instanceof Response) return auth;
  const limit = Math.min(Math.max(Number(c.req.query("limit")) || 100, 1), 500);
  // A platform operator may ask for a specific tenant, or omit it to see every tenant's.
  const requested = c.req.query("tenant_id");
  const scope = isCrossTenant(auth.roles) ? (requested ?? null) : auth.tenant_id;
  return c.json(await listSettingsAudit(c.env.AUTH_DB, scope, limit));
});

app.patch("/settings", async (c) => {
  const auth = await requireSettingsManager(c);
  if (auth instanceof Response) return auth;

  const body = await c.req.json().catch(() => ({}));
  const { tenant_id, settings } = body as { tenant_id?: unknown; settings?: unknown };
  if (!isPlainSettings(settings)) return c.json({ detail: "settings object is required" }, 400);
  if (scrubSetupSettings(settings).removed) return c.json({ detail: "Use the encrypted credential fields in Connections. Raw settings cannot contain credentials." }, 400);

  const tenantId = isCrossTenant(auth.roles) && typeof tenant_id === "string" ? tenant_id : auth.tenant_id;
  const updated = await updateTenantSettings(c.env.AUTH_DB, {
    tenant_id: tenantId,
    settings,
    updated_by: auth.subject,
  });

  // Never fails the write -- but this is the only record that a cross-tenant edit happened, so a
  // failure is worth surfacing in logs rather than swallowing silently.
  try {
    await recordSettingsChange(c.env.AUTH_DB, {
      tenant_id: tenantId,
      actor_user_id: auth.subject,
      actor_tenant_id: auth.tenant_id,
      changed_keys: Object.keys(settings),
    });
  } catch (error) {
    console.error("failed to record settings audit entry:", error instanceof Error ? error.message : error);
  }
  return c.json(updated);
});

// Keys default to a 90-day life. Opting out is possible but has to be deliberate
// (`expires_in_days: null`) -- the previous behaviour was that every key lived forever by default,
// which is the wrong way round for a credential that is copied into CI config and forgotten.
const DEFAULT_API_KEY_TTL_DAYS = 90;
const MAX_API_KEY_TTL_DAYS = 365;

app.post("/api-keys", async (c) => {
  const auth = await requireKeyManager(c);
  if (auth instanceof Response) return auth;

  const body = await c.req.json().catch(() => ({}));
  const { label, scopes, expires_in_days } = body as { label?: unknown; scopes?: unknown; expires_in_days?: unknown };
  if (typeof label !== "string" || !label.trim() || label.length > MAX_NAME_LENGTH) return c.json({ detail: "label is required" }, 400);

  // The creator's own grants are the ceiling. Omitting `scopes` mints a key with everything the
  // creator currently has -- the old behaviour, kept so existing callers don't break -- but a
  // narrower key is now expressible, which it previously was not at any cost.
  const ceiling = grantsForRoles(auth.roles);
  let granted = ceiling;
  if (scopes !== undefined) {
    if (!Array.isArray(scopes) || scopes.some((s) => typeof s !== "string")) {
      return c.json({ detail: "scopes must be an array of \"<surface>:<action>\" strings" }, 400);
    }
    const requested = expandGrants(scopes as string[]);
    if (requested.length === 0) return c.json({ detail: "no valid scopes requested" }, 400);
    const overreach = requested.filter((g) => !ceiling.includes(g));
    if (overreach.length > 0) {
      return c.json({ detail: "cannot grant a scope you do not hold", scopes: overreach }, 403);
    }
    granted = requested;
  }

  let expires_at: string | null = null;
  if (expires_in_days === null) {
    expires_at = null; // explicit opt-out
  } else {
    const days = expires_in_days === undefined ? DEFAULT_API_KEY_TTL_DAYS : Number(expires_in_days);
    if (!Number.isFinite(days) || days <= 0 || days > MAX_API_KEY_TTL_DAYS) {
      return c.json({ detail: `expires_in_days must be between 1 and ${MAX_API_KEY_TTL_DAYS}, or null for no expiry` }, 400);
    }
    expires_at = new Date(Date.now() + days * 86_400_000).toISOString();
  }

  const plaintext = generateApiKey();
  const key = await createApiKey(c.env.AUTH_DB, {
    tenant_id: auth.tenant_id,
    key_hash: await hashApiKey(plaintext),
    label: label.trim(),
    roles: auth.roles,
    created_by_user_id: auth.subject,
    scopes: granted,
    expires_at,
  });

  // The plaintext key is returned exactly once, here, and never again -- only its hash is stored.
  return c.json({
    id: key.id,
    label: key.label,
    roles: key.roles,
    scopes: key.scopes,
    expires_at: key.expires_at,
    created_at: key.created_at,
    key: plaintext,
  });
});

app.get("/api-keys", async (c) => {
  const auth = await requireKeyManager(c);
  if (auth instanceof Response) return auth;
  const keys = await listApiKeys(c.env.AUTH_DB, auth.tenant_id);
  const visible = canManageUsers(auth.roles) ? keys : keys.filter((key) => key.created_by_user_id === auth.subject);
  return c.json(visible.map(({ key_hash: _drop, ...rest }) => rest));
});

app.delete("/api-keys/:id", async (c) => {
  const auth = await requireKeyManager(c);
  if (auth instanceof Response) return auth;
  // Someone else's key answers 404, not 403, so this can't be used to probe which key ids exist.
  const owner = canManageUsers(auth.roles) ? null : auth.subject;
  const revoked = await revokeApiKey(c.env.AUTH_DB, c.req.param("id"), auth.tenant_id, owner);
  return revoked ? c.json({ revoked: true }) : c.json({ detail: "no such API key" }, 404);
});

// Path separators/control characters stripped so a hostile filename in a MIME part can't inject
// extra "/" segments into the R2 key -- R2's namespace is flat (no real directory traversal), but
// this keeps every attachment's key exactly "<email_id>/<sanitized_filename>" as intended rather
// than letting the sender choose the key shape.
function sanitizeAttachmentFilename(name: string | null): string {
  const cleaned = (name ?? "").replace(/[/\\]+/g, "_").replace(/[\x00-\x1f]/g, "").trim();
  return (cleaned || "attachment").slice(0, 200);
}

function attachmentBytes(content: ArrayBuffer | Uint8Array | string): Uint8Array {
  if (typeof content === "string") return new TextEncoder().encode(content);
  return content instanceof Uint8Array ? content : new Uint8Array(content);
}

/**
 * Cloudflare Email Routing invokes this for every message addressed to an @basyrix.com mailbox
 * once a routing rule points the pattern at this Worker (see docs/cloudflare-email-setup.md) --
 * free and unlimited on every plan, unrelated to the paid Email Sending quota used for outbound
 * password-reset mail in src/mailer.ts. Never rejects -- a transient D1/R2/parsing failure here
 * shouldn't bounce real mail, so every step below is independently defensive and the metadata-only
 * insert always happens even if MIME parsing, attachment storage, or forwarding all fail.
 */
async function handleInboundEmail(message: ForwardableEmailMessage, env: Env): Promise<void> {
  let parsed: Awaited<ReturnType<typeof PostalMime.parse>> | null = null;
  try {
    parsed = await PostalMime.parse(message.raw);
  } catch (error) {
    console.error("failed to parse inbound email MIME, falling back to metadata-only:", error instanceof Error ? error.message : error);
  }

  // `message.from` is the envelope sender (often a bounce address); the header From is what the
  // portal shows. postal-mime gives it already decoded; the raw header is the fallback.
  const headerFrom = parseFromHeader(message.headers.get("from"));
  const meta = {
    message_id: message.headers.get("message-id"),
    from_address: message.from,
    header_from_address: addressOf(parsed?.from?.address ?? null) ?? headerFrom.address,
    header_from_name: parsed?.from?.name?.trim() || headerFrom.name,
    to_address: message.to,
    subject: parsed?.subject ?? decodeMimeWords(message.headers.get("subject")),
    raw_size: message.rawSize,
  };

  let record;
  try {
    record = await recordInboundEmail(env.AUTH_DB, {
      ...meta,
      body_text: parsed?.text ?? null,
      body_html: parsed?.html ?? null,
    });
  } catch (error) {
    console.error("failed to record inbound email:", error instanceof Error ? error.message : error);
    record = null;
  }

  if (record) {
    for (const attachment of parsed?.attachments ?? []) {
      try {
        const filename = sanitizeAttachmentFilename(attachment.filename);
        const bytes = attachmentBytes(attachment.content);
        const r2_key = `${record.id}/${filename}`;
        await env.MAIL_ATTACHMENTS.put(r2_key, bytes, { httpMetadata: { contentType: attachment.mimeType } });
        await recordInboundEmailAttachment(env.AUTH_DB, {
          email_id: record.id,
          filename,
          content_type: attachment.mimeType,
          size: bytes.byteLength,
          r2_key,
        });
      } catch (error) {
        // Wrapped per-attachment so one bad attachment doesn't lose the others or the message.
        console.error("failed to store inbound email attachment:", error instanceof Error ? error.message : error);
      }
    }
  }

  if (env.FORWARD_TO_ADDRESS) {
    try {
      await message.forward(env.FORWARD_TO_ADDRESS);
      if (record) await markInboundEmailForwarded(env.AUTH_DB, record.id, new Date().toISOString());
    } catch (error) {
      // Requires FORWARD_TO_ADDRESS to already be a verified Email Routing destination address --
      // expected to fail until that one-time dashboard step is done. Never affects delivery/storage.
      console.error("failed to forward inbound email:", error instanceof Error ? error.message : error);
    }
  }
}

// Named export so tests can keep using Hono's own app.request() test helper -- that only exists
// on the router instance itself, not the plain { fetch, email } object the Workers runtime wants.
export { app };

export default {
  fetch: app.fetch,
  email: handleInboundEmail,
};
