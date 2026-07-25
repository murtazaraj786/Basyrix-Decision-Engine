import { Hono } from "hono";
import {
  hashPassword,
  verifyPassword,
  signSession,
  verifySession,
  generateApiKey,
  hashApiKey,
  createTenant,
  createUser,
  countUsers,
  getUserByEmail,
  isAssignableRole,
  createSession,
  revokeSession,
  createApiKey,
  listApiKeys,
  revokeApiKey,
  authenticate,
  AuthStoreError,
  verifyAccessJwt,
} from "../../shared/auth";
import type { Env } from "./env";

// Frontend Workers forward requests under /auth/* to this service's binding without stripping
// the prefix (see frontends/shared/frontend.js -- apiRoutes hands the raw Request straight to
// service.fetch()), so this app has to answer at /auth/* itself rather than at its own root.
const app = new Hono<{ Bindings: Env }>().basePath("/auth");

const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days
const COOKIE_DOMAIN = ".basyrix.com";

function setSessionCookie(value: string, maxAgeSeconds: number): string {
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

app.get("/health", (c) => c.json({ service: "auth-api", status: "ok" }));

// Every signup creates a brand-new tenant with this user as its first admin -- there's no invite
// flow yet (adding a second user to an existing tenant is future work), so "sign up" and "create
// a workspace" are the same action for now, same as most SaaS onboarding.
app.post("/signup", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { email, password, tenant_name, role } = body as {
    email?: unknown;
    password?: unknown;
    tenant_name?: unknown;
    role?: unknown;
  };

  if (!isValidEmail(email)) return c.json({ detail: "a valid email is required" }, 400);
  if (!isValidPassword(password)) return c.json({ detail: `password must be between 8 and ${MAX_PASSWORD_LENGTH} characters` }, 400);
  if (typeof tenant_name === "string" && tenant_name.length > MAX_NAME_LENGTH) return c.json({ detail: "tenant_name is too long" }, 400);
  // isAssignableRole rejects "admin" by construction -- self-service admin signup would let anyone
  // grant themselves cross-tenant access to every other customer's data.
  if (role !== undefined && !isAssignableRole(role)) return c.json({ detail: "unknown role" }, 400);

  if (!c.env.JWT_SIGNING_SECRET) return c.json({ detail: "server is not configured for auth (missing JWT_SIGNING_SECRET)" }, 500);

  // Bootstrap: the very first account on a fresh deployment becomes the platform admin, so the
  // operator can get in without a manual D1 edit. Promoting anyone else to admin later still
  // requires a direct database update -- there's no invite/promote flow yet.
  const isFirstUser = (await countUsers(c.env.AUTH_DB)) === 0;
  const roles = isFirstUser ? ["admin"] : [isAssignableRole(role) ? role : "demo"];

  const tenant = await createTenant(c.env.AUTH_DB, typeof tenant_name === "string" && tenant_name.trim() ? tenant_name.trim() : `${email}'s workspace`);

  let user;
  try {
    user = await createUser(c.env.AUTH_DB, {
      tenant_id: tenant.id,
      email,
      password_hash: await hashPassword(password),
      roles,
    });
  } catch (error) {
    if (error instanceof AuthStoreError) return c.json({ detail: error.message }, 409);
    throw error;
  }

  const session = await createSession(c.env.AUTH_DB, { user_id: user.id, tenant_id: tenant.id, roles: user.roles, ttlSeconds: SESSION_TTL_SECONDS });
  const token = await signSession(
    { sub: user.id, tenant_id: tenant.id, roles: user.roles, sid: session.id, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS },
    c.env.JWT_SIGNING_SECRET
  );

  c.header("Set-Cookie", setSessionCookie(token, SESSION_TTL_SECONDS));
  return c.json({ user: { id: user.id, email: user.email, tenant_id: tenant.id, roles: user.roles }, tenant });
});

app.post("/login", async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const { email, password } = body as { email?: unknown; password?: unknown };
  if (!isValidEmail(email) || typeof password !== "string" || password.length > MAX_PASSWORD_LENGTH) {
    return c.json({ detail: "email and password are required" }, 400);
  }
  if (!c.env.JWT_SIGNING_SECRET) return c.json({ detail: "server is not configured for auth (missing JWT_SIGNING_SECRET)" }, 500);

  const user = await getUserByEmail(c.env.AUTH_DB, email);
  // Deliberately identical response whether the email doesn't exist or the password is wrong --
  // distinguishing the two lets an attacker enumerate registered emails.
  if (!user || !(await verifyPassword(password, user.password_hash))) {
    return c.json({ detail: "invalid email or password" }, 401);
  }

  const session = await createSession(c.env.AUTH_DB, { user_id: user.id, tenant_id: user.tenant_id, roles: user.roles, ttlSeconds: SESSION_TTL_SECONDS });
  const token = await signSession(
    { sub: user.id, tenant_id: user.tenant_id, roles: user.roles, sid: session.id, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS },
    c.env.JWT_SIGNING_SECRET
  );

  c.header("Set-Cookie", setSessionCookie(token, SESSION_TTL_SECONDS));
  return c.json({ user: { id: user.id, email: user.email, tenant_id: user.tenant_id, roles: user.roles } });
});

// Sentinel password_hash for Access-provisioned accounts: doesn't match verifyPassword()'s
// "pbkdf2:<iterations>:<salt>:<hash>" format, so it can never verify true -- these accounts can
// only ever authenticate via Cloudflare Access, never a password, since one was never set.
const ACCESS_ONLY_PASSWORD_HASH = "access-only:no-password-set";

// Meant to sit behind a Cloudflare Access application (One-Time-PIN policy, admin email only --
// see the Access setup docs) so this route only ever gets hit once Access has already verified
// the caller's email. Re-verifies the Cf-Access-Jwt-Assertion header itself rather than trusting
// it blindly, then looks up (or bootstraps, first time) the matching user and issues a normal app
// session -- same session/cookie machinery as password login, just a different way of proving who
// you are. No password is ever set or needed for an Access-provisioned account.
app.get("/access-login", async (c) => {
  const token = c.req.header("cf-access-jwt-assertion");
  if (!token) return c.json({ detail: "no Cloudflare Access identity presented" }, 401);

  const teamDomain = c.env.ACCESS_TEAM_DOMAIN;
  const aud = c.env.ACCESS_AUD;
  if (!teamDomain || !aud) {
    return c.json({ detail: "server is not configured for Cloudflare Access (missing ACCESS_TEAM_DOMAIN/ACCESS_AUD)" }, 500);
  }
  if (!c.env.JWT_SIGNING_SECRET) return c.json({ detail: "server is not configured for auth (missing JWT_SIGNING_SECRET)" }, 500);

  const identity = await verifyAccessJwt(token, teamDomain, aud);
  if (!identity) return c.json({ detail: "invalid Cloudflare Access identity" }, 401);

  let user = await getUserByEmail(c.env.AUTH_DB, identity.email);
  if (!user) {
    const tenant = await createTenant(c.env.AUTH_DB, `${identity.email}'s workspace`);
    user = await createUser(c.env.AUTH_DB, {
      tenant_id: tenant.id,
      email: identity.email,
      password_hash: ACCESS_ONLY_PASSWORD_HASH,
      roles: ["admin"],
    });
  }

  const session = await createSession(c.env.AUTH_DB, {
    user_id: user.id,
    tenant_id: user.tenant_id,
    roles: user.roles,
    ttlSeconds: SESSION_TTL_SECONDS,
  });
  const sessionToken = await signSession(
    { sub: user.id, tenant_id: user.tenant_id, roles: user.roles, sid: session.id, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS },
    c.env.JWT_SIGNING_SECRET
  );
  c.header("Set-Cookie", setSessionCookie(sessionToken, SESSION_TTL_SECONDS));

  // Only ever redirect to a path on the same site -- a leading "/" but not "//" (which browsers
  // treat as protocol-relative, i.e. an open redirect to any host).
  const requested = c.req.query("redirect");
  const target = requested && requested.startsWith("/") && !requested.startsWith("//") ? requested : "/";
  return c.redirect(target, 302);
});

app.post("/logout", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind === "session") {
    // authenticate() already verified the session and confirmed it's not revoked; re-derive the
    // session id the same way rather than threading it through AuthContext, which every other
    // caller of authenticate() has no use for.
    const cookie = c.req.header("cookie") ?? "";
    const match = cookie.split(";").map((p) => p.trim()).find((p) => p.startsWith("session="));
    if (match && c.env.JWT_SIGNING_SECRET) {
      const claims = await verifySession(decodeURIComponent(match.slice("session=".length)), c.env.JWT_SIGNING_SECRET);
      if (claims) await revokeSession(c.env.AUTH_DB, claims.sid);
    }
  }
  c.header("Set-Cookie", setSessionCookie("", 0));
  return c.json({ logged_out: true });
});

app.get("/me", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  return c.json(auth);
});

app.post("/api-keys", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to manage API keys" }, 403);

  const body = await c.req.json().catch(() => ({}));
  const { label } = body as { label?: unknown };
  if (typeof label !== "string" || !label.trim() || label.length > MAX_NAME_LENGTH) return c.json({ detail: "label is required" }, 400);

  const plaintext = generateApiKey();
  const key = await createApiKey(c.env.AUTH_DB, {
    tenant_id: auth.tenant_id,
    key_hash: await hashApiKey(plaintext),
    label: label.trim(),
    roles: auth.roles,
  });

  // The plaintext key is returned exactly once, here, and never again -- only its hash is stored.
  return c.json({ id: key.id, label: key.label, roles: key.roles, created_at: key.created_at, key: plaintext });
});

app.get("/api-keys", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to manage API keys" }, 403);
  const keys = await listApiKeys(c.env.AUTH_DB, auth.tenant_id);
  return c.json(keys.map(({ key_hash: _drop, ...rest }) => rest));
});

app.delete("/api-keys/:id", async (c) => {
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  if (auth.kind !== "session") return c.json({ detail: "sign in to manage API keys" }, 403);
  const revoked = await revokeApiKey(c.env.AUTH_DB, c.req.param("id"), auth.tenant_id);
  return revoked ? c.json({ revoked: true }) : c.json({ detail: "no such API key" }, 404);
});

export default app;
