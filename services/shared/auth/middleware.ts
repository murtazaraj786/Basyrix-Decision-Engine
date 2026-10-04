/**
 * Shared authentication entry point for every backend Worker. Tries a session cookie first (human
 * dashboard users), then an X-Api-Key/Bearer header (service-to-service calls), and falls back to
 * an anonymous "guest" identity when neither is presented. An invalid or expired credential is
 * always rejected outright -- the guest fallback only applies when nothing was presented at all,
 * never to something presented but wrong.
 *
 * The guest identity carries the `guest` role, which services/shared/auth/permissions.ts grants
 * read-only access and nothing more. This replaced an earlier fallback that handed out
 * `["admin","analyst"]` to anyone without a credential, gated behind an AUTH_REQUIRED env flag --
 * i.e. it failed *open to admin*, and the flag was the only thing standing in the way. Resolving
 * to a least-privilege identity instead is safe by construction, so the flag is gone: every route
 * now decides via requireSurfaceAccess() rather than a global switch.
 */
import { verifySession, hashApiKey } from "./crypto";
import { getSession, getApiKeyByHash, getUserById, touchApiKey } from "./store";
import { getOAuthTokenByAccessHash, grantsForScope } from "./oauth";
import { grantsForRoles, intersectGrants, type Grant } from "./permissions";

export interface AuthContext {
  tenant_id: string;
  roles: string[];
  subject: string;
  correlation_id: string;
  kind: "session" | "api_key" | "oauth" | "guest";
  /** Set for a scoped API key or an OAuth token, and already clamped to the owner's current roles.
   * When present it narrows `roles` further -- see requireSurfaceAccess in permissions.ts. Absent
   * for sessions and guests, which are bounded by their roles alone. */
  grants?: Grant[];
  /** OAuth tokens only: the resource (audience) the token was issued for, and the client it was
   * issued to. A resource server must check `audience` is itself before trusting the token. */
  audience?: string;
  client_id?: string;
}

export interface AuthEnv {
  AUTH_DB: D1Database;
  JWT_SIGNING_SECRET?: string;
}

/**
 * Structural subset of Hono's Context -- deliberately not `import type { Context } from "hono"`.
 * services/shared has no node_modules/package.json of its own (this repo doesn't use npm
 * workspaces; every service installs independently), so importing from a package only installed
 * in the *consuming* service's node_modules would resolve differently depending on which service
 * bundles this file. Every real Hono Context already satisfies this shape, so it's a drop-in.
 */
export interface MinimalContext<E = AuthEnv> {
  req: { header(name: string): string | undefined };
  env: E;
  json(data: unknown, status?: number): Response;
}

function sessionCookie(c: MinimalContext): string | null {
  const header = c.req.header("cookie");
  if (!header) return null;
  const match = header
    .split(";")
    .map((p) => p.trim())
    .find((p) => p.startsWith("session="));
  return match ? decodeURIComponent(match.slice("session=".length)) : null;
}

function bearerOrApiKey(c: MinimalContext): string | null {
  const explicit = c.req.header("x-api-key");
  if (explicit) return explicit;
  const authorization = c.req.header("authorization");
  if (!authorization?.toLowerCase().startsWith("bearer ")) return null;
  return authorization.slice("bearer ".length).trim();
}

export async function authenticate<E extends AuthEnv = AuthEnv>(c: MinimalContext<E>): Promise<AuthContext | Response> {
  const correlation_id = c.req.header("x-correlation-id") ?? crypto.randomUUID();
  const secret = c.env.JWT_SIGNING_SECRET;
  const cookie = sessionCookie(c);

  // A presented session cookie on a Worker with no signing secret is a *server* misconfiguration,
  // not an anonymous visitor. This used to fall straight through to the guest identity, which meant
  // a service missing JWT_SIGNING_SECRET silently treated every logged-in user as anonymous --
  // invisible for as long as `guest` still had read access, and then a total outage the moment it
  // didn't. secops-portal, council-api and automations-api all shipped in exactly that state. Fail
  // loudly instead: 500 names the real problem rather than presenting it as "please sign in", which
  // sends people to re-authenticate against something that can never accept their session.
  if (cookie && !secret) {
    return c.json({ detail: "server is not configured for auth (missing JWT_SIGNING_SECRET)" }, 500);
  }

  if (cookie && secret) {
    const claims = await verifySession(cookie, secret);
    if (!claims) return c.json({ detail: "session expired or invalid" }, 401);
    const session = await getSession(c.env.AUTH_DB, claims.sid);
    if (!session || session.revoked_at) return c.json({ detail: "session revoked" }, 401);
    // The JWT's own `exp` is checked in verifySession, and both are set from the same TTL, so in
    // practice they agree. Checking the stored row too means the database is authoritative: if a
    // signing secret ever leaked, a forged long-lived token still can't outlive its session row.
    if (Date.parse(session.expires_at) <= Date.now()) return c.json({ detail: "session expired" }, 401);

    // Sessions are revocable, but user access can also change after login. Re-check the user row
    // every time so pending/disabled accounts and role changes take effect immediately.
    const user = await getUserById(c.env.AUTH_DB, claims.sub);
    if (!user) return c.json({ detail: "session user no longer exists" }, 401);
    if (user.status !== "active") {
      return c.json({ detail: user.status === "pending" ? "account pending admin approval" : "account disabled" }, 403);
    }

    return { tenant_id: user.tenant_id, roles: user.roles, subject: user.id, correlation_id, kind: "session" };
  }

  const apiKey = bearerOrApiKey(c);

  // OAuth access tokens (services/shared/auth/oauth.ts) share the Bearer header with API keys and
  // are told apart by prefix. Bounded three ways: the token's own expiry and revocation, the user's
  // *current* status and roles (re-read every request, like sessions), and the token's scope --
  // a Shield plugin token reaches the spyshield surface and nothing else.
  if (apiKey?.startsWith("bxo_")) {
    const token = await getOAuthTokenByAccessHash(c.env.AUTH_DB, await hashApiKey(apiKey));
    if (!token || token.revoked_at || Date.parse(token.access_expires_at) <= Date.now()) {
      return c.json({ detail: "access token invalid or expired" }, 401);
    }
    const user = await getUserById(c.env.AUTH_DB, token.user_id);
    if (!user || user.status !== "active") return c.json({ detail: "access token invalid or expired" }, 401);
    const grants = intersectGrants(grantsForScope(token.scope), grantsForRoles(user.roles));
    if (grants.length === 0) return c.json({ detail: "access token invalid or expired" }, 401);
    return {
      tenant_id: user.tenant_id,
      roles: user.roles,
      grants,
      subject: user.id,
      correlation_id,
      kind: "oauth",
      audience: token.resource,
      client_id: token.client_id,
    };
  }

  if (apiKey) {
    const hash = await hashApiKey(apiKey);
    const record = await getApiKeyByHash(c.env.AUTH_DB, hash);
    if (!record || record.revoked_at) return c.json({ detail: "unauthorized" }, 401);
    if (record.expires_at && Date.parse(record.expires_at) <= Date.now()) {
      return c.json({ detail: "api key expired" }, 401);
    }

    // A key must never out-rank or out-live the person who minted it. The session branch above
    // re-reads the user every request so role/status changes land immediately; before this, the
    // api_key branch did not, so a demoted or disabled user's keys kept full access forever unless
    // explicitly revoked. Keys predating ownership tracking have no created_by_user_id and fall
    // back to their stored roles -- there are none in production, but the path stays defined.
    let roles = record.roles;
    let grants = record.scopes ?? undefined;
    if (record.created_by_user_id) {
      const owner = await getUserById(c.env.AUTH_DB, record.created_by_user_id);
      if (!owner || owner.status !== "active") return c.json({ detail: "unauthorized" }, 401);
      roles = owner.roles;
      // Clamp to the owner's *current* grants: demoting them narrows the key instead of leaving
      // it over-privileged, and a key with nothing left is no longer a usable credential.
      const ceiling = grantsForRoles(owner.roles);
      grants = intersectGrants(grants ?? grantsForRoles(record.roles), ceiling);
      if (grants.length === 0) return c.json({ detail: "unauthorized" }, 401);
    }

    // Deliberately not awaited into the result: a write failure here must not reject a valid key.
    await touchApiKey(c.env.AUTH_DB, record.id).catch(() => {});

    return { tenant_id: record.tenant_id, roles, grants, subject: `api-key:${record.label}`, correlation_id, kind: "api_key" };
  }

  // No credential presented at all. Note this deliberately ignores any x-tenant-id header -- an
  // anonymous caller must not be able to name the tenant they're read-scoped to.
  return {
    tenant_id: "guest",
    roles: ["guest"],
    subject: "guest",
    correlation_id,
    kind: "guest",
  };
}

export function requireRole(c: MinimalContext, auth: AuthContext, allowed: string[]): Response | null {
  if (allowed.some((role) => auth.roles.includes(role))) return null;
  return c.json({ detail: "forbidden" }, 403);
}

export function tenantFromRecord(value: unknown): string | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  const tenant = record.tenant_id ?? record.customer_id;
  return typeof tenant === "string" && tenant.length > 0 ? tenant : null;
}

export function enforceTenant(c: MinimalContext, auth: AuthContext, value: unknown): Response | null {
  const tenant = tenantFromRecord(value);
  if (!tenant) return null;
  if (tenant === auth.tenant_id) return null;
  return c.json({ detail: "request tenant does not match authenticated tenant" }, 403);
}
