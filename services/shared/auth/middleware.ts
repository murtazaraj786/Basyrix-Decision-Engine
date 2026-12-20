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
import { tokenKeyConfigured, tokenKeys, type TokenKeyEnvironment } from "./token-keys";
import { verifySessionCookie } from "./session-token";
import { hashApiKey } from "./crypto";
import { getSession, getApiKeyByHash, getUserById, touchApiKey } from "./store";
import { grantsForRoles, intersectGrants, type Grant } from "./permissions";

export interface AuthContext {
  tenant_id: string;
  roles: string[];
  subject: string;
  correlation_id: string;
  kind: "session" | "api_key" | "guest";
  /** Set only for a scoped API key, and already clamped to the owner's current roles. When
   * present it narrows `roles` further -- see requireSurfaceAccess in permissions.ts. Absent for
   * sessions and guests, which are bounded by their roles alone. */
  grants?: Grant[];
}

export interface AuthEnv extends TokenKeyEnvironment {
  AUTH_DB: D1Database;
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
  if (!match) return null;
  try { return decodeURIComponent(match.slice("session=".length)); }
  catch { return ""; } // Presented but malformed: reject, never resolve to guest.
}

function bearerOrApiKey(c: MinimalContext): string | null {
  const explicit = c.req.header("x-api-key");
  if (explicit !== undefined) return explicit;
  const authorization = c.req.header("authorization");
  if (authorization === undefined) return null;
  const match = /^bearer\s+(.+)$/i.exec(authorization);
  return match ? match[1].trim() : "";
}

export async function authenticate<E extends AuthEnv = AuthEnv>(c: MinimalContext<E>): Promise<AuthContext | Response> {
  const correlation_id = c.req.header("x-correlation-id") ?? crypto.randomUUID();
  const configured = tokenKeyConfigured(c.env);
  const cookie = sessionCookie(c);

  // A presented session cookie on a Worker with no signing secret is a *server* misconfiguration,
  // not an anonymous visitor. This used to fall straight through to the guest identity, which meant
  // a service missing JWT_SIGNING_SECRET silently treated every logged-in user as anonymous --
  // invisible for as long as `guest` still had read access, and then a total outage the moment it
  // didn't. secops-portal, council-api and automations-api all shipped in exactly that state. Fail
  // loudly instead: 500 names the real problem rather than presenting it as "please sign in", which
  // sends people to re-authenticate against something that can never accept their session.
  if (cookie !== null && !configured) {
    return c.json({ detail: "server is not configured for auth (missing JWT_SIGNING_SECRET or ML-DSA keys)" }, 500);
  }

  if (cookie !== null && configured) {
    // Primary key first; during a rotation the overlap key too. A fault on the overlap key is a
    // failed match, never an error.
    const [primaryKey, ...overlap] = tokenKeys(c.env);
    let claims = await verifySessionCookie(c.env.AUTH_DB, cookie, primaryKey);
    for (const key of overlap) { if (claims) break; claims = await verifySessionCookie(c.env.AUTH_DB, cookie, key).catch(() => null); }
    if (!claims) return c.json({ detail: "session expired or invalid" }, 401);
    // The session row and the user row are independent reads, so they go to D1 together: one round
    // trip on every authenticated request instead of two. Both are still checked, in the same order.
    const [session, user] = await Promise.all([getSession(c.env.AUTH_DB, claims.sid), getUserById(c.env.AUTH_DB, claims.sub)]);
    if (!session || session.revoked_at) return c.json({ detail: "session revoked" }, 401);
    if (session.user_id !== claims.sub || session.tenant_id !== claims.tenant_id ||
      (user && user.tenant_id !== session.tenant_id)) return c.json({ detail: "session identity mismatch" }, 401);
    // The JWT's own `exp` is checked in verifySession, and both are set from the same TTL, so in
    // practice they agree. Checking the stored row too means the database is authoritative: if a
    // signing secret ever leaked, a forged long-lived token still can't outlive its session row.
    const sessionExpiry = Date.parse(session.expires_at);
    if (!Number.isFinite(sessionExpiry) || sessionExpiry <= Date.now()) return c.json({ detail: "session expired" }, 401);

    // Sessions are revocable, but user access can also change after login. Re-check the user row
    // every time so pending/disabled accounts and role changes take effect immediately.
    if (!user) return c.json({ detail: "session user no longer exists" }, 401);
    if (user.status === "disabled") return c.json({ detail: "account disabled" }, 403);
    // A pending (not yet approved) account signs in, but only ever as the `pending` role: Shield's
    // basic plan and read-only Atlas, nothing else (see MATRIX in permissions.ts). Clamped here,
    // whatever the roles column says, so a stray role on an unapproved row can never widen access.
    if (user.status === "pending") {
      return { tenant_id: user.tenant_id, roles: ["pending"], subject: user.id, correlation_id, kind: "session" };
    }

    return { tenant_id: user.tenant_id, roles: user.roles, subject: user.id, correlation_id, kind: "session" };
  }

  const apiKey = bearerOrApiKey(c);
  if (apiKey !== null) {
    if (!apiKey) return c.json({ detail: "unauthorized" }, 401);
    const hash = await hashApiKey(apiKey);
    const record = await getApiKeyByHash(c.env.AUTH_DB, hash);
    if (!record || record.revoked_at) return c.json({ detail: "unauthorized" }, 401);
    if (record.expires_at !== null && (!Number.isFinite(Date.parse(record.expires_at)) || Date.parse(record.expires_at) <= Date.now())) {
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
      if (!owner || owner.status !== "active" || owner.tenant_id !== record.tenant_id) return c.json({ detail: "unauthorized" }, 401);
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
