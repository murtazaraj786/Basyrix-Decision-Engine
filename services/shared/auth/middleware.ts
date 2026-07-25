/**
 * Shared authentication entry point for every backend Worker. Tries a session cookie first (human
 * dashboard users), then an X-Api-Key/Bearer header (service-to-service calls), and falls back to
 * a fail-open local-dev identity when neither is presented AND env.AUTH_REQUIRED isn't "true" --
 * the same fail-open-in-dev/fail-closed-when-configured shape secops-api's original auth.ts used,
 * now backed by real sessions/API keys instead of a static BASYRIX_API_KEYS list. An invalid or
 * expired credential is always rejected outright -- the fallback only applies when nothing was
 * presented at all, never to something presented but wrong.
 */
import { verifySession, hashApiKey } from "./crypto";
import { getSession, getApiKeyByHash } from "./store";

export interface AuthContext {
  tenant_id: string;
  roles: string[];
  subject: string;
  correlation_id: string;
  kind: "session" | "api_key" | "dev";
}

export interface AuthEnv {
  AUTH_DB: D1Database;
  JWT_SIGNING_SECRET?: string;
  /** Set to "true" once a real login flow is confirmed working end-to-end -- until then, requests
   * with no credential at all still fall back to the local-dev identity, same as today. */
  AUTH_REQUIRED?: string;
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

  if (cookie && secret) {
    const claims = await verifySession(cookie, secret);
    if (!claims) return c.json({ detail: "session expired or invalid" }, 401);
    const session = await getSession(c.env.AUTH_DB, claims.sid);
    if (!session || session.revoked_at) return c.json({ detail: "session revoked" }, 401);
    return { tenant_id: claims.tenant_id, roles: claims.roles, subject: claims.sub, correlation_id, kind: "session" };
  }

  const apiKey = bearerOrApiKey(c);
  if (apiKey) {
    const hash = await hashApiKey(apiKey);
    const record = await getApiKeyByHash(c.env.AUTH_DB, hash);
    if (!record || record.revoked_at) return c.json({ detail: "unauthorized" }, 401);
    return { tenant_id: record.tenant_id, roles: record.roles, subject: `api-key:${record.label}`, correlation_id, kind: "api_key" };
  }

  if (c.env.AUTH_REQUIRED === "true") {
    return c.json({ detail: "authentication required" }, 401);
  }

  return {
    tenant_id: c.req.header("x-tenant-id") ?? "local-dev",
    roles: ["admin", "analyst"],
    subject: "local-dev",
    correlation_id,
    kind: "dev",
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
