import type { Context } from "hono";
import type { Env } from "./env";

export interface AuthContext {
  tenant_id: string;
  roles: string[];
  subject: string;
  correlation_id: string;
}

interface AuthRecord {
  key: string;
  tenant_id: string;
  roles: string[];
  subject: string;
}

function parseAuthRecords(raw: string | undefined): AuthRecord[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((entry) => {
      const [key, tenantId, rolesRaw = "analyst", subject = "api-key"] = entry.split(":");
      return {
        key,
        tenant_id: tenantId,
        roles: rolesRaw.split("|").map((role) => role.trim()).filter(Boolean),
        subject,
      };
    })
    .filter((record) => Boolean(record.key && record.tenant_id));
}

function bearerOrApiKey(c: Context<{ Bindings: Env }>): string | null {
  const explicit = c.req.header("x-api-key");
  if (explicit) return explicit;
  const authorization = c.req.header("authorization");
  if (!authorization?.toLowerCase().startsWith("bearer ")) return null;
  return authorization.slice("bearer ".length).trim();
}

/**
 * MVP boundary auth for the SecOps API. When BASYRIX_API_KEYS is configured, every protected
 * request must present a known key and is bound to exactly one tenant. Format:
 *   key:tenant-id:role|role:subject,key2:tenant-b:analyst
 *
 * This is intentionally small and deterministic until Entra ID JWT validation lands. It is still
 * fail-closed for configured deployments and prevents cross-tenant trigger/audit context leakage.
 */
export function authenticate(c: Context<{ Bindings: Env }>): AuthContext | Response {
  const records = parseAuthRecords(c.env.BASYRIX_API_KEYS);
  const correlation_id = c.req.header("x-correlation-id") ?? crypto.randomUUID();

  if (records.length === 0) {
    return {
      tenant_id: c.req.header("x-tenant-id") ?? "local-dev",
      roles: ["admin", "analyst"],
      subject: "local-dev",
      correlation_id,
    };
  }

  const provided = bearerOrApiKey(c);
  const match = provided ? records.find((record) => record.key === provided) : undefined;
  if (!match) {
    return c.json({ detail: "unauthorized" }, 401);
  }

  const requestedTenant = c.req.header("x-tenant-id");
  if (requestedTenant && requestedTenant !== match.tenant_id) {
    return c.json({ detail: "x-tenant-id does not match authenticated tenant" }, 403);
  }

  return { tenant_id: match.tenant_id, roles: match.roles, subject: match.subject, correlation_id };
}

export function requireRole(c: Context<{ Bindings: Env }>, auth: AuthContext, allowed: string[]): Response | null {
  if (allowed.some((role) => auth.roles.includes(role))) return null;
  return c.json({ detail: "forbidden" }, 403);
}

export function tenantFromRecord(value: unknown): string | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  const tenant = record.tenant_id ?? record.customer_id;
  return typeof tenant === "string" && tenant.length > 0 ? tenant : null;
}

export function enforceTenant(c: Context<{ Bindings: Env }>, auth: AuthContext, value: unknown): Response | null {
  const tenant = tenantFromRecord(value);
  if (!tenant) return null;
  if (tenant === auth.tenant_id) return null;
  return c.json({ detail: "request tenant does not match authenticated tenant" }, 403);
}
