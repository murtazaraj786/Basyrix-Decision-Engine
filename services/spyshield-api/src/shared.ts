/**
 * Pieces both Basyrix Shield Workers use: the consumer API (index.ts) and the business API
 * (services/spyshield-business-api). Keeping them here means the two cannot drift on how a scan is
 * scoped, shown or authorised.
 */
import type { MiddlewareHandler } from "hono";
import { authenticate, requireSurfaceAccess, type AuthContext } from "../../shared/auth";
import { applyPlan, planFor } from "./entitlements";
import type { Env } from "./env";
import type { ScanRecord, Scope } from "./store";
import type { Plan } from "./types";

export type Vars = { auth: AuthContext; plan: Plan };
export const MAX_BODY_BYTES = 4 * 1024 * 1024;
export const SCANS_PER_HOUR = 30;

export const isAdmin = (auth: AuthContext) => auth.roles.includes("admin");

/** Consumers see their own scans; an enterprise sees its fleet. Platform admins are scoped to
 * their own tenant here too -- the operator's cross-tenant window is God's Eye, which is
 * aggregate-only. Browsing individual members of the public's scan results is not a feature. */
export function scopeFor(auth: AuthContext, plan: Plan): Scope {
  return plan === "enterprise" ? { tenant_id: auth.tenant_id, subject: null } : { tenant_id: auth.tenant_id, subject: auth.subject };
}

export function view(scan: ScanRecord, plan: Plan) {
  return {
    id: scan.id,
    created_at: scan.created_at,
    platform: scan.platform,
    source: scan.source,
    device: scan.device,
    retro_at: scan.retro_at,
    ...applyPlan(scan.result, plan),
  };
}

export function country(c: { req: { raw: Request } }): string | null {
  const cf = (c.req.raw as Request & { cf?: { country?: string } }).cf;
  return typeof cf?.country === "string" ? cf.country : null;
}


/** Everything except the public routes needs an account with the spyshield surface. */
export const accountAuth: MiddlewareHandler<{ Bindings: Env; Variables: Vars }> = async (c, next) => {
  if (c.req.method === "OPTIONS") return next();
  const auth = await authenticate(c);
  if (auth instanceof Response) return auth;
  const denied = requireSurfaceAccess(c, auth, "spyshield", c.req.method === "GET" ? "read" : "write");
  if (denied) return denied;
  c.set("auth", auth);
  c.set("plan", planFor(auth.roles));
  await next();
};
export { Hono } from "hono";
