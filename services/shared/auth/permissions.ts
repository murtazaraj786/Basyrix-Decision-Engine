/**
 * The role -> surface access matrix: the single source of truth for what each kind of user is
 * allowed to do, on which product. Authentication (services/shared/auth/middleware.ts) answers
 * "who is this?"; this module answers "are they allowed?".
 *
 * Enforced in each backend handler, never only in the UI -- a hidden button is not access control.
 */
import type { AuthContext, MinimalContext } from "./middleware";

/** The six product surfaces. Each backend service maps to exactly one. */
export type Surface = "secops" | "council" | "automation" | "deceng" | "atlas" | "mail";

/** "write" implies "read"; a surface absent from a role's entry means no access at all. */
export type Access = "read" | "write";

/**
 * Absent key = no access (403), not "read". `atlas` deliberately has no `council` entry: that role
 * must not reach Council at all, which is different from reading it. `mail` (the admin webmail
 * tool) follows the same convention: only `admin` gets an entry for it -- every other role,
 * including `customer`, has no `mail` key at all, since inbound mail to @basyrix.com addresses is
 * platform-operator territory, not a per-tenant surface.
 *
 * `guest` is the unauthenticated fallback identity (services/shared/auth/middleware.ts), and it is
 * deliberately limited to `atlas` and nothing else. It used to hold `read` on secops/council/
 * automation/deceng too, which -- because every backend Worker is published on its own
 * *.workers.dev hostname with no route restriction -- meant the public internet could read
 * non-tenant-scoped config: LLM system prompts and model config via secops-api's GET /reasoners,
 * plus seeded policy and workflow definitions. Customer data was never exposed (a guest resolves
 * to tenant_id "guest", so every tenant-scoped query returns nothing), but prompts and policies
 * are not things to hand out anonymously. `atlas` stays readable on purpose: atlas.basyrix.com is
 * the public ATT&CK/D3FEND reference site and is meant to be reachable without an account.
 */
const MATRIX: Record<string, Partial<Record<Surface, Access>>> = {
  admin: { secops: "write", council: "write", automation: "write", deceng: "write", atlas: "write", mail: "write" },
  customer: { secops: "write", council: "write", automation: "write", deceng: "write", atlas: "write" },
  demo: { secops: "read", council: "read", automation: "read", deceng: "read", atlas: "read" },
  atlas: { secops: "read", automation: "read", deceng: "read", atlas: "write" },
  soc: { atlas: "write" },
  guest: { atlas: "read" },
};

/** Only this role sees across tenant boundaries -- it's the Basyrix platform-operator role. */
const CROSS_TENANT_ROLES = ["admin"];

export const ASSIGNABLE_ROLES = ["customer", "demo", "atlas", "soc"] as const;
export type AssignableRole = (typeof ASSIGNABLE_ROLES)[number];

/** Rejects "admin" -- that role is only ever granted by the first-user bootstrap or a direct D1 edit. */
export function isAssignableRole(value: unknown): value is AssignableRole {
  return typeof value === "string" && (ASSIGNABLE_ROLES as readonly string[]).includes(value);
}

export function canAccess(roles: string[], surface: Surface, need: Access): boolean {
  return roles.some((role) => {
    const granted = MATRIX[role]?.[surface];
    if (!granted) return false;
    return need === "read" ? true : granted === "write";
  });
}

/** True when the caller may read across every tenant rather than just their own. */
export function isCrossTenant(roles: string[]): boolean {
  return roles.some((role) => CROSS_TENANT_ROLES.includes(role));
}

/**
 * The tenant a query should be restricted to, or null meaning "every tenant" (platform operators
 * only). Store functions take this directly so the scoping decision is made once, here, rather
 * than re-derived at each call site where it could be forgotten.
 */
export function tenantFilter(auth: AuthContext): string | null {
  return isCrossTenant(auth.roles) ? null : auth.tenant_id;
}

/**
 * 401 vs 403 is deliberate: an anonymous caller might succeed after signing in, so tell them to;
 * an authenticated caller whose role simply lacks the permission never will, so don't imply it.
 */
export function requireSurfaceAccess(
  c: MinimalContext,
  auth: AuthContext,
  surface: Surface,
  need: Access
): Response | null {
  if (canAccess(auth.roles, surface, need)) return null;
  if (auth.kind === "guest") {
    return c.json({ detail: "sign in to access this", surface, required: need }, 401);
  }
  return c.json({ detail: "your account does not have access to this", surface, required: need }, 403);
}
