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

export const ALL_SURFACES: readonly Surface[] = ["secops", "council", "automation", "deceng", "atlas", "mail"];

/**
 * A single permission serialised as `"<surface>:<action>"` -- e.g. `"secops:read"`.
 *
 * This string form is the storage format for API-key scopes, and is deliberately the same shape
 * that per-tenant custom roles will persist later: adding new actions beyond read/write is then
 * purely additive, with no migration of already-issued keys. Storing a
 * `Record<Surface, Access>` blob instead would mean re-migrating every key each time the
 * vocabulary grows.
 *
 * **Only concrete grants are ever stored.** `"<surface>:*"` and `"*:*"` are accepted as *input*
 * sugar and expanded at creation time (see expandGrants), so nothing at request time has to reason
 * about wildcard-versus-wildcard overlap.
 */
export type Grant = string;

/** The grants a set of roles confers. `write` implies `read`, so both are emitted. */
export function grantsForRoles(roles: string[]): Grant[] {
  const out = new Set<Grant>();
  for (const role of roles) {
    for (const [surface, access] of Object.entries(MATRIX[role] ?? {})) {
      out.add(`${surface}:read`);
      if (access === "write") out.add(`${surface}:write`);
    }
  }
  return [...out].sort();
}

/**
 * Whether a grant list permits an action. `action` is typed loosely rather than as `Access` so a
 * future vocabulary doesn't require changing this signature: read/write keep their implication
 * relationship, anything else matches exactly.
 */
export function grantAllows(grants: Grant[], surface: Surface, action: string): boolean {
  return grants.some((grant) => {
    const [grantSurface, grantAction] = grant.split(":");
    if (grantSurface !== "*" && grantSurface !== surface) return false;
    if (grantAction === "*") return true;
    if (action === "read") return grantAction === "read" || grantAction === "write";
    return grantAction === action;
  });
}

/** Expands `*` sugar into concrete grants, drops unknown surfaces, and de-duplicates. */
export function expandGrants(requested: string[]): Grant[] {
  const out = new Set<Grant>();
  for (const raw of requested) {
    const [surfaceInput, actionInput] = String(raw).split(":");
    if (!surfaceInput || !actionInput) continue;
    const surfaces = surfaceInput === "*" ? ALL_SURFACES : ALL_SURFACES.filter((s) => s === surfaceInput);
    const actions = actionInput === "*" ? (["read", "write"] as const) : ([actionInput] as const);
    for (const surface of surfaces) {
      for (const action of actions) {
        if (action !== "read" && action !== "write") continue;
        out.add(`${surface}:${action}`);
        // write implies read, so store both -- keeps grantAllows honest without special cases.
        if (action === "write") out.add(`${surface}:read`);
      }
    }
  }
  return [...out].sort();
}

/** The subset of `grants` that `ceiling` also permits. Used to clamp an API key to its owner's
 * *current* roles, so demoting the owner narrows the key rather than leaving it over-privileged. */
export function intersectGrants(grants: Grant[], ceiling: Grant[]): Grant[] {
  return grants.filter((grant) => {
    const [surface, action] = grant.split(":");
    return grantAllows(ceiling, surface as Surface, action);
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
 *
 * Two gates, both of which must pass. `auth.roles` is the identity's own ceiling. `auth.grants`,
 * when present, narrows it further -- it is only set for a scoped API key, and is already clamped
 * to the owning user's current roles by authenticate(). A key therefore can never out-live or
 * out-rank its owner, and a scope is a genuine restriction rather than a label.
 */
export function requireSurfaceAccess(
  c: MinimalContext,
  auth: AuthContext,
  surface: Surface,
  need: Access
): Response | null {
  if (!canAccess(auth.roles, surface, need)) {
    if (auth.kind === "guest") {
      return c.json({ detail: "sign in to access this", surface, required: need }, 401);
    }
    return c.json({ detail: "your account does not have access to this", surface, required: need }, 403);
  }
  if (auth.grants && !grantAllows(auth.grants, surface, need)) {
    // Distinct message on purpose: the account is allowed, this credential isn't -- the fix is a
    // differently-scoped key, not different roles.
    return c.json({ detail: "this API key's scope does not cover this", surface, required: need }, 403);
  }
  return null;
}
