/**
 * The role -> surface access matrix: the single source of truth for what each kind of user is
 * allowed to do, on which product. Authentication (services/shared/auth/middleware.ts) answers
 * "who is this?"; this module answers "are they allowed?".
 *
 * Enforced in each backend handler, never only in the UI -- a hidden button is not access control.
 */
import type { AuthContext, MinimalContext } from "./middleware";

/** The nine product surfaces. Each backend service maps to exactly one. */
export type Surface = "secops" | "council" | "automation" | "deceng" | "atlas" | "mail" | "spyshield" | "operate" | "code";

/**
 * The coarse level a MATRIX entry stores, and what almost every route asks for. `write` implies
 * every other action on that surface; a surface absent from a role's entry means no access at all.
 */
export type Access = "read" | "write";

/**
 * The finer vocabulary a *grant* can name. Deliberately small and derived from operations that
 * already exist and cost something materially different -- not invented verbs:
 *
 * - `execute` runs a workflow or automation (secops `POST /runs`, automations
 *   `POST /automations/:id/runs`). Running someone's workflow is not the same authority as editing
 *   it, and a CI bot usually wants exactly one of the two.
 * - `deliberate` spends model tokens on a Council deliberation (`POST /council/deliberate`), which
 *   is the only permission here that maps to real per-call money.
 * - `approve` signs off a Basyrix Operate decision (a budget version, a change request, an
 *   operations case). Approving is a separate authority from preparing the work: a finance
 *   controller can approve budgets without being able to load ledgers, and operate-api also
 *   refuses an approval from the person who raised or evaluated the item. On `code` it is the step
 *   that turns a reviewed draft into a commit and a pull request on the customer's GitHub.
 *
 * Roles still store `read`/`write` -- `write` expands to every action for that surface -- so adding
 * to this list never edits the MATRIX and never changes the ~40 existing call sites. The
 * granularity is expressible where it matters: an API key can hold `secops:execute` without
 * `secops:write`.
 */
export type Action = Access | "execute" | "deliberate" | "approve";

const SURFACE_ACTIONS: Record<Surface, readonly Action[]> = {
  secops: ["read", "write", "execute"],
  council: ["read", "write", "deliberate"],
  automation: ["read", "write", "execute"],
  deceng: ["read", "write"],
  atlas: ["read", "write"],
  mail: ["read", "write"],
  spyshield: ["read", "write"],
  operate: ["read", "write", "approve", "execute"],
  code: ["read", "write", "approve"],
};

/**
 * Absent key = no access (403), not "read". `atlas` deliberately has no `council` entry: that role
 * must not reach Council at all, which is different from reading it. `mail` (the admin webmail
 * tool) follows the same convention: only `admin` gets an entry for it -- every other role,
 * including `customer`, has no `mail` key at all, since inbound mail to @basyrix.com addresses is
 * platform-operator territory, not a per-tenant surface.
 *
 * `mail` is the one role here that exists to be *combined* with another rather than held alone:
 * it carries the mail surface and nothing else, so an admin approves someone for mail by adding it
 * to the roles they already have. Mail is deliberately not reachable by signing up.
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
  admin: { secops: "write", council: "write", automation: "write", deceng: "write", atlas: "write", mail: "write", spyshield: "write", operate: "write", code: "write" },
  // Same product access as `customer`, plus the ability to manage users *inside its own tenant*
  // (see requireUserManager in auth-api). That extra authority is not expressible here -- this
  // matrix covers product surfaces, not the identity API -- which is exactly why tenant_admin is
  // absent from CROSS_TENANT_ROLES below: its reach has to stop at its own tenant. No `mail`
  // entry, deliberately: inbound @basyrix.com mail is platform-operator territory, not per-tenant.
  tenant_admin: { secops: "write", council: "write", automation: "write", deceng: "write", atlas: "write", spyshield: "write", operate: "write", code: "write" },
  // Granted per person by an admin through PATCH /users/:id, never by self-service signup (it is
  // absent from ASSIGNABLE_ROLES below for exactly that reason). Roles are a list and
  // grantsForRoles() unions across them, so ["customer", "mail"] is a customer who has also been
  // approved for mail -- which is what per-person mail approval means without inventing a second
  // mechanism beside the role system. A user holding only ["mail"] reaches the mail surface and
  // nothing else, which is the right shape for a mailbox operator who is not a product user.
  mail: { mail: "write" },
  // LEGACY. The original all-access customer role (every product except `mail`, `operate` and `code`), kept
  // exactly as it was so accounts and API keys that already hold it do not change behaviour. It is
  // no longer offered at signup (see ASSIGNABLE_ROLES) and is not what new customers should be given:
  // use `shield_atlas` for the basic offer and `enterprise_customer` for everything. It still counts
  // as a business role for Shield (BUSINESS_ROLES) because that is what it has always meant.
  customer: { secops: "write", council: "write", automation: "write", deceng: "write", atlas: "write", spyshield: "write" },
  // The role a new signup receives once an admin approves it: Atlas and Basyrix Shield, nothing else.
  // Shield's own plan logic maps it to the basic plan (scans and reports), so the business and
  // enterprise features (fleet enrollment, SecOps forwarding, webhooks, God's Eye) answer 403 for it
  // from spyshield-api itself -- see planFor() in services/spyshield-api/src/entitlements.ts. It has
  // no entry for secops, council, automation, deceng, operate or mail, so none of those are reachable.
  shield_atlas: { atlas: "write", spyshield: "write" },
  // Paid Atlas deployment/export entitlement; assigned by an administrator or billing hook,
  // never accepted from signup or a client-supplied plan flag.
  atlas_pro: { atlas: "write" },
  // Every security product a customer can be sold, and Shield's enterprise plan. Granted by an admin
  // or tenant_admin through PATCH /users/:id, never by signup (absent from ASSIGNABLE_ROLES).
  // Two surfaces are deliberately left out and granted per person, combined with this role:
  // `operate` (a company's ledgers, budgets and HR cases -- see the `operate` role) and `mail`
  // (inbound @basyrix.com mail is platform-operator territory).
  enterprise_customer: { secops: "write", council: "write", automation: "write", deceng: "write", atlas: "write", spyshield: "write", code: "write" },
  demo: { secops: "read", council: "read", automation: "read", deceng: "read", atlas: "read", spyshield: "read", code: "read" },
  // Basyrix Shield consumer accounts (the public mobile-spyware scanner). Both roles reach the
  // spyshield surface and nothing else -- a consumer who signs up to scan their phone must never
  // land in SecOps, Council or anyone's tenant data. Which detections they see (free = Pegasus,
  // pro = every family plus unknown-exploit heuristics) is a *plan* decision made inside
  // spyshield-api from these role names, not a surface decision, so it stays out of this matrix.
  // `spyshield` is the only role any self-service path grants without approval (auth-api's
  // POST /signup/spyshield); `spyshield_pro` is granted by an admin or a billing hook.
  spyshield: { spyshield: "write" },
  spyshield_pro: { spyshield: "write" },
  // Basyrix Operate (operate.basyrix.com): finance, change control, data and operations work for
  // a customer's business teams. Deliberately not part of `customer`: a security customer's SOC
  // analysts must not land in their company's ledgers, budgets or HR cases just because they have
  // a Basyrix account. A tenant_admin or platform admin grants these per person, combined with
  // whatever else that person holds (["customer", "operate"]), like `mail`.
  // `operate` runs the work (loads data, raises and prepares cases) and can sign off a colleague's
  // item; `operate_approver` reads and signs off, nothing else (a controller or change board). Approval also requires being a different person from whoever raised
  // the item -- that check lives in operate-api, since it is about the item, not the role.
  operate: { operate: "write" },
  operate_approver: { operate: "read" },
  // Basyrix Code (code.basyrix.com): GitHub connection, pipeline scans and reviewed fixes. Its own
  // surface, so a customer's developers can secure their pipelines without seeing SecOps alerts, and
  // a SOC analyst can be kept out of source code. `code` does the work; `code_approver` reads and
  // signs off drafts, nothing else. Both are granted per person and combine with other roles.
  // The builder is still limited to `admin` inside code-api, because it spends model tokens.
  code: { code: "write" },
  code_approver: { code: "read" },
  atlas: { secops: "read", automation: "read", deceng: "read", atlas: "write" },
  soc: { atlas: "write" },
  guest: { atlas: "read" },
  // A signed-up account an admin has not approved yet (status "pending"; the middleware clamps such
  // sessions to exactly this role). Shield's basic plan (spyshield-api's planFor() maps it to
  // "free") and the public Atlas reference, read-only. No mail, no SecOps, Council, Automation,
  // Decision Engine or Operate, and auth-api refuses it API keys, workspace settings and user
  // management. Approval (PATCH /users/:id status "active") replaces it with the requested role.
  pending: { atlas: "read", spyshield: "write" },
};

/** Roles that reach nothing beyond Basyrix Shield and Atlas. An account holding only these has no
 * Settings page (no menu link, and /settings refuses it): there is nothing there for it to change.
 * Mirrored as BASIC_ONLY_ROLES in frontends/shared/frontend.js and design/app-menu/app-menu.html;
 * auth-api's permissions test pins all three together. */
export const BASIC_ONLY_ROLES = ["pending", "spyshield", "spyshield_pro", "shield_atlas", "atlas_pro", "soc", "guest"] as const;

export function hasSettingsPage(roles: string[]): boolean {
  return roles.some((role) => !(BASIC_ONLY_ROLES as readonly string[]).includes(role));
}

/** True for an account still waiting on admin approval. auth-api and Shield use it to refuse the
 * things a basic account must not do even on surfaces it can reach (API keys, settings, Family
 * Shield). */
export function isPendingApproval(roles: string[]): boolean {
  return roles.includes("pending");
}

/**
 * Single actions a role holds beyond its MATRIX read/write level. The matrix stays on the coarse
 * vocabulary; this is for the one role whose whole point is a finer action: an approver who can
 * read and sign off Operate decisions without being able to load data or raise cases.
 */
const EXTRA_GRANTS: Record<string, Grant[]> = {
  operate_approver: ["operate:approve"],
  code_approver: ["code:approve"],
};

/** Only this role sees across tenant boundaries -- it's the Basyrix platform-operator role. */
const CROSS_TENANT_ROLES = ["admin"];

/** What self-service signup may request: one role, the customer offer (Atlas and basic Shield).
 * Everything else -- `enterprise_customer`, the legacy `customer`, `demo`, `atlas`, `soc`, `operate`,
 * `mail` and the admin roles -- is only ever granted by a manager. */
export const ASSIGNABLE_ROLES = ["shield_atlas"] as const;
export type AssignableRole = (typeof ASSIGNABLE_ROLES)[number];

/**
 * Roles that unlock Basyrix Shield for business: fleet enrollment, SecOps forwarding, webhooks and
 * God's Eye. One definition, used by Shield's plan logic and mirrored (with a test that pins the
 * two together) by the God's Eye gateway. `shield_atlas` is deliberately not here.
 */
export const BUSINESS_ROLES = ["admin", "tenant_admin", "customer", "enterprise_customer"] as const;
export function hasBusinessAccess(roles: string[]): boolean {
  return roles.some((role) => (BUSINESS_ROLES as readonly string[]).includes(role));
}

/** Rejects "admin" *and* "tenant_admin" -- neither is self-service. Both confer authority over
 * other people's accounts, so they are only ever granted by the first-user bootstrap or by an
 * existing manager through PATCH /users/:id. */
export function isAssignableRole(value: unknown): value is AssignableRole {
  return typeof value === "string" && (ASSIGNABLE_ROLES as readonly string[]).includes(value);
}

/**
 * Roles that may manage *other* users. The two differ in reach, not in kind:
 *
 * - `admin` is the Basyrix platform operator -- every tenant, and the only role that can mint
 *   another platform admin.
 * - `tenant_admin` manages users inside its own tenant only, so a customer can approve and role
 *   their own people instead of raising a ticket with us for every joiner.
 *
 * The scoping itself lives in auth-api (requireUserManager / assertManageable), because this
 * module deliberately knows nothing about a specific request's target.
 */
export function canManageUsers(roles: string[]): boolean {
  return roles.some((role) => role === "admin" || role === "tenant_admin");
}

/** Routed through the grant expansion so roles and API-key scopes share one definition of what an
 * action means -- there is no second implementation of the rules to drift out of sync. */
export function canAccess(roles: string[], surface: Surface, need: Action = "read"): boolean {
  return grantAllows(grantsForRoles(roles), surface, need);
}

export const ALL_SURFACES: readonly Surface[] = ["secops", "council", "automation", "deceng", "atlas", "mail", "spyshield", "operate", "code"];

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

/**
 * The grants a set of roles confers. A `write` entry expands to *every* action defined for that
 * surface, which is what keeps the MATRIX on the coarse read/write vocabulary while still letting
 * finer actions exist: adding an action to SURFACE_ACTIONS grants it to every writer automatically,
 * with no matrix edit and no migration.
 */
export function grantsForRoles(roles: string[]): Grant[] {
  const out = new Set<Grant>();
  for (const role of roles) {
    for (const [surface, access] of Object.entries(MATRIX[role] ?? {})) {
      if (access === "write") {
        for (const action of SURFACE_ACTIONS[surface as Surface]) out.add(`${surface}:${action}`);
      } else {
        out.add(`${surface}:read`);
      }
    }
    for (const grant of EXTRA_GRANTS[role] ?? []) out.add(grant);
  }
  return [...out].sort();
}

/**
 * Whether a grant list permits an action.
 *
 * Only one implication rule, kept deliberately simple: **any grant on a surface implies you may
 * read it** -- you cannot run or deliberate on something you're not allowed to see. Everything else
 * is an exact match, so `secops:execute` does *not* confer `secops:write`. That asymmetry is the
 * point: a CI key can run workflows without being able to rewrite them.
 */
export function grantAllows(grants: Grant[], surface: Surface, action: Action | string): boolean {
  return grants.some((grant) => {
    const [grantSurface, grantAction] = grant.split(":");
    if (grantSurface !== surface) return false;
    return action === "read" ? true : grantAction === action;
  });
}

/** Expands `*` sugar into concrete grants, drops actions that surface doesn't define, and
 * de-duplicates. Nothing containing a wildcard is ever returned, so stored scopes stay concrete. */
export function expandGrants(requested: string[]): Grant[] {
  const out = new Set<Grant>();
  for (const raw of requested) {
    const [surfaceInput, actionInput] = String(raw).split(":");
    if (!surfaceInput || !actionInput) continue;
    const surfaces = surfaceInput === "*" ? ALL_SURFACES : ALL_SURFACES.filter((s) => s === surfaceInput);
    for (const surface of surfaces) {
      const available = SURFACE_ACTIONS[surface];
      const actions = actionInput === "*" ? available : available.filter((a) => a === actionInput);
      for (const action of actions) {
        out.add(`${surface}:${action}`);
        // write implies every other action on the surface -- mirror grantsForRoles so a scope
        // requested as "secops:write" behaves identically to the role-derived one.
        if (action === "write") for (const implied of available) out.add(`${surface}:${implied}`);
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
  need: Action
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
