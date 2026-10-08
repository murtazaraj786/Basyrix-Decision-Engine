/**
 * Mailbox provisioning — creating the addresses the portal then reads and sends from.
 *
 * Same two-backend shape as the delivery provider, and for the same reason: what "create a mailbox"
 * means is entirely different on each, and the admin portal should not have to know which it is
 * talking to.
 *
 * ## What each backend can genuinely automate
 *
 * | Operation                    | Cloudflare        | Microsoft 365                        |
 * |------------------------------|-------------------|--------------------------------------|
 * | Create a receiving address   | Yes (routing rule)| Yes (user + licence)                 |
 * | Create a *shared* mailbox    | n/a               | **No — Exchange PowerShell only**    |
 * | Grant FullAccess / SendAs    | n/a               | **No — Exchange PowerShell only**    |
 * | Delete / disable             | Yes               | Yes (user), PowerShell (shared)      |
 *
 * The two "no" rows are the ones worth being precise about, because they are a hard boundary of the
 * Graph API rather than something left unimplemented here. A shared mailbox is created with
 * `New-Mailbox -Shared`, and mailbox permissions with `Add-MailboxPermission` — both Exchange
 * Online PowerShell, neither exposed by Graph at all. Rather than pretend otherwise, those
 * operations return a `manual` outcome carrying the exact PowerShell to run, and the mailbox is
 * recorded as `pending_manual` until an admin confirms it exists. A portal that silently failed, or
 * that claimed success and left no mailbox, would be worse than one that hands over the command.
 *
 * On Cloudflare a "mailbox" is an Email Routing rule pointing an address at the Worker that handles
 * inbound mail — the same thing `.github/workflows/setup-email-routing.yml` creates by hand today,
 * lifted into the product so it does not need a workflow dispatch per address.
 */

import type { Env } from "./env";
import { graphConfigFromEnv, type GraphConfig } from "./providers/graph";

export type MailboxKind = "user" | "shared" | "routing";
export type ProvisionStatus = "active" | "pending_manual" | "failed";

export interface ProvisionRequest {
  address: string;
  display_name: string;
  kind: MailboxKind;
  /** For a `user` mailbox on 365: the SKU to assign. Without a licence the account exists in Entra
   * but has no mailbox, which is the single most common way this goes half-done. */
  license_sku_id?: string | null;
}

export interface ProvisionResult {
  status: ProvisionStatus;
  /** The backend's own identifier — an Email Routing rule id, or an Entra object id. */
  provider_id: string | null;
  /** Shown to the admin. For `pending_manual`, this is the command they must run. */
  manual_steps: string[];
  /** A one-time password, when creating a 365 user account. Shown once, never stored. */
  initial_password?: string;
  notes: string[];
}

/**
 * A routing rule as it exists upstream, whether or not this portal created it. The portal's own
 * table only knows what was made through it; this is how rules made anywhere else -- the
 * `setup-email-routing.yml` workflow, the Cloudflare dashboard -- become visible.
 */
export interface UpstreamRoute {
  provider_id: string;
  name: string;
  enabled: boolean;
  /** The single address the rule matches, or null when it matches anything else (catch-all). */
  address: string | null;
  catch_all: boolean;
  /** Where matching mail goes, e.g. `worker:auth-api`, `forward:someone@example.com`, `drop`. */
  destinations: string[];
  /** True when the rule delivers into the inbound Worker -- i.e. its mail appears in the portal. */
  reaches_portal: boolean;
}

export interface MailboxProvisioner {
  readonly backend: string;
  readonly display: string;
  /** Which kinds this backend can create at all. The portal disables the rest. */
  readonly supportedKinds: readonly MailboxKind[];
  /** True when every supported operation is fully automatable here. */
  readonly fullyAutomated: boolean;
  readonly notes: string[];
  create(request: ProvisionRequest): Promise<ProvisionResult>;
  remove(providerId: string, kind: MailboxKind, address: string): Promise<ProvisionResult>;
  /** Licence SKUs available to assign. Empty on backends where licensing is not a concept. */
  listLicenses(): Promise<{ id: string; name: string; available: number }[]>;
  /**
   * Every receiving rule that exists upstream. Absent on backends that cannot enumerate them.
   * `warnings` names anything that could not be inspected, so a partial listing is never mistaken
   * for a complete one.
   */
  listUpstream?(): Promise<{ routes: UpstreamRoute[]; warnings: string[] }>;
  /** One upstream rule by id, or null when it does not exist. */
  getUpstream?(providerId: string): Promise<UpstreamRoute | null>;
}

export class ProvisioningError extends Error {
  constructor(message: string, readonly status = 502) {
    super(message);
    this.name = "ProvisioningError";
  }
}

/** Local part must be a legal address and must not be one of the reserved names that would let an
 * operator hijack platform mail — a `no-reply@` routing rule would capture our own bounces, and
 * `postmaster`/`abuse` are required by RFC 2142 to reach a human. */
const RESERVED_LOCAL_PARTS = new Set(["no-reply", "noreply", "postmaster", "abuse", "mailer-daemon"]);

export function validateAddress(address: string, domain: string): string {
  const normalized = address.trim().toLowerCase();
  if (!/^[a-z0-9]([a-z0-9._+-]*[a-z0-9])?@[a-z0-9.-]+\.[a-z]{2,}$/.test(normalized)) {
    throw new ProvisioningError("that is not a valid email address", 400);
  }
  const [local, host] = normalized.split("@");
  if (host !== domain.toLowerCase()) {
    throw new ProvisioningError(`mailboxes can only be created on ${domain}`, 400);
  }
  if (RESERVED_LOCAL_PARTS.has(local)) {
    throw new ProvisioningError(`${local}@ is reserved for the platform and cannot be reassigned`, 400);
  }
  return normalized;
}

// ---------------------------------------------------------------------------------------------
// Cloudflare Email Routing
// ---------------------------------------------------------------------------------------------

export class CloudflareProvisioner implements MailboxProvisioner {
  readonly backend = "cloudflare";
  readonly display = "Cloudflare Email Routing";
  readonly supportedKinds = ["routing"] as const;
  readonly fullyAutomated = true;
  readonly notes = [
    "A mailbox here is an Email Routing rule delivering that address into the inbound Worker.",
    "Free and unlimited on every Cloudflare plan.",
    "Each mailbox is readable only by its members — add people to it below. Mail to an address no mailbox claims goes to the unassigned stream, which only admins see.",
  ];

  constructor(private readonly token: string, private readonly zoneId: string, private readonly workerName: string) {}

  private async api(path: string, init: RequestInit = {}): Promise<any> {
    return (await this.raw(path, init)).result;
  }

  /** `api()` without unwrapping, for the list endpoint whose paging lives beside `result`. */
  private async raw(path: string, init: RequestInit = {}): Promise<{ result?: unknown; result_info?: unknown }> {
    const response = await fetch(`https://api.cloudflare.com/client/v4/zones/${this.zoneId}${path}`, {
      ...init,
      headers: { authorization: `Bearer ${this.token}`, "content-type": "application/json", ...(init.headers ?? {}) },
    });
    const body = (await response.json().catch(() => null)) as
      | { success?: boolean; errors?: { message?: string }[]; result?: unknown; result_info?: unknown }
      | null;
    if (!response.ok || !body?.success) {
      // Cloudflare's own error messages are specific and actionable ("Email Routing is not enabled
      // for this zone"), so they are surfaced rather than replaced with a generic failure.
      const detail = body?.errors?.map((error) => error.message).filter(Boolean).join("; ") || `HTTP ${response.status}`;
      throw new ProvisioningError(`Cloudflare Email Routing: ${detail}`, response.status === 403 ? 403 : response.status === 404 ? 404 : 502);
    }
    return body;
  }

  async create(request: ProvisionRequest): Promise<ProvisionResult> {
    const result = await this.api("/email/routing/rules", {
      method: "POST",
      body: JSON.stringify({
        name: `Basyrix: ${request.display_name || request.address}`,
        enabled: true,
        matchers: [{ type: "literal", field: "to", value: request.address }],
        actions: [{ type: "worker", value: [this.workerName] }],
      }),
    });
    return {
      status: "active",
      provider_id: (result as { id?: string })?.id ?? null,
      manual_steps: [],
      notes: [`Mail to ${request.address} now reaches the ${this.workerName} Worker and appears in the portal.`],
    };
  }

  async remove(providerId: string): Promise<ProvisionResult> {
    try {
      await this.api(`/email/routing/rules/${encodeURIComponent(providerId)}`, { method: "DELETE" });
    } catch (error) {
      // Already deleted upstream (in the dashboard, say) is the outcome being asked for, not a
      // failure -- treating it as one would strand a local row the admin could never remove.
      if (error instanceof ProvisioningError && error.status === 404) {
        return { status: "active", provider_id: null, manual_steps: [], notes: ["The routing rule was already gone upstream; the mailbox entry has been removed."] };
      }
      throw error;
    }
    return { status: "active", provider_id: null, manual_steps: [], notes: ["Routing rule deleted. Mail to that address will now be rejected."] };
  }

  async listLicenses() {
    return []; // Licensing is not a concept in Email Routing.
  }

  async listUpstream(): Promise<{ routes: UpstreamRoute[]; warnings: string[] }> {
    const warnings: string[] = [];
    const routes = new Map<string, UpstreamRoute>();
    // The catch-all is a separate endpoint; ask for it now so it runs alongside the paging instead
    // of after it. Its result is still applied last, as before.
    const catchAllRequest = this.api("/email/routing/rules/catch_all").then(
      (rule) => ({ ok: true as const, rule: rule as CloudflareRule }),
      (error: unknown) => ({ ok: false as const, error })
    );
    // Paged, with a hard ceiling so a misbehaving result_info cannot spin the Worker until its CPU
    // limit. 50 pages of 50 is far beyond any zone this portal will manage.
    for (let page = 1; page <= 50; page += 1) {
      const response = await this.raw(`/email/routing/rules?page=${page}&per_page=50`);
      const batch = Array.isArray(response.result) ? (response.result as CloudflareRule[]) : [];
      for (const rule of batch) {
        const route = toUpstreamRoute(rule, this.workerName);
        if (route) routes.set(route.provider_id, route);
      }
      const info = response.result_info as { total_pages?: number } | undefined;
      if (!batch.length || !info?.total_pages || page >= info.total_pages) break;
    }

    // The catch-all lives at its own endpoint and may or may not also appear in the list. It is
    // the rule most worth seeing -- a catch-all forwarding off-domain quietly exports every
    // misaddressed message -- so failing to read it must not cost the rest of the listing, but
    // must not pass silently either: a listing that skipped it is not a clean bill of health.
    // Only a 404 (no catch-all configured) is genuinely nothing to report.
    const catchAllResult = await catchAllRequest;
    if (catchAllResult.ok) {
      const catchAll = toUpstreamRoute(catchAllResult.rule, this.workerName);
      if (catchAll) routes.set(catchAll.provider_id, catchAll);
    } else {
      const error = catchAllResult.error;
      if (!(error instanceof ProvisioningError && error.status === 404)) {
        const detail = error instanceof Error ? error.message : "unknown error";
        warnings.push(`The catch-all rule could not be inspected (${detail}), so this list may be incomplete.`);
      }
    }
    return { routes: [...routes.values()], warnings };
  }

  async getUpstream(providerId: string): Promise<UpstreamRoute | null> {
    try {
      return toUpstreamRoute((await this.api(`/email/routing/rules/${encodeURIComponent(providerId)}`)) as CloudflareRule, this.workerName);
    } catch (error) {
      if (error instanceof ProvisioningError && error.status === 404) return null;
      throw error;
    }
  }
}

interface CloudflareRule {
  id?: string;
  /** Deprecated alias of `id` that older rules still carry. */
  tag?: string;
  name?: string;
  enabled?: boolean;
  matchers?: { type?: string; field?: string; value?: string }[];
  actions?: { type?: string; value?: string[] }[];
}

/** Normalises a Cloudflare rule. Exported for tests; returns null for a rule with no id. */
export function toUpstreamRoute(rule: CloudflareRule | null | undefined, workerName: string): UpstreamRoute | null {
  const id = rule?.id ?? rule?.tag;
  if (!rule || !id) return null;
  const matchers = rule.matchers ?? [];
  const catchAll = matchers.some((matcher) => matcher.type === "all");
  const literal = matchers.length === 1 && matchers[0].type === "literal" && matchers[0].field === "to" ? matchers[0].value : null;
  const actions = rule.actions ?? [];
  const destinations = actions.flatMap((action) =>
    action.value?.length ? action.value.map((value) => `${action.type}:${value}`) : [String(action.type ?? "unknown")]
  );
  return {
    provider_id: id,
    name: rule.name ?? "",
    enabled: rule.enabled !== false,
    address: literal ? literal.trim().toLowerCase() : null,
    catch_all: catchAll,
    destinations,
    reaches_portal: actions.some((action) => action.type === "worker" && (action.value ?? []).includes(workerName)),
  };
}

export interface ExternalRoute extends UpstreamRoute {
  adoptable: boolean;
  /** Why it cannot be adopted, when it cannot. Shown to the admin verbatim. */
  adopt_blocker: string | null;
}

/**
 * Splits what exists upstream into what the portal already manages and what it does not.
 *
 * `managedIds` must span every tenant: a routing rule is zone-wide, so whether it is "managed"
 * cannot depend on which tenant's admin is looking -- otherwise two tenants could each adopt it.
 * `managedMailboxes` must likewise span every tenant -- an address is zone-wide too -- and is used
 * to flag a second rule for an address that already has a mailbox.
 *
 * Returns the unmanaged rules, the managed provider ids that no longer exist upstream -- a
 * mailbox whose rule was deleted in the dashboard receives nothing while still looking active --
 * and the live upstream state of every managed rule that does exist, so a rule disabled or
 * re-pointed in the dashboard is visible too.
 */
export function reconcileUpstream(
  upstream: UpstreamRoute[],
  managedIds: Set<string>,
  managedMailboxes: { address: string; provider_id: string | null }[],
  domain: string
): { external: ExternalRoute[]; missing: Set<string>; live: Map<string, UpstreamRoute> } {
  const upstreamIds = new Set(upstream.map((route) => route.provider_id));
  const live = new Map(upstream.filter((route) => managedIds.has(route.provider_id)).map((route) => [route.provider_id, route]));
  const missing = new Set(
    managedMailboxes.map((row) => row.provider_id).filter((id): id is string => Boolean(id) && !upstreamIds.has(id as string))
  );
  const managedAddresses = new Set(managedMailboxes.map((row) => row.address));

  const external = upstream
    .filter((route) => !managedIds.has(route.provider_id))
    .map((route): ExternalRoute => {
      let blocker: string | null = null;
      if (route.catch_all) blocker = "A catch-all matches every address, so it cannot be one mailbox.";
      else if (!route.address) blocker = "This rule matches on something other than a single address.";
      else if (managedAddresses.has(route.address)) blocker = `${route.address} is already a mailbox here under a different rule — this one is a duplicate.`;
      else {
        try {
          validateAddress(route.address, domain);
        } catch (error) {
          blocker = error instanceof Error ? `${error.message.charAt(0).toUpperCase()}${error.message.slice(1)}.` : "Not adoptable.";
        }
      }
      return { ...route, adoptable: blocker === null, adopt_blocker: blocker };
    })
    .sort((a, b) => Number(a.catch_all) - Number(b.catch_all) || (a.address ?? "").localeCompare(b.address ?? ""));

  return { external, missing, live };
}

// ---------------------------------------------------------------------------------------------
// Microsoft 365
// ---------------------------------------------------------------------------------------------

/**
 * A password for a brand-new 365 account, meeting Entra's default complexity policy by
 * construction rather than by chance — one character drawn from each required class, then filled
 * with mixed alphanumerics. It is shown to the admin once and never stored; the account is created
 * with `forceChangePasswordNextSignIn`, so it is single-use by design.
 */
function initialPassword(): string {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnpqrstuvwxyz";
  const digits = "23456789";
  const symbols = "!@#$%^&*-_";
  const all = upper + lower + digits + symbols;
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  const pick = (set: string, index: number) => set[bytes[index] % set.length];

  const required = [pick(upper, 0), pick(lower, 1), pick(digits, 2), pick(symbols, 3)];
  const rest = Array.from({ length: 12 }, (_, i) => pick(all, i + 4));
  const chars = [...required, ...rest];

  // Fisher-Yates with fresh randomness, so the required characters do not always sit in the first
  // four positions -- a predictable layout narrows the search space for anyone guessing.
  const shuffle = crypto.getRandomValues(new Uint8Array(chars.length));
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = shuffle[i] % (i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

export class GraphProvisioner implements MailboxProvisioner {
  readonly backend = "graph";
  readonly display = "Microsoft 365 (Exchange Online)";
  readonly supportedKinds = ["user", "shared"] as const;
  readonly fullyAutomated = false;
  readonly notes = [
    "User mailboxes are created end to end: an Entra account plus a licence, which is what provisions the mailbox.",
    "Shared mailboxes cannot be created through Graph at all — Exchange Online PowerShell only. The portal hands you the exact command.",
    "Mailbox permissions (FullAccess, SendAs) are likewise Exchange PowerShell, not Graph.",
    "Creating a user without assigning a licence leaves an account with no mailbox — the usual way this ends up half-done.",
  ];

  constructor(private readonly config: GraphConfig) {}

  private async token(): Promise<string> {
    const response = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(this.config.tenant_id)}/oauth2/v2.0/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: this.config.client_id,
        client_secret: this.config.client_secret,
        scope: "https://graph.microsoft.com/.default",
        grant_type: "client_credentials",
      }),
    });
    if (!response.ok) {
      throw new ProvisioningError(`Microsoft 365 sign-in failed (${response.status}): ${(await response.text().catch(() => "")).slice(0, 300)}`, 502);
    }
    const body = (await response.json()) as { access_token?: string };
    if (!body.access_token) throw new ProvisioningError("Microsoft 365 sign-in returned no access token", 502);
    return body.access_token;
  }

  private async graph(path: string, init: RequestInit = {}): Promise<Response> {
    const response = await fetch(`https://graph.microsoft.com/v1.0${path}`, {
      ...init,
      headers: { authorization: `Bearer ${await this.token()}`, ...(init.headers ?? {}) },
    });
    if (!response.ok) {
      const body = (await response.json().catch(() => null)) as { error?: { code?: string; message?: string } } | null;
      const code = body?.error?.code;
      // Authorization_RequestDenied is overwhelmingly "admin consent was never granted for
      // User.ReadWrite.All" -- naming that directly saves an hour of looking in the wrong place.
      const hint =
        code === "Authorization_RequestDenied"
          ? " — the app registration is missing admin consent for User.ReadWrite.All (see docs/mail-portal.md)"
          : "";
      throw new ProvisioningError(`Microsoft Graph ${response.status} — ${code ?? ""}: ${body?.error?.message ?? "unknown error"}${hint}`.slice(0, 400), 502);
    }
    return response;
  }

  async create(request: ProvisionRequest): Promise<ProvisionResult> {
    if (request.kind === "shared") {
      // Not a gap in this implementation: Graph has no shared-mailbox surface. The mailbox is
      // recorded as pending_manual so it shows in the portal with its state visible, rather than
      // silently not existing.
      return {
        status: "pending_manual",
        provider_id: null,
        manual_steps: [
          "# Exchange Online PowerShell — Graph cannot create shared mailboxes",
          "Connect-ExchangeOnline",
          `New-Mailbox -Shared -Name "${request.display_name}" -DisplayName "${request.display_name}" -PrimarySmtpAddress ${request.address}`,
          "",
          "# Then grant access to whoever needs it:",
          `Add-MailboxPermission -Identity ${request.address} -User <user@domain> -AccessRights FullAccess -InheritanceType All`,
          `Add-RecipientPermission -Identity ${request.address} -Trustee <user@domain> -AccessRights SendAs`,
        ],
        notes: ["Mark this mailbox active in the portal once the commands above have run."],
      };
    }

    const [mailNickname] = request.address.split("@");
    const password = initialPassword();

    const created = await this.graph("/users", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        accountEnabled: true,
        displayName: request.display_name,
        mailNickname,
        userPrincipalName: request.address,
        passwordProfile: { forceChangePasswordNextSignIn: true, password },
      }),
    });
    const user = (await created.json()) as { id?: string };

    const notes: string[] = [`Entra account created for ${request.address}.`];
    let status: ProvisionStatus = "active";
    const manual: string[] = [];

    if (request.license_sku_id) {
      // The account already exists by this point, so a licence failure is a partial success, not
      // a failure: throwing would lose the account's id and its one-time password, and leave an
      // Entra user nothing in the portal knows about.
      try {
        await this.graph(`/users/${encodeURIComponent(user.id!)}/assignLicense`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ addLicenses: [{ skuId: request.license_sku_id, disabledPlans: [] }], removeLicenses: [] }),
        });
        notes.push("Licence assigned — Exchange Online provisions the mailbox within a few minutes.");
      } catch (error) {
        status = "pending_manual";
        const detail = error instanceof Error ? error.message : "unknown error";
        manual.push(`The account was created but assigning the licence failed (${detail}). Assign it in the Microsoft 365 admin centre, then mark this mailbox active.`);
        notes.push("Account exists in Entra but the licence could not be assigned, so it has no mailbox yet.");
      }
    } else {
      // Deliberately reported as pending rather than active: an account with no licence has no
      // mailbox, and calling that "created" is how a mailbox silently never appears.
      status = "pending_manual";
      manual.push("No licence was assigned, so this account has no mailbox yet. Assign one in the portal or in the Microsoft 365 admin centre.");
      notes.push("Account exists in Entra but has no mailbox until a licence is assigned.");
    }

    return { status, provider_id: user.id ?? null, manual_steps: manual, initial_password: password, notes };
  }

  async remove(providerId: string, kind: MailboxKind, address: string): Promise<ProvisionResult> {
    if (kind === "shared" || !providerId) {
      return {
        status: "pending_manual",
        provider_id: null,
        manual_steps: ["Connect-ExchangeOnline", `Remove-Mailbox -Identity ${address} -Confirm:$false`],
        notes: ["Shared mailboxes are removed through Exchange Online PowerShell."],
      };
    }
    // Soft-deleted by Entra and recoverable for 30 days, which is the behaviour you want for an
    // operation this destructive -- a mistyped removal is not immediately unrecoverable.
    await this.graph(`/users/${encodeURIComponent(providerId)}`, { method: "DELETE" });
    return { status: "active", provider_id: null, manual_steps: [], notes: ["Account deleted. Entra keeps it recoverable for 30 days."] };
  }

  async listLicenses() {
    const response = await this.graph("/subscribedSkus");
    const body = (await response.json()) as {
      value?: { skuId: string; skuPartNumber?: string; prepaidUnits?: { enabled?: number }; consumedUnits?: number }[];
    };
    return (body.value ?? []).map((sku) => ({
      id: sku.skuId,
      name: sku.skuPartNumber ?? sku.skuId,
      available: Math.max(0, (sku.prepaidUnits?.enabled ?? 0) - (sku.consumedUnits ?? 0)),
    }));
  }
}

/**
 * Mirrors resolveProvider(): 365 when configured, Cloudflare otherwise. Returns null when neither
 * is usable — Cloudflare provisioning needs an API token and zone id that plain mail delivery does
 * not, so the portal can be fully working for reading and sending while mailbox *creation* is
 * unavailable. The admin UI reports that state rather than offering a button that cannot work.
 */
export function resolveProvisioner(env: Env): MailboxProvisioner | null {
  const graphConfig = graphConfigFromEnv(env);
  const forced = env.MAIL_PROVIDER?.trim().toLowerCase();

  if (forced !== "cloudflare" && graphConfig) return new GraphProvisioner(graphConfig);
  if (env.CF_API_TOKEN && env.CF_ZONE_ID) {
    return new CloudflareProvisioner(env.CF_API_TOKEN, env.CF_ZONE_ID, env.MAIL_INBOUND_WORKER ?? "auth-api");
  }
  return null;
}
