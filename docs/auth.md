# Authentication and authorization

How a caller proves who they are, and what that gets them. Code lives in
`services/shared/auth/` (`crypto.ts`, `store.ts`, `middleware.ts`, `permissions.ts`), shared by
every backend Worker; `auth-api` is the only service that *writes* to `AUTH_DB` — everyone else
verifies against it locally rather than calling out on each request.

## Read this first: backends are on the public internet

No `services/*/wrangler.toml` declares `routes`, and none sets `workers_dev = false`, so every
backend Worker is published at `<name>.<subdomain>.workers.dev` and is directly reachable by
anyone. The repo's own config depends on this — `services/secops-portal/wrangler.toml` points
`COUNCIL_API_URL` at `https://council-api.basyrix.workers.dev`.

**Consequence:** whatever the matrix grants the `guest` role is granted to the open internet.
Do not reason about backend permissions as "defence in depth behind the frontend proxy". (The
proxy wouldn't help regardless: `frontends/shared/frontend.js` matches `apiRoutes` and returns
`service.fetch(request)` *before* `requirePageAccess` runs.)

## Three ways to authenticate

| Path | Who | Mechanism |
|---|---|---|
| Password login | Anyone with an account | `POST /auth/login` → PBKDF2 verify → session JWT in an `HttpOnly; Secure; SameSite=Lax` cookie on `.basyrix.com`. TOTP MFA if enabled (below). |
| API key | Service-to-service | `X-Api-Key` or `Authorization: Bearer`. Hashed at rest; only the plaintext prefix `bxk_` is ever shown, once, at creation. |

Presenting **no** credential resolves to the anonymous `guest` identity with `tenant_id: "guest"`.
An **invalid** credential is always rejected outright — the guest fallback applies only to the
absence of a credential, never to a bad one.

Signing out is `POST /auth/logout`, surfaced as the **Log out** button on the Profile Settings page
(reachable from every app via the profile wheel). It revokes the session *row*, not just the
cookie, so a copied cookie stops working too, and clears the per-browser BYOK provider keys so the
next person at a shared machine doesn't inherit them.

### Abuse limits

| Route | Limit |
|---|---|
| `POST /login` | 5 failed attempts → 15-minute lockout, keyed by email |
| `POST /login/mfa` | Shares the login budget — a correct password doesn't buy unlimited code guesses |
| `POST /password-reset/request` | 3 per 15 minutes, keyed separately (`reset:`) so reset spam can't lock someone out of signing in |

The reset limiter returns the same generic `202` whether or not it's engaged: a `429` only for real
accounts would confirm which addresses exist, defeating the uniform response.

**Still missing: any IP-based limit.** All of the above are keyed by email, so password *spraying*
(one guess against each of many accounts) never trips them, and a caller who knows an address can
repeatedly lock it out. Cloudflare WAF rate-limiting rules at the zone level are the intended fix.

### Session lifetime and revocation

Sessions last 7 days. Expiry is enforced **both** on the JWT's `exp` and on the stored row's
`expires_at`, so the database stays authoritative — a forged long-lived token can't outlive its
session row even if a signing secret leaked. Sessions are revoked on logout, on password reset (all
of them), and on **enabling MFA** (every session except the one enabling it — people turn MFA on
precisely when they suspect compromise, so an already-stolen session must not survive it).

There is no idle timeout and no "log out everywhere" control yet.

### Password hashing

The deployed KDF chains six PBKDF2-HMAC-SHA256 calls at 100,000 iterations each,
with each round's 256-bit output feeding the next as the input key over the same salt.
The stored `600000` value describes this custom composition; it is **not standard
PBKDF2 at 600,000 iterations**, and summing counts does not establish OWASP compliance.
Preserve existing hashes until an independently reviewed, versioned migration is ready.

Earlier production observations reported a 100,000-iteration per-call Workers limit
and ~80ms for the chain. These are historical observations, not live measurements in
this audit; revalidate them against the deployed runtime before changing the KDF.

A total at or below the per-call cap runs as a **single round, byte-identical to the unchained
code** this replaced. That is what let 600,000 ship with no migration: every hash already stored
keeps verifying, and `needsRehash()` upgrades it on next login.

This constant was wrong twice, both times from assuming rather than measuring:

- Set to 600,000 on 2026-08-08 against a *single* call. It threw on every hash and took signup
  down for three days. Login masked it, because `verifyPassword()` uses each hash's own stored
  count and every stored hash was still at 40,000; the rehash-on-login that would have surfaced it
  swallows errors by design. **The tell: after three days of logins, zero accounts had upgraded.**
- Then dropped to 75,000 on 2026-08-11 after measuring the boundary but misreading it as the Free
  plan's 10ms CPU limit. It is not a CPU limit. The giveaway is the shape of the data — a timing
  limit cannot land on exactly 100,000/100,001 across repeated runs — and 100,000 iterations
  already costs ~31ms, well past the Free budget, yet succeeds. **Upgrading the plan does not move
  this boundary, and neither does redeploying or setting `cpu_ms`.**

To re-measure after any runtime change: seed accounts with hashes at known counts and log in, since
`verifyPassword()` uses the stored count. Never trust a local benchmark — `wrangler dev` does not
enforce the cap, so a single call at a million iterations passes locally and throws in production.

### Post-quantum posture ("Q-day")

**Iteration count and quantum resistance are orthogonal, and it is easy to conflate them.** Raising
PBKDF2 iterations defends against *classical* GPU/ASIC cracking of a leaked hash database. It has
essentially nothing to do with Q-day.

The platform is **not verified quantum-safe**. See
[`security/platform-post-quantum-hardening.md`](security/platform-post-quantum-hardening.md)
for the inventory, migration gates, and review commands.

| Primitive | Used for | Qualification |
|---|---|---|
| Chained PBKDF2-HMAC-SHA256 | Password hashing | Password entropy bounds resistance. The custom chained composition is not standard PBKDF2 at the summed iteration count; independent review is pending. Existing hashes are preserved. |
| HMAC-SHA256 (HS256) | Session and MFA tokens | Requires a high-entropy secret; a 32-character length check cannot prove 256 bits of entropy. |
| SHA-256 | API-key and recovery-code lookup | New API keys use 32 random bytes (256 bits); legacy 24-byte keys remain valid until revoked. New recovery codes use 256 random bits; older short codes remain valid until explicitly replaced and still require online attempt limits. |
| TOTP (HMAC-SHA1) | MFA codes | A 160-bit secret and six-digit short-lived codes; no blanket 128-bit post-quantum claim. |

Generate signing secrets with `openssl rand -base64 32` as in the rotation workflow.
Do not infer entropy from character count or emit secret values in diagnostics.
Rotation invalidates existing sessions and MFA tokens; coordinate it across all issuing
and verifying Workers. No rotation or production setting changes are part of this branch.

The custom auth branch removes the legacy issuer-JWT login route and RSA verifier.
Other classical public-key dependencies include GCP OAuth signing,
OCI request signing, RSA-OAEP mail key wrapping, and PGP/S-MIME provider contracts.
AES-256 message encryption does not protect a content key wrapped with classical RSA
against future decryption of recorded ciphertext.

Cloudflare documents TLS 1.3 hybrid `X25519MLKEM768` support. A specific connection
requires compatible endpoints and verified negotiation. Visitor-to-edge, edge-to-origin,
Workers-to-provider, storage, and backups need separate evidence. Ordinary Workers
`fetch` does not expose the negotiated key exchange group. Provider support is not
proof that Basyrix traffic uses it, and signatures require a separate migration plan.

Workers Paid is available. Keep the existing password format compatible while reviewing
standard KDF options and a versioned migration; do not claim a plan change or a longer
hash output fixes password entropy.

### MFA (TOTP)

RFC 6238, **SHA-1 / 6 digits / 30-second period** — not a choice, but what Google Authenticator
hardcodes; it ignores the `algorithm`/`digits`/`period` parameters in the `otpauth://` URI, so
anything else silently breaks the most common app. HMAC's security here rests on it being a keyed
PRF, not on SHA-1 collision resistance, so this is a legitimate use of SHA-1.

- `POST /auth/mfa/enroll` → secret, `otpauth://` URL, and `otpauth_qr`. Stores the secret as
  *pending*; login is unaffected until confirmed.
- `POST /auth/mfa/confirm` → verifies a live code, enables MFA, and returns **10 single-use
  recovery codes shown exactly once** (only their hashes are stored).
- `POST /auth/mfa/disable` → requires the current **password**, not just a live session, so a
  hijacked or left-open session can't quietly remove someone's second factor.

With MFA on, `POST /auth/login` returns `{mfa_required: true, mfa_token}` and **no session**.
`POST /auth/login/mfa` exchanges that token plus a TOTP or recovery code for the real session, and
shares the same failed-attempt lockout budget as the password step. The `mfa_token` is
deliberately not a session token — `verifySession()` shape-checks claims so the two can never be
confused despite sharing a signing secret.

`otpauth_qr` is the enrollment URI as a QR code, so setting up an authenticator doesn't mean
hand-typing a 32-character base32 secret. It is encoded in the Worker
(`services/shared/auth/qr.ts`, byte mode / level M / versions 1–15, ~1ms — the free plan's 10ms
CPU cap is the reason that file is as small as it is) and returned as a `{size, rows}` bitmap of
`"0"`/`"1"` strings rather than rendered SVG: the settings page constructs every node it displays,
and shipping it markup to inject would be the sole exception to that. The secret key stays on
screen alongside it — the QR is a convenience, and if a URI ever can't be encoded, `otpauth_qr` is
`null` and enrollment still completes through manual entry.

Historical passwordless accounts must set a password through the normal reset
flow before enrolling MFA. Password setup marks MFA mandatory. There is no
alternative issuer login route and no replacement break-glass path.

#### Mandatory for new workspace accounts

### Signup abuse limits

Both self-service signup routes pass one gate (`signupGate` in `services/auth-api/src/index.ts`): Turnstile, then the email-domain checks in `src/signup-guard.ts` (built-in disposable list plus `SIGNUP_BLOCKED_DOMAINS`, and a DNS check that the domain can receive mail), then budgets per network (3/hour, 10/day), per email domain (3/day, 10/30 days, not applied to shared webmail providers) and per mailbox (3/day, aliases folded). Blocked and undeliverable domains share one generic 400. To onboard a whole company, invite people from Settings instead.

Cloudflare Turnstile (`src/turnstile.ts`, fails closed without `TURNSTILE_SECRET_KEY`) guards every route a script could abuse without a password: both signups, the confirmation resend, and every password-reset request (checked before the address is looked at, so it reveals nothing about accounts). Login asks for it only after 2 wrong passwords for an address (`captcha_required` in the 401, then the next attempt must carry a solved token; same rule for unknown addresses), so a person who types the right password never sees it. Wrong MFA codes share that counter. The Android app cannot show the widget and tells the person to sign in once on the web.

Accounts created by `POST /signup` (bootstrap admin included) or by a manager's invite
(`POST /users`) carry `users.mfa_required = 1`. Until such an account has MFA on, a correct
password at `POST /auth/login` returns `{mfa_enrollment_required: true, enrollment_token}` and
**no session**:

- `POST /auth/login/mfa-enroll {enrollment_token}` → secret, `otpauth_url`, `otpauth_qr`.
- `POST /auth/login/mfa-enroll/confirm {enrollment_token, code}` → verifies a live code (same
  failed-attempt budget as login), enables MFA, issues the session, returns the 10 recovery codes,
  and revokes any other live session (e.g. the bootstrap admin's signup session).

The enrollment token is the same HMAC token shape as the MFA challenge but with
`purpose: "mfa_enrollment"`, a 15-minute life, and a `crd` claim binding it to a fingerprint of
the current password hash. A password reset therefore voids any outstanding enrollment token, so
one minted with a since-compromised password can't be used to choose the MFA secret afterwards. Neither can stand in for the other or for a
session. It is enforced at the one route that turns a password into a session, so no other
service needs to know. `POST /mfa/disable` answers **409** for a required account (checked after
the password). `app/login.html` walks the user through setup, with QR, manual key and recovery
codes. The settings page hides "Disable MFA" for these accounts, and the Users list shows
"MFA not set up yet" / "MFA on".

Not affected: **existing accounts** (the column defaults to 0), **Basyrix Shield consumer
accounts** (`/signup/spyshield` — a single-surface consumer account whose holder may be in an
urgent situation), and **Access-only accounts** (Access supplies the second factor). Shield's web
pages and Android app tell a workspace account that hasn't enrolled to set up MFA at the main
sign-in page first, rather than failing obscurely.

## Roles and surfaces

Nine surfaces (`secops`, `council`, `automation`, `deceng`, `atlas`, `spyshield`, `operate`, `code`, `mail`) and two access
levels stored in the matrix, `read` and `write`. The matrix in
`services/shared/auth/permissions.ts` is the single source of truth:

| Role | secops | council | automation | deceng | atlas | spyshield | operate | code | mail |
|---|---|---|---|---|---|---|---|---|---|
| `admin` | write | write | write | write | write | write | write | write | write |
| `tenant_admin` | write | write | write | write | write | write | write | write | — |
| `enterprise_customer` | write | write | write | write | write | write | — | write | — |
| `customer` (legacy) | write | write | write | write | write | write | — | — | — |
| `shield_atlas` | — | — | — | — | write | write | — | — | — |
| `demo` | read | read | read | read | read | read | — | read | — |
| `atlas` | read | — | read | read | write | — | — | — | — |
| `soc` | — | — | — | — | write | — | — | — | — |
| `guest` | — | — | — | — | read | — | — | — | — |

The single-purpose roles (`mail`, `spyshield`, `spyshield_pro`, `operate`, `operate_approver`,
`code`, `code_approver`) are in `permissions.ts` and are combined with the roles above rather than held alone. `code` can also be held by itself: a developer
who needs pipeline security but not SecOps. `code_approver` can only read and approve drafts.

**An absent cell means no access at all (403) — not "read".** That distinction is load-bearing:
`atlas` must not reach Council *at all*, which is different from reading it.

- **`guest` is limited to `atlas` on purpose.** `atlas.basyrix.com` is the public ATT&CK/D3FEND
  reference site and is meant to work without an account; everything else requires signing in.
  Until 2026-08-09 `guest` held `read` on four more surfaces, which — per the warning at the top —
  meant LLM system prompts (`GET /reasoners` spreads each reasoner's `system_prompt`) and seeded
  policy/workflow definitions were world-readable. Customer data was never exposed, because a
  guest resolves to `tenant_id: "guest"` and every tenant-scoped query returns nothing.
- **`"pending"` is stored in the roles array**, not only in `status`. It has no matrix entry, so a
  pending account resolves to no access anywhere. Treat it as reserved.
- **`admin` is the only cross-tenant role** (`isCrossTenant()`). It is the Basyrix platform
  operator: every tenant, and the only role that can grant or remove `admin`.
- **Customer roles.** Three roles describe a customer, and only one of them is self-service:
  - `shield_atlas` is the **only** role self-service signup produces: an admin approves it and the
    signup form has no role choice. (`demo`, `atlas` and `soc` still exist but are granted by a manager.) Atlas and Basyrix Shield, nothing else. Shield maps it to the **basic plan**
    (`free` in `entitlements.ts`): scans and reports, with the business and enterprise features
    (fleet enrollment, SecOps forwarding, webhooks, God's Eye) answering 403 from `spyshield-api`
    itself, not just hidden in the UI.
  - `enterprise_customer` is every security product a customer can be sold plus Shield's enterprise
    plan. Never self-service (absent from `ASSIGNABLE_ROLES`); a manager grants it with
    `PATCH /users/:id`. It carries neither `operate` nor `mail`: both are granted per person and
    combined with it (`["enterprise_customer", "operate"]`), because Operate holds a company's ledgers
    and HR cases and mail is platform-operator territory.
  - `customer` is the **legacy** all-access role. It is unchanged so existing accounts and API keys
    keep working, but signup no longer offers it, and an old pending request for it is approved as
    `shield_atlas`, never as all-access (`roleForApproval()` in auth-api). Move people to
    `enterprise_customer` (or `shield_atlas`) with `PATCH /users/:id` when convenient.
  - Shield's business-plan rule is one list, `BUSINESS_ROLES` (`admin`, `tenant_admin`, `customer`,
    `enterprise_customer`), used by `planFor()`; the God's Eye gateway mirrors it and a test pins the two
    together. A role not in it can never reach the business features, whatever else it holds.
- **`tenant_admin` manages users inside its own tenant only.** Product access matches `customer`;
  the difference is the identity API, not the matrix — see below.
- **Neither is self-service.** `isAssignableRole()` rejects both (and `enterprise_customer`) by construction, so they can only
  come from the first-user bootstrap or from an existing manager via `PATCH /users/:id` or
  `POST /users`.

### Who may manage users

Two tiers, both session-only (`requireUserManager` rejects API keys — an API key's subject is
`api-key:<label>` rather than a user id, which would silently defeat the self-demotion guard):

| | `GET /users` sees | May grant | May act on |
|---|---|---|---|
| `admin` | every tenant | any role, including `admin` | anyone |
| `tenant_admin` | its own tenant only | anything except `admin` | its own tenant only |

Every rule sits in `assertManageable()` so there is one definition rather than a copy per route:

- A tenant admin acting outside its tenant gets **404, not 403** — a 403 would confirm the account
  exists, turning the endpoint into a cross-tenant account probe.
- Only a platform admin may grant *or remove* `admin`, so a tenant admin can neither escalate
  itself out of its tenant nor demote a platform operator who happens to sit in it.
- A tenant admin **can** appoint further tenant admins beside it. That is the point: customers add
  their own joiners instead of raising a ticket for every one.

**Nobody can remove their own management access** (409). The route requires that access, so
stripping your own is a one-way door — on 2026-08-11 one click on "demo" demoted the platform's
only admin and restoring it took a manual D1 edit. Only the self case needs guarding: the caller is
always an active manager, so demoting *someone else* can never leave a tenant unmanaged.

### Inviting users

`POST /users` (`{ email, role | roles, tenant_id? }`) is how a manager adds someone to an existing
tenant; self-service signup always creates a fresh one. The same `assertManageable()` rules apply,
plus: a tenant admin sending any `tenant_id` other than its own gets **403 before the tenant is
looked up**, so real and made-up ids answer identically. A platform admin may target any existing
tenant. The role defaults to `demo`.

**There is no manager-set password.** The account is created `active` (the manager is the
approval) with the sentinel hash `invite-pending:no-password-set`, which `verifyPassword()` can
never match, and a single-use invite token is emailed to the invitee. An invite token *is* a
password reset token with a 72-hour life, accepted through the same `POST /password-reset/confirm`;
the email links to `/login?invite_token=…`, which shows a "set up your account" form and strips the
token from the address bar on load. Until the invitee follows it, nothing — including any password
the manager might send in the body, which is ignored — opens the account.

The link is a bearer credential, so it is returned to the manager (`invite_url`) **only when the
email could not be sent**, for them to pass on over a trusted channel. `POST /users/:id/invite`
re-issues it (voiding the previous link) for an account whose invite is still pending, and refuses
(409) once a password has been set — otherwise it would be a manager-initiated password reset.
`GET /users` reports `invite_pending` (derived from the hash, never the hash itself).

Invite and reset tokens are race-safe. Issuing one voids the previous one and inserts the new one
in a single D1 batch, so concurrent resends leave exactly one live link. Using one claims it with a
conditional `UPDATE … WHERE used_at IS NULL AND expires_at > now`, and only the request that changed
the row may set the password. Invite sends are rate-limited before anything is minted or sent:
**5 per recipient per 24h** (invite plus resends) and **50 per manager per hour**, in the
`invite:` / `invite-by:` namespaces of `login_attempts`. `app/login.html` sets
`<meta name="referrer" content="no-referrer">` (and `/login.html` the header), because its own
favicon/logo requests start before the script can strip the token from the URL.

### Browser-generated passwords

Every form where a person chooses a password (signup, invite/reset on `app/login.html`, and Shield
signup on `app/spyshield.html`) has a **Generate** button: 20 characters from a 70-symbol set via
`crypto.getRandomValues` with rejection sampling (~122 bits). It is generated in the page, never
written to localStorage, sessionStorage or a cookie, shown in clear with a Copy button so it can be
saved to a password manager, and cleared from the field once the form succeeds. The server only
ever receives it as the password and stores its PBKDF2 hash.

Tenant management (`GET/PATCH/DELETE /tenants`) is platform-operator work and stays `requireAdmin`
— a tenant admin manages the people in its workspace, not the set of workspaces. The one exception
is deleting its *own* workspace, below. `DELETE` carries
its "has no members" condition inside the SQL (`deleteEmptyTenant`), so a workspace can't be
removed by a signup racing between the check and the delete.

### Deleting users and workspaces

Four routes, from cheapest to most destructive. Every one that removes a person or a workspace that
still has people in it **re-checks the caller's password** (a session alone is not enough: a cookie
left open on a shared machine would otherwise suffice to destroy a tenant).

| Route | Who | What goes |
|---|---|---|
| `POST /account/delete` `{password}` | the signed-in user | their own account; refused (409) while they manage a workspace others use; their tenant too if they were its last member |
| `DELETE /users/:id` `{password}` | `admin`, `tenant_admin` (own tenant, never a platform admin -- `assertManageable`) | that user's row, sessions, the API keys they minted, reset/invite tokens, MFA recovery codes; the tenant too if it is left empty. Yourself is refused (409) -- use `/account/delete` |
| `DELETE /tenants/:id` | `admin` | an **empty** workspace only (cleanup) |
| `POST /tenants/:id/delete` `{password, confirm_name}` | `admin` for any workspace but the one they sign in through; `tenant_admin` for its own (others are 404, not 403) | the whole workspace: every member and their credentials, all sessions and API keys in it, `tenant_settings` (BYOK/Torq secrets), lockout rows for member emails, the tenant row. `confirm_name` must equal the workspace name exactly. Refused (409) if any member holds `admin` |

The workspace delete runs as **one D1 batch** (`deleteTenantCascade`), so it can't half-finish and
nobody can be invited in between the member delete and the tenant delete. `settings_audit` is kept
(opaque ids only). When the caller deleted their own workspace, the response also clears their
cookie.

**The authorisation rules are part of the delete itself, not a read before it.** The route checks
against a snapshot, then awaits the password check, so a promotion could land in between. Every
statement in a workspace delete carries `AND NOT EXISTS (… a member with "admin" …)`. Every
statement in a managed-user delete carries a guard that the target is still in the expected
tenant and, for a tenant admin, still not a platform admin. A change that slips in makes the batch
a no-op (409), not a bypass.

**Rate-limit rows go too.** `login_attempts` keys derived from the account (`<email>`,
`reset:<email>`, `invite:<email>`, `invite-by:<user id>`, `reauth:<user id>`, see
`loginAttemptKeysFor`) are deleted with it, in every deletion path.

**Password re-checks are budgeted**: 5 wrong passwords per user per 15 minutes under
`reauth:<user id>`, then 429 with `Retry-After`. This key is separate from the login lockout, so a
stolen session can't use these routes as a password oracle, and can't lock the owner out of
signing in either. `/account/delete` goes through the same check.

**Historical passwordless accounts** receive 409 until password setup is completed
through the normal reset flow. `/profile` reports `password_setup_required`, and
the settings page hides the password-gated controls until then.

The same batch writes a **`tenant_deletions` tombstone** (tenant id and name, member count, actor,
time -- no member emails). Product data in other services' D1 databases (secops-api, council-api,
automations-api, the SecOps portal) is keyed by `tenant_id` and stops being reachable as soon as the
batch commits: no session or key can resolve to that tenant again, and tenant ids are random and
never reused. **It is not yet physically purged there.** `GET /tenant-deletions` (platform admin)
lists the pending queue (oldest first, uncapped; `?include_purged=true` for everything), and
`POST /tenant-deletions/:id/purged` stamps `downstream_purged_at` once an
operator has purged the downstream rows. Automating that fan-out is in
`docs/plans/cspm-devsecops.md` §6. Mail mailboxes in mail-api (`owner_user_id`) are likewise not
yet cleaned up automatically.

UI: the settings page has a **Danger zone** under Profile (Delete my account; Delete this workspace
for a tenant admin), a **Delete** button per user in Users, and **Delete workspace** per non-empty
workspace in Workspaces (platform admin). All of them go through one dialog that collects the
password and, for a workspace, the typed name.

### Finer actions

Grants can name more than `read`/`write`. The extra actions are deliberately few, and each maps to
an operation that already exists and costs something materially different:

| Action | Surfaces | What it gates |
|---|---|---|
| `execute` | `secops`, `automation` | Running a workflow — `POST /runs`, `POST /automations/:id/runs` |
| `deliberate` | `council` | `POST /council/deliberate`, the one route that spends model tokens per call |

A role's `write` entry expands to **every** action on that surface, so the matrix stays on
read/write and adding an action never requires editing it. The granularity is expressible where it
matters: an API key can hold `secops:execute` **without** `secops:write`, so a CI bot can run
workflows it cannot rewrite. `canAccess()` routes through the same grant expansion, so roles and key
scopes share one definition rather than two that can drift.

One implication rule: any grant on a surface implies `read` (you can't run what you can't see).
Everything else is exact — `execute` never confers `write`.

### Tenancy

`tenantFilter(auth)` returns `null` for a cross-tenant operator (meaning "every tenant") or the
caller's own `tenant_id` otherwise, and store functions take it directly so the scoping decision
is made once rather than re-derived at each call site.

**Cross-tenant settings writes are audited.** `PATCH /settings` accepts a body `tenant_id`, so a
platform operator can edit another tenant's Council BYOK keys, Torq config and environments. Every
write records who changed whose settings (flagged when cross-tenant) in `settings_audit`, readable
at `GET /settings/audit`. It stores only the key *names* that changed — never values, since an
audit trail that copied the secrets it exists to protect would be worse than none.

**The rule that prevents IDOR — follow it on every new route:** pass `tenantFilter(auth)` *into
the store lookup* so the tenant becomes part of the query, rather than fetching by id and then
checking ownership afterwards. A miss in the second style returns another tenant's row; a miss in
the first returns nothing. This holds today across `/workspaces/:id` (reads **and** the
`/context`, `/tasks`, `/tasks/:taskId` writes), `/automations/:id`, `/council/sessions/:id`,
`/api-keys/:id` and `/indicators/:id`. A by-id route that does not take a tenant filter should be
treated as a bug unless it is deliberately admin-only.

Rows owned by the platform rather than a customer use the sentinel tenant `"system"` — notably
feed-sourced threat indicators (URLhaus/ThreatFox and the machine-ingest endpoints), which are
shared with every tenant, whereas analyst-authored IOCs from `POST /indicators/custom` are
attributed to their author's tenant and visible only to it.

## Where enforcement actually happens

Enforced in each backend handler, never only in the UI — a hidden button is not access control.

| Service | How |
|---|---|
| `secops-api` | Per-route `requireSurfaceAccess(..., "secops", read\|write)` |
| `council-api`, `automations-api` | Blanket `app.use("*")`; `need` derived from HTTP method |
| `secops-portal` | Blanket, with an explicit bypass for machine ingest (`/ingest/torq/*`, `/ingest/misp/indicator`) which authenticate by their own ingest API keys |
| `auth-api` | `authenticate()` plus `requireAdmin` / `requireSettingsManager` / `requireKeyManager` |

Because `need` is derived from the HTTP method, a `GET` is only ever checked as `read` — so a
create-if-missing handler on a GET would let a read-only role write. `GET /council/chat` and
`GET /workspaces/main` therefore persist only for callers who can actually write.

`threatops-api`, `dataops-api`, `govops-api`, `aiops-api`, `finops-api` and
`legacy-monolith-api` have **no enforcement at all**. They are also **not deployed** and not in
`deploy-workers.yml`'s matrix, so this is a tripwire rather than a live gap — adding one to that
matrix without wiring `shared/auth` first would expose it. `threatops-api` in particular reads
`tenant_id` from a caller-supplied query parameter and returns every tenant's rows when it is
omitted.

## API keys

Managing keys (create/list/revoke) requires `admin`, `tenant_admin`, `enterprise_customer` or the legacy `customer`, so a read-only
trial account cannot mint a credential.

**Who sees and revokes which key.** User managers (`admin`, `tenant_admin`) see and can revoke
every key in their tenant — that is how a workspace cleans up after someone. Everyone else sees and
revokes **only keys they minted** (`created_by_user_id`). The ownership condition is part of the
revoke lookup itself, so a colleague's key answers 404 exactly like one that doesn't exist. Legacy
keys with a null owner are therefore manager-only.

**Scopes.** A key carries a set of concrete `"<surface>:<action>"` grants (see `Grant` in
`permissions.ts`). `POST /auth/api-keys` accepts `scopes: ["secops:read", "council:*"]`; `*` is
input sugar that is expanded at creation, so only concrete grants are ever stored and nothing at
request time reasons about wildcard overlap. `write` always implies `read`. Omitting `scopes`
mints a key with everything the creator currently holds. **A scope you don't hold is rejected with
403** — a key can never be minted above its creator.

Enforcement is two gates in `requireSurfaceAccess`, both of which must pass: the identity's
`roles`, and — for a scoped key — its `grants`. The narrower wins, so a key whose roles permit
writing but whose scopes say `secops:read` is refused a write.

**Expiry.** Keys default to **90 days**. `expires_in_days` may be set (1–365) or explicitly
`null` for a non-expiring key; an expired key is rejected at authentication with
`"api key expired"`.

**Ownership and revocation.** Every key records `created_by_user_id`. At authentication the api-key
branch loads that user and rejects unless they are `active`, then clamps the key's grants to the
owner's *current* roles — so **demoting the owner narrows the key, and disabling them kills it,
without anyone having to revoke it by id**. Disabling a user via `PATCH /users/:id` also marks
their keys revoked, so they don't linger looking live in `GET /api-keys`. `last_used_at` is stamped
best-effort on each use and never fails the request.

Keys created before ownership tracking have a null `created_by_user_id` and fall back to their
stored `roles`; there are none in production, but the path is defined.

## Configuration

`JWT_SIGNING_SECRET` must be set **identically on every backend Worker** that binds `AUTH_DB`, or
a session signed by one won't verify on another. Set via `wrangler secret put`, never committed.
The retired Access route, issuer configuration and RSA verifier are removed from
this branch. Deployment and exact legacy Cloudflare app retirement are recorded
in `security/authentication-review.md`.

## Authentication review changes

Failed-attempt counters use an atomic SQLite upsert. A valid password no longer
clears the MFA budget: it is cleared only when all required factors succeed. MFA
challenge tokens are bound to the current password fingerprint, so password resets
invalidate them; outstanding legacy unbound challenges require signing in again.
Session identities are checked against persisted user/tenant bindings, malformed
expiry values fail closed, and malformed/empty session cookies are rejected.
Recovery-code redemption uses a conditional update, so one code cannot succeed
twice under concurrent requests. Existing password formats and normal session
tokens remain compatible.

Replace old recovery codes in Settings > Multi-factor auth with a fresh password and authenticator code. New codes use 256 random bits; replacement invalidates the old set and other sessions without disabling MFA.

Authenticator time steps are redeemed atomically once per account and current seed, including enrollment and recovery-code replacement. Reusing a code requires waiting for the next displayed code; the ±30-second verification window is unchanged.

## Native post-quantum application token profile

The production strict `AUTH_TOKEN_PROFILE=ML-DSA-87` profile signs session/MFA tokens with native FIPS 204 ML-DSA-87. Session signatures stay in D1; the browser receives a compact random handle. Only auth-api needs the private key. Production cutover completed on 2026-10-18 and live signatures/authentication were verified; public TLS still uses classical certificates. See [the FIPS readiness matrix and rollout](security/fips-readiness.md), including FIPS 205 and module-validation limits.
