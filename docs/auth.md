# Authentication and authorization

How a caller proves who they are, and what that gets them. Code lives in
`services/shared/auth/` (`crypto.ts`, `store.ts`, `middleware.ts`, `permissions.ts`), shared by
every backend Worker; `auth-api` is the only service that *writes* to `AUTH_DB` — everyone else
verifies against it locally rather than calling out on each request.

## Read this first: backends are on the public internet

No `services/*/wrangler.toml` declares `routes`, and none sets `workers_dev = false`, so every
backend Worker is published at `<name>.<subdomain>.workers.dev` and is directly reachable by
anyone. The repo's own config depends on this — `secops/soc-monitor/worker/wrangler.toml` points
`COUNCIL_API_URL` at `https://council-api.basyrix.workers.dev`.

**Consequence:** whatever the matrix grants the `guest` role is granted to the open internet.
Do not reason about backend permissions as "defence in depth behind the frontend proxy". (The
proxy wouldn't help regardless: `frontends/shared/frontend.js` matches `apiRoutes` and returns
`service.fetch(request)` *before* `requirePageAccess` runs.)

## Three ways to authenticate

| Path | Who | Mechanism |
|---|---|---|
| Password login | Anyone with an account | `POST /auth/login` → PBKDF2 verify → session JWT in an `HttpOnly; Secure; SameSite=Lax` cookie on `.basyrix.com`. TOTP MFA if enabled (below). |
| Cloudflare Access | The platform admin | `GET /auth/access-login` behind an Access app with a One-Time-PIN policy (see `cloudflare-access-setup.md`). Issues the *same* session cookie, so nothing downstream cares which path was used. No password is ever set for these accounts. |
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

PBKDF2-HMAC-SHA256 at **75,000 iterations**. The iteration count is stored in the hash string
itself (`pbkdf2:<iterations>:<salt>:<hash>`), so older hashes keep verifying, and any hash below
the current target is transparently upgraded on the next successful login (`needsRehash()` +
`POST /login`) rather than requiring a mass reset. `needsRehash()` is one-directional: a hash
minted at a *higher* count than today's target is stronger and must never be downgraded.

**75,000 is well below OWASP's 600,000 recommendation for this algorithm, and that is a hosting
constraint, not a preference.** The Workers CPU budget is what caps it, and the ceiling has been
measured directly against production rather than estimated. Because `verifyPassword()` uses the
count baked into each stored hash, seeding accounts with hashes at known counts and logging in
turns each into a probe of the real budget:

| Iterations | Result |
|---|---|
| 40,000 – 100,000 | login completes |
| 110,000 and above | 500, every time, reproducibly |

That boundary is the Workers **Free** plan's 10ms-per-request CPU limit. 75,000 sits ~32% below the
first observed failure; the margin is deliberate, because CPU time varies with colo and load and an
intermittent 500 on *login* locks people out — a far worse failure than the ~1.2× cracking
resistance given up by not running at 90,000.

**To reach 600,000, upgrade the Workers plan.** 600k needs roughly six times the Free plan's entire
per-request budget, so no code tuning gets there. Re-run the probe above after any plan change.

This limit was found the hard way. 600,000 was set on 2026-08-08 from a Node benchmark plus an
assumption that the account was already on Workers Paid, and it took down signup completely for
three days —

- `POST /signup` 500'd on every attempt, and because the tenant is written before the user it also
  stranded an empty workspace each time (14 accumulated);
- `POST /login` was unaffected, because `verifyPassword()` uses the iteration count baked into each
  stored hash, and every stored hash was still at 40,000;
- the rehash-on-login path — the one place the failure would have surfaced — swallows errors by
  design so a rehash can never block a login, so it stayed silent. **The tell was that after three
  days of logins, zero accounts had been upgraded past 40,000.**

Do not raise this from a local benchmark: `wrangler dev` does not enforce the CPU limit, so 600k
passes locally and still dies in production. To raise it, confirm the account's Workers plan and
CPU limit, deploy the higher value, then verify both that a real signup succeeds and that a login
upgrades a stored hash past 40,000. 210,000 (set 2026-07-26) was never exercised in production and
is an untested value, not a known-safe one.

### Post-quantum posture ("Q-day")

**Iteration count and quantum resistance are orthogonal, and it is easy to conflate them.** Raising
PBKDF2 iterations defends against *classical* GPU/ASIC cracking of a leaked hash database. It has
essentially nothing to do with Q-day.

Everything this platform relies on for its own credentials is symmetric or hash-based, and none of
it is broken by Shor's algorithm — the attack that breaks RSA and elliptic-curve cryptography. The
applicable quantum attack is Grover's, a quadratic speedup on brute-force search, which halves the
effective security level:

| Primitive | Used for | Post-quantum standing |
|---|---|---|
| PBKDF2-HMAC-SHA256, 256-bit output | password hashing | 128-bit margin under Grover — fine |
| HMAC-SHA256 (HS256) | session + MFA-challenge JWTs | 128-bit margin **provided the secret is ≥256 bits** |
| SHA-256 | API-key and recovery-code hashing | 128-bit margin under Grover — fine |
| TOTP (HMAC-SHA1) | MFA codes | not a confidentiality primitive; 6 digits for 30s is the real bound |

So the one place a quantum adversary changes anything is **secret length**, which is why
`hmacKey()` refuses a `JWT_SIGNING_SECRET` shorter than `MIN_SIGNING_SECRET_LENGTH` (32 chars). The
supported generator — `.github/workflows/set-jwt-secret.yml` — emits `openssl rand -base64 32`,
i.e. 32 random bytes / 44 characters, which clears it. The guard exists to catch a hand-set
placeholder, which would otherwise weaken every session token on the platform with no symptom.

Two genuine Q-day exposures are **not** in this codebase and can't be fixed here:

- **TLS key exchange** is the real harvest-now-decrypt-later risk. That is Cloudflare's edge, and
  Cloudflare already offers hybrid post-quantum key agreement; it is a zone setting, not our code.
- **Cloudflare Access tokens** are RS256 — classically Shor-vulnerable — but they are Cloudflare's
  tokens, short-lived, and verified against their JWKS. Out of our hands.

The honest summary: the password KDF's weakness here is **classical, not quantum**, and the fix for
it is the Workers plan, not a different algorithm. Memory-hard KDFs (Argon2id, scrypt) do not help
under a 10ms CPU budget — they consume the same budget, and a WASM build would be slower than
native WebCrypto PBKDF2 for equivalent work. The durable answer to offline cracking is to stop
relying on password entropy at all: MFA (already built) blunts it today, and WebAuthn/passkeys
would remove the crackable secret entirely.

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

**Cloudflare Access accounts cannot enroll** (409). That login path never checks `mfa_enabled_at`,
so enabling it would set a flag with no effect — and with no password, `POST /mfa/disable` could
never turn it back off. Access already provides its own second factor via One-Time PIN.

## Roles and surfaces

Six surfaces — `secops`, `council`, `automation`, `deceng`, `atlas`, `mail` — and two access
levels stored in the matrix, `read` and `write`. The matrix in
`services/shared/auth/permissions.ts` is the single source of truth:

| Role | secops | council | automation | deceng | atlas | mail |
|---|---|---|---|---|---|---|
| `admin` | write | write | write | write | write | write |
| `tenant_admin` | write | write | write | write | write | — |
| `customer` | write | write | write | write | write | — |
| `demo` | read | read | read | read | read | — |
| `atlas` | read | — | read | read | write | — |
| `soc` | — | — | — | — | write | — |
| `guest` | — | — | — | — | read | — |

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
- **`tenant_admin` manages users inside its own tenant only.** Product access matches `customer`;
  the difference is the identity API, not the matrix — see below.
- **Neither is self-service.** `isAssignableRole()` rejects both by construction, so they can only
  come from the first-user bootstrap or from an existing manager via `PATCH /users/:id`.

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

Tenant management (`GET/PATCH/DELETE /tenants`) is platform-operator work and stays `requireAdmin`
— a tenant admin manages the people in its workspace, not the set of workspaces. `DELETE` carries
its "has no members" condition inside the SQL (`deleteEmptyTenant`), so a workspace can't be
removed by a signup racing between the check and the delete.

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

Managing keys (create/list/revoke) requires `admin` or `customer`, so a read-only trial account
cannot mint a credential.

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
`ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` gate `/auth/access-login`, which returns a clear 500 until
both are filled in.
