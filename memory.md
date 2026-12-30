## 2026-11-20: Zero Trust tried and removed (owner decision)

Owner put the internal apps behind Cloudflare Access (PR #93), then decided the same day it was excess on top of the existing password + MFA + RBAC auth and asked for it to be stripped out "for later". The in-Worker verifier, per-app AUD vars and docs were reverted, and the Access applications, policies and the "Basyrix internal staff" group were deleted after the revert deployed. Team domain `basyrix.cloudflareaccess.com` still exists on the account. Do not reintroduce Access without the owner asking; the working code is in git history (commits 9f288a5, b2fcb5f).

Same change: Cloudflare Turnstile now also guards every password-reset request and, after 2 wrong passwords for an address, login (`captcha_required`; widgets on login.html and spyshield.html; the delete-account page and the Android app point to the web sign-in). See docs/auth.md "Signup abuse limits".

## 2026-11-20: Signup limits per email domain and mailbox; backend workers.dev hostnames off

Live check (read-only, auth D1): 5 accounts, none from the pentest domain; no orphan sessions, API keys, tenants, mail memberships, Shield scans or devices. The same actor (`@pentest-auto-002419.org`, random local parts) came back on 2026-11-19 13:47-13:49 UTC and tried login and password reset against the deleted addresses: no session, reset token or account was issued. Signup gate (`services/auth-api/src/signup-guard.ts`, shared by both signup routes, after Turnstile) now also: refuses built-in disposable domains and `SIGNUP_BLOCKED_DOMAINS` (wrangler var, plain entry covers subdomains, `*` wildcard; set to the pentest domain), refuses domains that cannot receive mail (DoH MX/A check, null MX = refused, resolver error = allowed), spends a per-domain budget (3/day, 10/30 days; shared webmail like gmail.com exempt; `SIGNUP_MAX_PER_DOMAIN_*` override) and a per-mailbox budget (3/day, folding case, `+tag`, Gmail dots; key purged on account delete via `signupMailbox()` in shared store). Domain budgets survive deletion on purpose. Signup emails are stored lower-cased. Larger teams join by manager invite, which no budget limits. `workers_dev = false` on auth-api, mail-api, council-api, secops-api, automations-api(-rs) and operate-api (reached only via service bindings) so the zone WAF/rate-limit rules can no longer be skipped; secops-portal, spyshield-api(-rs) and secops-data-rs keep workers.dev for machine clients behind their host guards. Deployed to production 2026-11-20 (PR #93).

## 2026-11-20: Shield agent downloads

Windows agent and browser extension are published by `release-shield-agents.yml` to R2 `downloads/agents/` and offered on the Shield page ("Your computer and browser") and `/protection` (per-platform install steps after a device credential is created). Metadata is public; the files need a signed-in, approved account. Pending accounts are refused by the endpoint API as well. Unsigned previews: needs a code-signing certificate and a Chrome Web Store listing before general release. No release has been run yet.

## 2026-11-20: SOC monitor leftovers removed; SecOps backend lives in services/secops-portal

Owner asked to scrap the SOC monitor and keep only the sandbox. The live SecOps backend Worker (still named `secops-portal`, still bound by the secops, labs, spyshield and secops-data Workers) moved from `secops/soc-monitor/worker` to `services/secops-portal`. The unused FastAPI backend, the React dashboard, schemas, infrastructure, dev scripts and planning files were deleted along with their CI jobs (`python-backend`, `secops-dashboard-frontend`) and the Python dependency audit. Docs that describe the live Worker moved to `docs/secops-portal/`. `secops/sandbox` is untouched. Older entries below that mention `secops/soc-monitor` describe that history.

## 2026-11-17: Community, customer connectors and paid Atlas deployment

Feature branch `codex/community-platform`, draft PR #86. Adds the Rust Hub inside `secops-data`,
100 curated recipes (not 100 live-tested native collectors), connector setup/polling and an external
SDK, profiles/creator pages, immutable releases, forks, favourites, private drafts and pinned installs.
Paid Atlas role `atlas_pro` is admin-granted only: customer Azure connection, disabled-rule ARM
canonicalization, validate/what-if, expiring explicit confirmation and recorded status. Download files
remain available to generation-entitled accounts. Shared menu includes Atlas, Connections and
Marketplace; marketing has public catalog/community/creator/release and product pages.
SecOps also adds customer-connected Azure native KQL and tested, explicitly enabled local scheduled detections.
See `docs/community-atlas-rollout.md` for exact coverage, quotas, secret provisioning and release gates.
Do not claim deployment, live provider certification, full Kusto or EDR parity from source tests.
PR #84 merged as 98748dcfe9eca3a005e81c03ca3760784fba9f6f; first platform deploy and CI passed.
Repository security now reports unpatched picomatch advisory GHSA-fc5q-39xc-vjpf; audit remains enforced.

## 2026-11-17: Signup hardening (CAPTCHA, email verification, pending = basic access)

After an automated test created 21 accounts on 2026-11-14 (cleaned up), both self-service signups (`POST /auth/signup`, `POST /auth/signup/spyshield`) now: check Cloudflare Turnstile server-side (fails closed: 503 without `TURNSTILE_SECRET_KEY`), spend a per-network budget shared by both routes (3/hour, 10/day; IPv6 bucketed by /64), create the account `pending` with `email_verify_required`, and email a confirmation link (`/login?verify_token=`, redeemed by POST /auth/verify-email, resend at POST /auth/verify-email/resend). Login refuses unconfirmed accounts. Pending accounts can sign in but the middleware clamps them to the `pending` role: Shield basic plan + read-only Atlas, no mail, no Family Shield, no API keys, settings, users or workspaces; approval (PATCH /users/:id status active) grants the requested role (`spyshield` for Shield signups). Sessions: 30 new per network per hour, max 10 live per account (3 while pending). Accounts holding only Shield/Atlas roles (`BASIC_ONLY_ROLES`) have no Settings page or links. The bootstrap first user is exempt from CAPTCHA and verification. Cloudflare (2026-11-17, owner approved): Turnstile widget "Basyrix signup" (managed, domain basyrix.com) created; its secret is the auth-api Worker secret TURNSTILE_SECRET_KEY and its site key is TURNSTILE_SITE_KEY in wrangler.toml. Zone basyrix.com (Free plan) now has a rate-limit rule (POST to the auth signup/login/verify/reset paths: 6 per 10s per IP, block 10s) and a WAF custom rule blocking /auth/signup, /auth/signup/spyshield and /auth/verify-email/resend from known bots or without a Basyrix page Origin. The Android app no longer signs up natively: it opens spyshield.basyrix.com/#signup. Zone rules do not cover *.workers.dev hostnames.

## 2026-11-12: Atlas multi-SIEM engine and Coverage

Branch `ccr-dc57d02d-28niig`. The Atlas detection engine compiles one spec to Sentinel, Splunk (CIM SPL + savedsearches.conf), Elastic (ES|QL + Kibana rule) and Sigma (rule + 2.0 correlation); backends are listed in `soc-response-atlas/engine/registry.ts`, Sentinel is primary (authored specs must compile there), others fail closed with a reason. New public page `/coverage` + `/api/coverage.json` (`scripts/build-coverage.ts`, extractor `engine/sources.ts`): paste a table/index/data-stream inventory, get fires / likely (inferred) / cannot / unknown per technique, a ranked onboarding list, Navigator export, Council and Mail hand-offs. Technique pages list each SIEM's required sources and hand off to Council/Auto/Mail. SecOps lab technique chips link to the Atlas parent technique. Generated SPL, ES|QL and Sigma are covered by string-level tests only: none has been run in Splunk, Kibana or sigma-cli yet. No employer or client tenant data is used anywhere in Atlas; sample estates are fictional.

## 2026-10-18: Mail PQ implementation, release gated

The mail PQ migration is implemented on `feat/mail-pqc-envelopes`, not activated
in production. See `docs/security/mail-pqc-protocol.md` for exact scope and gates.
The new profile uses HPKE ML-KEM-1024 / HKDF-SHA512 / AES-256-GCM, ML-DSA-87,
client-encrypted files/subjects/drafts, possession plus fresh MFA enrollment,
signed rotation/suspension, encrypted recovery vaults and legacy migration.
Pinned NIST vectors and independent OpenSSL/workerd/browser checks are included.
The browser signature dependency reports self-review, no independent audit and
no constant-time claim. Independent review, full provider canary and retention
verification are outstanding. `MAIL_PQC_ENABLED` and `MAIL_PQC_STRICT` stay false.
Do not label production mail upgraded or FIPS validated from this branch.

## Production cryptography rollout (2026-10-18)

Owner explicitly requested production deployment. PR #64 merged as 809f5a09cf9c4b40e0a999d2e83706ff4070ad15. All eight API Workers and ten frontends deployed; strict ML-DSA-87 session/MFA profile is active across all eight auth consumers. Only auth-api holds the private key; existing JWT_SIGNING_SECRET was preserved because CSPM storage can depend on it. Independent production signature verification passed in run 39165546127. Public signup, MFA, recovery/replay, all eight auth consumers, logout/revocation and Access removal checks passed; disposable account deleted. See docs/security/production-mldsa-deployment.json and fips-readiness.md. No WAF protection was disabled. Native SLH-DSA remains unsupported; public ECDSA certificates and missing module attestations prevent whole-system FIPS/PQ compliance claims. New mail passcodes contain 256 random bits, with legacy decryption compatibility.

# memory.md — Basyrix-Decision-Engine

Current auth direction (2026-10-18): the user explicitly retired Cloudflare Access
login with no replacement break-glass path. The feature branch removes the route,
RSA verifier, issuer variables and UI link. Existing custom password/session/MFA/API
key authentication remains. Older Access entries below are historical, not setup
instructions. See docs/security/authentication-review.md for rollout status.

Last updated: 2026-10-05. Persistent source of truth for any assistant or engineer continuing work on this repository.

## Product direction

Basyrix is a **governed operations automation product suite**, not a consultancy and not a collection of unrelated dashboards.

The main go-to-market product and **MVP 1** is:

# Basyrix Decision Engine SecOps

Its purpose is to reduce alert fatigue, repetitive triage, cognitive load, and operational burnout. It augments SecOps analysts and operations teams. It does not replace them.

Primary customer promise:

> Reduce the noise. Add the context. Automate the toil. Keep people in control.

Supporting line:

> Automate the toil. Amplify the team.

The broader Basyrix architecture remains multi-domain, but DataOps, FinOps, GovernanceOps, general CloudOps, hybrid CMDB discovery, and infrastructure optimisation must not delay the SecOps launch.

Detailed MVP scope, launch gates, and TODO:

- `docs/mvp1-go-to-market.md`
- `prompts/claude-code-mvp1.md`
- `prompts/codex-mvp1.md`

## Design system (all surfaces)

Every Basyrix surface (basyrix.com Shield home, /enterprise, Shield scanner, God's Eye, SecOps, Decision Engine, Hyper-Automation, Council/chat, settings, mail, Atlas) follows the rules in `CLAUDE.md` -> "Design system and UI rules": the 20 vibecoded anti-patterns to avoid and the 20 UX laws. `design/tokens.css` is the one palette and type stack, inlined into each `app/` page between `basyrix-tokens` markers (the CSP blocks external stylesheets). CI job "Design rules" runs `node scripts/check-design-rules.mjs`. Icons are the custom Basyrix set in `design/icons/icons.json` (generated into every surface by `scripts/build-icons.mjs`; Lucide and emoji icons are gone). The enterprise page's product visuals are looping clips recorded from the real apps by `scripts/capture-product-media.mjs`.

## Auth and authorization status

Phase 1 of the custom auth hardening is complete on `main`: anonymous callers now resolve to `kind: "guest"` with `roles: ["guest"]` instead of the old fail-open admin/dev identity, `AUTH_REQUIRED` has been retired, `services/shared/auth/permissions.ts` is the single role/surface matrix, signup supports only `customer`, `demo`, `atlas`, and `soc` self-service roles, and the first-user bootstrap remains the only normal-signup path to `admin`.

Phase 2 route-level role enforcement is complete and CI-verified across the four backend services in scope:

- `services/secops-api/src/index.ts`: every route except `/health` authenticates and calls `requireSurfaceAccess(..., "secops", ...)`; `POST /decisions` and `POST /runs` require write, other SecOps API routes require read.
- `services/council-api/src/index.ts`: every route except `/health` is behind the Council surface guard; GET routes require read, mutating routes require write.
- `services/automations-api/src/index.ts`: every route except `/health` is behind the Automation surface guard; GET routes require read, mutating routes require write.
- `secops/soc-monitor/worker/src/index.ts`: human-facing SecOps portal routes are behind the SecOps surface guard; `/ingest/torq/*` and `/ingest/misp/indicator` keep their existing machine-to-machine API-key checks. The indicator council-review route forwards the caller's cookie/authorization/x-api-key headers to Council API so Council's new guard sees the same caller.
- `services/council-api`, `services/automations-api`, and `secops/soc-monitor/worker` now also declare `AuthEnv`, bind the shared `AUTH_DB` D1 database, and document the required `JWT_SIGNING_SECRET` secret. Without this, the guards would compile but fail at runtime.

Phase 3 tenant-scoped D1 isolation is complete and CI-verified on `main`:

- `services/secops-api/src/engine.ts` now stores `tenant_id` on audit rows, adds a guarded `ALTER TABLE` migration for existing D1 tables, filters `listAudit(...)` in SQL, and evaluates `controlStatus(...)` against the requested tenant instead of reading global evidence. `services/secops-api/src/index.ts` passes `tenantFilter(auth)` into audit/compliance reads and stamps writes with the authenticated tenant.
- `services/council-api` now stores `tenant_id` on `council_sessions`, `workspaces`, and `chat_threads`. The default singleton IDs are tenant-qualified (`main:<tenant_id>`) so tenants no longer share Council's default workspace/chat thread. Admin/cross-tenant reads pass `null`; normal users are scoped to their own tenant.
- `services/automations-api` now stores `tenant_id` on `saved_workflows` and `workflow_runs`; all list/get/update/delete/run-history paths take an explicit tenant filter.
- `secops/soc-monitor/worker` keeps `indicators` and `feed_sync_state` as shared reference/feed data, but tenant-scopes `dashboard_events`, `workflow_results`, `council_reviews`, and summary counts. Machine ingestion still uses API-key auth and stamps tenant from payload metadata; human dashboard reads use `tenantFilter(auth)`.
- Fake-D1 test harnesses were updated for the new `tenant_id` columns, guarded `ALTER TABLE` statements, and tenant-aware bind positions. New store/SQL-boundary tests prove tenant A cannot read tenant B for SecOps audit/control evidence, Council main workspaces, Automation workflows, and SecOps portal dashboard data.

Verification: GitHub Actions CI run 157 passed the complete 12-job matrix before PR #8 was merged, including `npm run typecheck` and `npm test` for SecOps API, Council API, Automations API, and the SecOps Portal Worker, plus both frontends and Atlas. CI caught and fixed tenant-main alias handling, the SecOps Portal tenant default, stale Fake-D1 query matching, and outdated frontend navigation expectations. The verified fixes were squash-merged to `main` as `f50a27e03466d011cf3142ac52cf2d05668aa7de`.

Phase 4 frontend gating and Atlas Worker conversion are complete and CI-verified on `main`:

- `frontends/shared/frontend.js` now resolves `/auth/me` through the `AUTH_API` service binding before serving product page shells and checks the shared `canAccess(..., surface, "read")` permission matrix. API routes still pass through to the backend services unchanged so Phase 2 remains the authoritative write/API gate.
- Auto, Council, SecOps, Decision Engine, and Atlas each declare their required surface. Unauthorized page-shell requests redirect to `app/access-denied.html` with code/surface/redirect context.
- `frontends/atlas` now wraps the SOC Response Atlas static build in a Cloudflare Worker with an `AUTH_API` binding and `atlas.basyrix.com/*` route; `soc-response-atlas` remains the static Astro source and build output provider.
- `.github/workflows/ci.yml` now runs `wrangler@4 deploy --dry-run` for all five frontend Workers, building Atlas assets first for the Atlas matrix entry. `.github/workflows/deploy-frontends.yml` now deploys Atlas alongside Auto/Council/SecOps/Decision Engine using Wrangler v4 and triggers when `soc-response-atlas/**` changes.
- Cloudflare Workers Assets must run the Worker before static assets for page-level auth to work. All five frontend `wrangler.toml` files use `run_worker_first = true`; the earlier selective array form did not reliably gate exact static matches such as `/`, `/automation`, and `/council` in production.
- `frontends/shared/frontend.js` serves canonical asset paths after auth (`/index.html` -> `/`, `*.html` -> extensionless) to avoid Cloudflare asset canonicalization creating 307 loops after an allowed page request.
- PR #9 passed the expanded 17-job CI matrix before merge, including backend services, app frontends, SOC Response Atlas build/typecheck, and all five frontend Worker dry-runs. It was squash-merged to `main` as `61bf3da5debcd28ee5dc2cac42cc1695d83635d1`. Follow-up live fixes landed on `main` after cache permissions were added: boolean Worker-first asset routing, Wrangler v4 deploy/dry-run pinning, canonical page asset serving, and targeted HTML cache purge in the frontend deploy workflow.

Live auth verification after Phase 4 deployment is complete: a disposable `soc` account is blocked from Auto, Council, SecOps, and Decision Engine roots/aliases with 302 redirects to `access-denied.html?code=403`, while the same `soc` account can load Atlas. A disposable `demo` account can load all five read surfaces with final HTTP 200 and no redirect loops.

Phase 5 account approval and unified profile/settings is complete on `main` and live-verified:

- PR #10 passed CI run 188 across the full matrix, including the newly added `auth-api` worker job, and was squash-merged as `dd98c50da096ae4ad43de4f6a66a45f9c270f657`.
- Every non-bootstrap self-service signup now creates a `pending` user with `roles: ["pending"]`, stores the requested role, returns HTTP 202, and does not issue a session cookie. This applies to `soc`, `demo`, `customer`, and `atlas`; there are no role exceptions.
- Login and session authentication both require the current user row to be `active`. Pending and disabled accounts cannot use stale cookies; role/status changes take effect on the next authenticated request.
- Admin APIs now support listing users and approving/disabling/updating account roles through `/auth/users`; customer/admin settings APIs live under `/auth/settings` and store tenant-scoped settings in `tenant_settings`.
- A shared frontend `/settings` / `/profile` route is served from `frontends/shared/frontend.js` across Auto, Council, SecOps, Decision Engine, and Atlas. It centralises account approvals, customer profile JSON, environments, Torq/automation tool config, and Council BYOK/model config behind one profile/settings wheel.
- Live smoke after deployment: a new disposable `soc` signup returned HTTP 202 with no `Set-Cookie`, `roles: ["pending"]`, `status: "pending"`, and `requested_role: "soc"`; login for that account returned HTTP 403 `account pending admin approval`. Unauthenticated `/settings` redirects to `access-denied.html?code=401&surface=profile`.

Phase 6 password reset and login attempt limiting is in progress on branch `codex/password-reset-rate-limit`:

- Uses the existing `AUTH_DB` D1 database only; it adds tables inside the current auth DB and does not create another Cloudflare D1 database.
- Adds login-attempt tracking keyed by normalized email with a hard maximum of five failed credential attempts before a 15-minute `429` lockout. Successful login clears the attempt bucket.
- Adds hashed one-time password reset tokens with 30-minute expiry, single-use semantics, invalidation of earlier outstanding reset tokens for the user, and revocation of existing sessions after a successful password reset.
- Adds API endpoints `/auth/password-reset/request` and `/auth/password-reset/confirm`. Reset requests return a generic 202 to avoid account enumeration; plaintext reset tokens are only returned when `DEBUG_RETURN_PASSWORD_RESET_TOKEN=true` for tests/staging until email delivery is wired.
- Adds reset UI in `app/login.html`.
- Pending/disabled accounts are not resettable, preserving the Phase 5 admin-approval gate.

Managers invite users: `POST /auth/users` (`requireUserManager`) creates an `active` account with the chosen role (default `demo`) and **no usable password** (sentinel `invite-pending:no-password-set`), then emails a single-use 72h invite token (a password reset token, accepted via `/password-reset/confirm`, landing on `/login?invite_token=`). The link is only returned to the manager when email delivery failed. `POST /auth/users/:id/invite` re-sends while still pending. A `tenant_admin` may only invite into its own tenant (foreign `tenant_id` is 403 before lookup) and never grant `admin`. API keys: managers see/revoke all keys in their tenant, everyone else only their own (`created_by_user_id`). Signup, invite/reset and Shield signup forms have a browser-only CSPRNG password generator. Details in `docs/auth.md`.

Email Sending (outbound) for `basyrix.com`: public DNS on 2026-10-03 shows the onboarding records (`cf-bounce.basyrix.com` MX + SPF, `cf-bounce._domainkey` DKIM, no wildcard), and a live password-reset email to the operator's address was received the same day, so outbound delivery is confirmed working end to end. Invite and reset emails reach any recipient (the account is on Workers Paid). See `docs/cloudflare-email-setup.md` step 1.

MFA is mandatory for new workspace accounts (2026-10-04): `users.mfa_required` is set by `/signup` and manager invites. Until enrolled, `/auth/login` returns an enrollment token (purpose `mfa_enrollment`, 15 min) instead of a session; `/auth/login/mfa-enroll` + `/confirm` set it up and mint the session. Required accounts can't disable MFA (409). Existing, Shield consumer and Access-only accounts are exempt. See `docs/auth.md` "Mandatory for new workspace accounts".

Account and workspace deletion (2026-10-05): managers can permanently delete a user (`DELETE /auth/users/:id`, password re-check, `assertManageable` scoping, never yourself). A tenant_admin can delete their own workspace, and a platform admin any workspace except their own (`POST /auth/tenants/:id/delete` with password + exact name), in one D1 batch. Refused if the workspace holds a platform admin. Each workspace deletion writes a `tenant_deletions` tombstone. Downstream services' tenant rows are unreachable from then on but **not yet purged**; `GET /auth/tenant-deletions` is the manual queue. Settings UI: Profile danger zone, per-user Delete, per-workspace Delete (this also fixed the Workspaces Rename/Delete buttons, which never had a click handler). See `docs/auth.md` "Deleting users and workspaces".

Cloud CSPM and DevSecOps (leaked API + database credentials, TI-powered dependency security for CI/CD) has a phased plan in `docs/plans/cspm-devsecops.md`. Nothing in it is built yet. It extends threatops-api (secret patterns, KEV/NVD) and adds a `services/posture-api` Worker. Every finding feeds SecOps situations; there is no standalone CloudOps UI.

Remaining auth follow-ups: automated downstream purge for deleted workspaces, invite/email verification, MFA/passkeys, account recovery, production email delivery for password reset links, richer customer settings validation, secret masking/rotation UX for BYOK/provider keys, and broader live regression coverage for approved customer/admin settings changes.

## Operational situations (MVP 1 P0, 2026-09-15)

The canonical `OperationalSituation` lives in the SecOps portal Worker, `secops/soc-monitor/worker/src/situations.ts`, persisted in that Worker's `situations` D1 table (`store.ts`). It is the record many alerts collapse into, and its `id` (`sit-…`) is also its `correlation_id`: every downstream call carries it, so an investigation joins across services on one value with no lookup table.

Rules that must be preserved:

- Grouping is deterministic and explainable, never model-based. `matchSituation()` checks, in order: exact duplicate (same normalised title, source systems and entities), shared entity (user/host/ip/domain/url/hash/incident/finding/case from `linked_records`), else open a new situation. Category alone never groups. Every decision appends a line to `grouping_reasons`.
- Correlation is tenant- and customer-scoped, runs on every alert at ingest (`/ingest/torq/dashboard-event`, `/ingest/simulate`), and only considers situations not closed and active within `SITUATION_WINDOW_HOURS` (default 24). Severity and confidence only ratchet up.
- AI sees only the bounded context packet (`situation-bridge.ts` `buildContextPacket`: capped lists, clipped strings, `source_ids` + `bounds` + `truncated` recorded). `POST /situations/:id/council-review` records the packet provenance on the review row (`subject_kind: "situation"`).
- The bridge into `services/secops-api` (`POST /situations/:id/decide` -> `/decisions`, `POST /situations/:id/run` -> `/runs`) forwards the caller's own credentials and sets `x-correlation-id` to the situation id; secops-api's shared auth middleware adopts that header, so its audit rows and the workflow result it pushes back to `/ingest/torq/workflow-result` (which links itself when `correlation_id` starts with `sit-`) all carry the situation id. secops-api itself was not changed and does not know what a situation is.
- The policy `triage` context is the analyst's explicit call or the latest Council review's, never invented, so a policy that needs `triage.decision` fails closed when nobody has made that call.
- `GET /metrics/relief` reports the launch metrics from stored facts only.

Portal Worker: `SECOPS_API` service binding plus `SECOPS_API_URL` fallback added to `wrangler.toml`; `frontends/secops` proxies `/situations` and `/metrics`. UI: Situations tab and Overview relief tiles in `app/monitor.html`, covered by Playwright in `app/test/monitor.spec.ts`. Worker suite: 121 Vitest tests (was 80).

Still open on this path: a single-model summary/KQL/next-action reasoner with a structured output schema, copying provider/model/prompt version from council-api's session onto the review row, a case record, an indicators-in bridge, assets and sandbox-job links, and a dedicated investigation page with approval state and the engine audit timeline.


## MVP 1 operating model

```text
alert / event / suspicious artefact
  -> deduplicate and correlate
  -> enrich with identity, asset, threat-intelligence, and sandbox context
  -> AI summary, prioritisation, KQL, and recommended next action
  -> deterministic fail-closed policy gate
  -> human approval where required
  -> Hyper Automation workflow
  -> audit, compliance, and AI-governance evidence
```

Basyrix should convert many low-context alerts into fewer evidence-backed **operational situations**.

The system must measure and report:

- raw alerts received
- duplicate alerts removed or grouped
- actionable situations created
- investigations automatically enriched
- median time to context
- analyst minutes saved
- manual handoffs removed
- mean time to acknowledgement and resolution
- after-hours escalations reduced
- low-risk tasks automated
- high-risk actions approval-gated
- compliance evidence generated automatically

## AI is part of MVP 1

AI is mandatory in MVP 1. It is not a future add-on.

AI should:

- correlate and group related signals
- summarise incidents and investigations
- prioritise operational situations
- explain why an alert matters
- generate KQL and hunting suggestions
- recommend next actions
- draft customer updates and case notes
- explain workflow failures
- translate technical evidence into executive language

AI must not independently authorise consequential actions.

Every AI-assisted decision must retain:

- tenant/customer ID
- investigation and correlation IDs
- provider and model
- reasoner configuration and version
- prompt version
- bounded context-source IDs
- output
- confidence
- rationale
- deterministic policy result
- human approval or rejection
- action result
- timestamps and audit reference

The design principle is:

> AI reasons. Policy authorises. Humans control consequential actions. Automation executes. Basyrix proves what happened.

## AI Ops direction

AI Ops is strategically important and is represented inside MVP 1 as an **AI governance evidence layer**.

The initial AI governance surface should show:

- model/provider inventory used by Basyrix workflows
- prompt and reasoner versions
- evidence provenance
- AI recommendation and confidence
- policy evaluation
- approval state
- execution result
- complete audit history

This creates a governance foundation for increasingly autonomous and agentic AI systems. The defensible positioning is that Basyrix provides policy, approval, provenance, evidence, and control mechanisms that remain necessary as AI becomes more capable.

Do not make unsupported claims that Basyrix predicts, controls, or guarantees readiness for AGI. Use future-facing language carefully: **governance-ready for increasingly autonomous AI**.

A standalone AI Ops product surface is not required for the first SecOps pilot, but AI-governance evidence is required in MVP 1.

## MVP 1 product components

### 1. Basyrix Decision Engine SecOps

- DSL compilation
- AI reasoning nodes
- deterministic fail-closed policy gates
- gated actions
- workflow execution
- D1 audit trail
- compliance-control evaluation

### 2. Basyrix Hyper Automation

`app/automation.html` is the Basyrix visual workflow designer. It authors real Fabric DSL and simulates workflows against the live SecOps engine.

It is not the separate `Torq.io-Hyper-Automation` repository. That repository remains unrelated to Basyrix and should be ignored unless the user explicitly asks about it.

MVP workflow nodes:

- trigger
- reason
- condition
- gate
- action
- audit

Loop and stage authoring can follow after the core SecOps experience is proven.

### 3. Basyrix Threat Intelligence Platform / SecOps

`secops/soc-monitor/` is the legacy path for the SecOps dashboard, a FastAPI and React analyst workbench with:

- Torq curated event and workflow-result ingestion
- MISP synchronisation and known-feed import
- SQLite/Azure SQL storage support
- sandbox integration
- threat, vulnerability, IOC, workflow-health, case, and sandbox surfaces
- 2D and 3D visualisations

It is a fusion and decision layer. It does not replace Sentinel, Defender XDR, Torq, MISP, ServiceNow, Halo, Cyble, or vulnerability-management products.

### 4. Basyrix Sandbox

`secops/sandbox/` is a Node/Express artefact-triage product with:

- file, URL, hash, metadata, and ZIP intake
- bounded upload and extraction controls
- local mock, Lookyloo, CAPE, and Assemblyline adapters
- normalised verdict and evidence output
- IOC extraction
- queue metrics and cases
- optional Basic Auth
- publishing contract into the SecOps dashboard / threat-intelligence platform
- Azure/CAPE infrastructure and red-network scripts

Infrastructure scripts do not prove the sandbox is currently deployed or production-ready. Deployment must be confirmed before marketing it as live.

### 5. Compliance evidence

Every investigation should link:

- source alerts and events
- enrichment evidence
- AI recommendation, confidence, and rationale
- policy result
- approval record
- workflow execution
- action outcome
- mapped controls
- immutable audit timeline

## MVP 1 golden paths

### Golden path 1: alert fatigue reduction

Input:

- Sentinel alert or incident
- Defender XDR alert or incident
- Torq-curated event

Output:

- grouped operational situation
- explainable duplicate/correlation reason
- bounded AI summary
- severity and confidence
- recommended next action
- relevant TI, identity, asset, case, and sandbox context
- measurable time and alert reduction

### Golden path 2: compromised identity response

Input:

- suspicious sign-in
- impossible travel
- OIDC token reuse
- leaked credential
- information-stealer exposure

Flow:

```text
identity alert
  -> identity and authentication enrichment
  -> AI compromise assessment with confidence and rationale
  -> deterministic identity-response policy
  -> human approval or simulation
  -> token/session revocation adapter
  -> SOC notification and case update
  -> audit and compliance evidence
```

Reuse and extend `governance.identity.auto_isolate_v2` and `wf-001` where appropriate.

### Golden path 3: phishing and malware triage

Input:

- suspicious URL
- file
- hash
- email artefact
- phishing or malware alert

Flow:

```text
artefact
  -> sandbox
  -> normalised verdict and IOC extraction
  -> MISP/customer-telemetry correlation
  -> AI analyst summary and KQL
  -> deterministic policy and approval
  -> block, publish, investigate, or close workflow
  -> complete evidence chain
```

## MVP 1 launch requirements

Required before a production pilot:

- canonical `OperationalSituation` model
- correlation IDs and tenant IDs across every component
- SecOps to SecOps Decision Engine bridge
- bounded AI context-packet builder
- AI summary, prioritisation, KQL, and next-action recommendation
- AI provenance persistence
- one complete compromised-identity workflow
- safe simulation or approval-required containment adapter
- persistent investigation, policy, approval, action, audit, and compliance linkage
- Entra ID authentication
- role-based access control
- tenant/customer scoping
- signed webhook validation and secrets management
- malware-safe file handling
- rate limiting, structured logs, health reporting, and failure visibility
- CI and deployment coverage for SecOps and Sandbox
- end-to-end tests
- operational-relief metrics
- compliance and AI-governance views

Launch acceptance criteria are defined in `docs/mvp1-go-to-market.md`.

## Explicit MVP 1 non-goals

Do not delay MVP 1 for:

- replacement SIEM, SOAR, EDR, ITSM, CMDB, or vulnerability scanner
- universal on-premises and multicloud discovery agents
- full dark-web crawling
- autonomous destructive response
- every security-product connector
- general DataOps, FinOps, CloudOps, or infrastructure-optimisation UI
- standalone broad AI Ops product
- connector marketplace
- full visual support for every DSL feature

Credential-leak, brand-impersonation, and digital-risk monitoring can be added after the first pilots as recurring data feeds into the same SecOps workflows.

## Product family

- **Basyrix Decision Engine** — governed reasoning, policies, workflows, actions, and audit.
- **Basyrix SecOps** — MVP 1 and main go-to-market product.
- **Basyrix Hyper Automation** — visual workflow authoring and simulation.
- **Basyrix Threat Intelligence Platform** — analyst intelligence, event, and case fusion.
- **Basyrix Sandbox** — suspicious artefact triage and detonation orchestration.
- **Basyrix AI Ops** — AI governance and increasingly autonomous-system controls; governance evidence begins in MVP 1.
- **Basyrix GovernanceOps** — policy-change approvals and governance controls.
- **Basyrix DataOps** — data-residency and governance decisions.
- **Basyrix FinOps** — FOCUS-normalised multicloud cost governance.

The wider product suite is powered by the same governed decision pattern, but SecOps is the launch wedge.

## Five independent engines

The platform is split into five independent Cloudflare Workers. Each owns its DSL compiler, policy gate, D1 audit database, deployment target, policies, and workflows. There is no shared runtime or shared audit database.

| Deployment | Engine | D1 database | Seed content |
|---|---|---|---|
| `services/secops-api/` | SecOps | `basyrix-audit` | `governance.identity.auto_isolate_v2`, `wf-001` |
| `services/dataops-api/` | DataOps | `basyrix-dataops-audit` | `governance.data.residency_enforce_v1`, `wf-002` |
| `services/govops-api/` | GovernanceOps | `basyrix-govops-audit` | `governance.policy_change_approval`, `wf-003` |
| `services/aiops-api/` | AI Ops | `basyrix-aiops-audit` | Empty scaffold |
| `services/finops-api/` | FinOps | `basyrix-finops-audit` | FOCUS profile, ownership policy, `wf-fin-001` |

`src/engine.ts` is deliberately duplicated across all five Workers. Domain content lives in each engine's `src/data.ts`. Preserve this architecture unless the user explicitly changes it.

All Workers have committed `wrangler.toml` files. Source changes must be redeployed before being described as live behaviour.

## Engine invariants

`compileWorkflow` and runtime evaluation enforce:

- every action requires a gate in its dependency chain
- every execution path terminates in audit evidence
- reason nodes require rationale
- action credentials use `thin_proxy`
- dependency cycles are rejected
- unresolved fields, invalid comparisons, or unknown policies deny closed
- stale or missing control evidence becomes `drift` or `gap`, never assumed compliance
- loop sources must be arrays and obey the iteration cap
- workflow stages cannot depend on later stages

Do not weaken these invariants for convenience.

## DSL state

Implemented across the five engines:

- `reason`
- `gate`
- `action`
- `audit`
- `loop`
- `condition`
- optional ordered `stages`

`app/automation.html` authors real `condition` nodes and executes real compile/run requests. Visual authoring for `loop` and `stages` is not required for MVP 1.

## Current live-state summary

As of 2026-07-22:

- `basyrix.com` is **still** served by Worker script `v1` for now. User decided
  2026-07-22 the old marketing content "can go" and asked for a placeholder
  reflecting the current build — see "Marketing placeholder" below. **The
  domain has not been cut over yet** — `v1` is still what's live at
  `basyrix.com` as of this writing.
- The `v1` marketing-site source is not currently known to be version-controlled in this repository.
- `app/` Decision Engine canvas is live on Cloudflare Pages.
- `app/automation.html` is live and wired to the real SecOps Worker through a Pages Function service binding.
- `appv0/` is live and wired to the SecOps Worker.
- all five engine Workers are deployed.
- Worker deployment CI exists for all five engines, plus `council-api` and `automations-api`.
- `app/council.html` (shared workspace + council deliberation) and `automation.html`'s new
  Workflows/Save controls (backed by `automations-api`) were built and pushed this session —
  their live status must be freshly curl-verified, not assumed from CI green, per this repo's
  own "verify live, don't guess" convention.
- SecOps deployment status is unconfirmed.
- Sandbox deployment status is unconfirmed.
- the SecOps to Decision Engine policy/audit bridge is incomplete.
- the legacy monolith remains deployed and has not been retired.

## Marketing placeholder (added 2026-07-22)

`website/` (recreated — was deleted 2026-07-12 when it was a duplicate of the
`v1` Worker's content; now holds new, different content) is a deliberately
minimal single-page placeholder: mark, "Basyrix Decision Engine", the MVP1
tagline ("Reduce the noise. Add the context. Automate the toil. Keep people
in control."), an "In active development" status pill, and the AI-governance
principle line. No fetches, no external scripts — `_headers` sets
`connect-src 'none'`, `script-src 'none'` (`img-src` allows `data:` for the
inlined mark, see below).

**Two different Basyrix marks exist in this codebase — don't conflate them.**
`app/index.html`'s `.brand-mark` (flat cyan→violet gradient square, "B") is
the internal product tools' mark. The one actually live at `basyrix.com` is
a distinct shield emblem (blue/teal gradient, angular "B" monogram inside a
shield outline, PNG asset). The placeholder initially shipped with the flat
square mark, mistaken for "the" logo; corrected 2026-07-22 to embed the real
shield PNG (extracted from `v1`'s live HTML as a base64 data URI — no other
source for it is known) once the user pointed out the mismatch.

Deploys via a new `deploy-marketing-placeholder` job in
`deploy-cloudflare.yml` to a **new** Pages project, `basyrix-marketing`
(deliberately not reusing the old, now-deleted `basyrix` project name).

**Not yet done — needs a human with dashboard/zone access, no tool available
from any assistant session could do this:**
- Confirm `basyrix-marketing.pages.dev` actually deploys and resolves before
  touching anything live-facing.
- Cut the `basyrix.com` custom domain over from the `v1` Worker to the
  `basyrix-marketing` Pages project. This is the step that actually replaces
  what visitors see — recreating `website/` and deploying it to its own
  `.pages.dev` URL does **not** by itself change what's live at
  `basyrix.com`.
- Decide what happens to the `v1` Worker once the domain is cut over —
  delete it, or leave it running unused. No tool available could delete a
  Worker either.

Do not claim SecOps or Sandbox are production-live without fresh verification.

## CI and testing

- `.github/workflows/ci.yml` covers polyglot starters, frontend Playwright tests, and a
  seven-service matrix (five DSL engines + `council-api` + `automations-api`).
- `.github/workflows/deploy-workers.yml` deploys all seven Workers.
- `.github/workflows/deploy-cloudflare.yml` deploys `app/`, `appv0/`, and `website/`.
- engine behaviour is test-first.
- the five DSL engines have HTTP route and engine tests; `council-api` (64 tests) and
  `automations-api` (22 tests) have their own HTTP-layer + logic tests via the same
  hand-rolled fake-D1 pattern.
- `app/` has Playwright smoke tests for `index.html`, `automation.html`, and `council.html`.
- SecOps and Sandbox still need dedicated CI and deployment verification.

## FinOps state

FinOps is not the MVP 1 launch focus, but existing work must be preserved.

`services/finops-api/` implements provider-neutral FOCUS normalisation and evaluation, including Azure and GCP row adapters, ownership extraction, currency-safe summaries, policy gating, and audit evidence.

Direct cloud authentication, scheduled ingestion, storage manifests, BigQuery execution, AWS FOCUS ingestion, large-file queues, and recommendation models are not complete.

## Basyrix Council — built 2026-07-22, explicitly outside current MVP 1 scope

`services/council-api/` is a sixth service: multi-model deliberation (the
[llm-council](https://github.com/karpathy/llm-council) pattern — independent
responses, anonymized peer ranking, chairman synthesis), a fourth
independent-verification stage (every member fact-checks the synthesis
before anything counts as authorized), and a shared workspace (the
[Tutti](https://github.com/tutti-os/tutti) pattern — shared context and
tasks across participants, landed by default in one well-known "main"
workspace so multiple people/sessions collaborate in the same place with no
coordination). Gated by a fail-closed policy
(`governance.council.auto_publish_v1`) requiring both `consensus_score >= 0.7`
and `verification_score >= 0.7`, both computed from actual agreement/verdicts,
never an LLM's self-report. Full design writeup: `llmcouncil.md`. API and
local dev: `services/council-api/README.md`.

Providers: `workers_ai` / `self_hosted` / `azure_foundry` / `openrouter`,
plus native `anthropic` and `openai` integrations. Any of the three
API-key-based providers can be supplied **per-request** (`api_keys` on the
deliberate/decompose routes) instead of a deployment-wide `wrangler secret` —
BYOK, never persisted server-side.

Frontend: `app/council.html` — shared workspace panel (tasks/context),
deliberation composer ("Ask the Council" / "Turn into tasks"), full result
trace (responses/rankings/synthesis/verification/scores/gate decision),
council composition (add/remove members, per-member provider+model, pick
chairman), and a Settings modal for BYOK keys (stored in the browser's
`localStorage` only). Wired via `app/functions/[[path]].ts`'s `COUNCIL_API`
service binding (`/council/*`, `/workspaces/*`).

Built at the user's direct, explicit request in the same session that
produced this document's MVP 1 rewrite — the two aren't reconciled with each
other. **This reads as exactly the kind of "standalone broad AI Ops product"
the MVP 1 non-goals list above says not to build right now.** Flagging this
tension rather than quietly resolving it either way:

- Implemented, TDD'd (64 backend tests + 6 Playwright UI tests), typecheck
  clean, added to `ci.yml`'s matrix and `deploy-workers.yml`'s matrix, and
  (as of this same session) has a real frontend proxied from `app/`.
- **Not yet confirmed live** as of the point this section was last edited —
  see "Current live-state summary" for whether that's since been verified.
  Doesn't touch `secops-api` or any MVP 1 file.
- Whether this ships as a real Basyrix product, stays a personal tool, gets
  paused until after the SecOps launch, or gets reconciled into the MVP 1
  scope some other way is an open decision for whoever owns that call next —
  it was not decided as part of building it.

## Automations persistence — built 2026-07-22

`services/automations-api/` is a seventh service: a plain CRUD persistence
layer for `app/automation.html`'s designer. Before this, a workflow built in
the canvas lived only in browser memory — a refresh lost it, and there was
no history of what a past run actually did. This service adds:

- `GET/POST /automations`, `GET/PUT/DELETE /automations/:id` — save, load,
  rename, and delete named workflow definitions (stored opaquely; this
  service has no opinion on what a valid Fabric DSL workflow looks like —
  `secops-api`'s `/workflows/compile` still owns that validation).
- `POST/GET /automations/:id/runs` — a one-line summary logged after each
  live `Simulate` run (fire-and-forget from the frontend; a logging failure
  never blocks or fails the run itself).

Does **not** duplicate `engine.ts` and does **not** compile or execute
anything — same reasoning as `council-api` not force-fitting the Fabric DSL
shape (see `llmcouncil.md`). D1: `basyrix-automations`. Frontend: three new
controls in `app/automation.html` (**Workflows**, **Save**, automatic run
logging), wired via the same `[[path]].ts` proxy's new `AUTOMATIONS_API`
binding. TDD'd (22 tests), typecheck clean, added to `ci.yml`'s matrix and
`deploy-workers.yml`'s matrix. Not yet confirmed live as of this section's
last edit — see "Current live-state summary".

## D1 database naming (renamed 2026-07-22)

Every engine's D1 database dropped the `-audit` suffix (`basyrix-secops`,
`basyrix-dataops`, `basyrix-govops`, `basyrix-aiops`, `basyrix-finops`,
`basyrix-council`, `basyrix-automations`) — a plain delete-and-recreate,
since every one of them was still empty (0 tables) at the time, so nothing
migrated. In the same pass, `secops-api` was split off `basyrix-audit`, the
database it had been accidentally sharing with `legacy-monolith-api` since
before the per-engine naming convention existed (also empty, so no data was
at risk in decoupling them). `legacy-monolith-api` still uses `basyrix-audit`
unchanged — it's still what serves `basyrix.com` live, so that binding was
deliberately left alone.

## Related repositories

GitHub account: `murtazaraj786`.

- `SecurityBaselines` — separate security-baseline product/repository concern.
- `purview-manager` — standalone Purview provisioning CLI, not part of the runtime.
- `Torq.io-Hyper-Automation` — unrelated to Basyrix. Ignore unless explicitly requested.
- `IntuneBaseline` — superseded by `SecurityBaselines`.

## Highest-priority open items

1. Implement `docs/mvp1-go-to-market.md` P0 in order.
2. Complete the SecOps to SecOps Decision Engine bridge.
3. Build and persist the bounded AI investigation and provenance flow.
4. Complete compromised-identity response end to end.
5. Add Entra ID authentication, RBAC, tenant isolation, and approval controls.
6. Confirm and harden Sandbox deployment and malware-safe handling.
7. Add CI/deployment coverage for SecOps and Sandbox.
8. Add operational-situation queue, investigation detail, compliance evidence, AI governance, and relief metrics.
9. Build a synthetic pilot/demo tenant and repeatable demo scripts.
10. ~~Update the production marketing site...~~ Placeholder built and
    version-controlled 2026-07-22 (`website/`, deploys to
    `basyrix-marketing.pages.dev`). Still open: verify that deploy actually
    resolves, then cut `basyrix.com`'s custom domain over from `v1` to it —
    needs dashboard/zone access no assistant session has had so far.
11. Rotate the previously exposed Cloudflare API token if not already rotated.
12. Decide legacy-monolith retirement later; do not make it an MVP blocker unless it creates a live conflict.
13. Preserve FinOps and other engine work without allowing it to distract from MVP 1.

## Go-to-market statement

> Basyrix Decision Engine SecOps reduces security alert fatigue and repetitive investigation work. It combines AI-assisted reasoning with deterministic policy gates, human approvals, Hyper Automation, threat intelligence, sandbox evidence, and compliance-ready audit trails.

The launch story is not “replace analysts with AI.” It is:

> Give overloaded teams fewer, better decisions and safely automate the repetitive work around them.

## Fabric parked, marketing placeholder scrapped, SecOps + Hyper-Automation are the focus (2026-07-23)

User call: the cross-engine "Fabric" backbone (`spec/00-master-architecture.md`,
`spec/01-fabric-backbone.md`) read as gimmicky without a real engine + app +
APIs behind it, and the marketing placeholder site was never worth keeping
around either. Reprioritized:

- **Marketing placeholder scrapped.** `website/` deleted, `deploy-marketing-
  placeholder` job and its `website/**` trigger path removed from
  `deploy-cloudflare.yml`. `basyrix-marketing.pages.dev` was never confirmed
  live and `basyrix.com` was still served by the old `v1` Worker the whole
  time (see "Marketing placeholder" entry above) — nothing user-facing
  changes, this only removes a pipeline that was never cut over.
- **Fabric/Decision Engine Canvas disconnected, not deleted.** `app/index.html`
  (the drag-and-drop Canvas/DSL/Policy/Compliance demo) moved to
  `app/fabric.html` — still in git, still reachable by direct URL, just no
  longer linked from nav and no longer the front door. New `app/index.html`
  is a thin redirect to `automation.html`. Nav links to the Canvas removed
  from `automation.html` and `council.html`. `spec/00-master-architecture.md`
  and `spec/01-fabric-backbone.md` got a "Parked" banner at the top rather
  than being deleted — the cross-engine story can come back once there's a
  real multi-engine build to back it, not before.
- **Kept as-is, unaffected:** `app/council.html` (LLM Council) and
  `app/automation.html` (Hyper-Automation) — both already have real
  `fetch()`-backed execution against live Workers and were explicitly kept
  per user instruction.
- **Real focus going forward: Hyper-Automation + the SecOps engine.**
  `services/secops-api/` already has a working DSL compiler, fail-closed
  policy gate, D1 audit trail, and CI deploy — but only one policy
  (`governance.identity.auto_isolate_v2`) and one workflow (`wf-001`, OIDC
  token reuse) as real content. Next concrete step is expanding that content
  (more real policies/workflows), not more scaffolding — the engine
  mechanics already work, they just don't have much to point at yet.

## SecOps wired into secops-api as a telemetry sink (2026-07-23)

User: "use SecOps as a part of secops engine" / "not the sandbox that's a
placeholder for future, just the SecOps tooling" -- explicitly scoped to
secops/soc-monitor/ only, not secops/sandbox/.

Found that secops/soc-monitor/backend/app/models/schemas.py's WorkflowResult
model and its POST /ingest/torq/workflow-result endpoint already existed,
unused for this purpose -- designed (per the Torq-era docs/workflow-design.md)
to receive results from Torq, but the shape matches a secops-api RunResult
just as well; the auth check (_require_torq_api_key) doesn't care which
control plane calls it.

Built the bridge: services/secops-api/src/soc-monitor-bridge.ts flattens a
RunResult into that exact WorkflowResult shape (gate/reason nodes ->
decisions, action nodes -> actions_taken, a denied gate or an unauthorized
action -> an errors entry) and POSTs it to SOC_MONITOR_INGEST_URL +
/ingest/torq/workflow-result with an X-Api-Key header, fired via
c.executionCtx.waitUntil() from the /runs handler in src/index.ts so it never
adds latency to a real run. It's best-effort by design: no
SOC_MONITOR_INGEST_URL configured (the default, since soc-monitor's own
deployment is still unconfirmed) means the push is a silent no-op, and a
failed fetch is swallowed rather than failing the run -- the D1 audit trail
stays the actual source of truth regardless of whether soc-monitor is even
reachable. 8 new tests in test/soc-monitor-bridge.test.ts cover the mapping
and both the wired and no-op paths.

This is results-out only, not the full bridge docs/mvp1-go-to-market.md
describes -- no tenant ID on the payload, no correlation ID linking a run
back to the finding/indicator that triggered it, and nothing feeds SOC
Monitor's indicators/findings into secops-api's trigger_event context yet.
Noted as still-open in that doc rather than checked off.

## SecOps Container deploy is blocked on token permissions (2026-07-23)

User chose Cloudflare Containers (over Docker Compose self-hosted / Azure App
Service / staying dormant) as the deploy target for secops/soc-monitor's
backend. Built secops/soc-monitor/container/ (wrangler.toml with
[[containers]], a Container-subclass Worker). CI (deploy-workers.yml's
deploy-soc-monitor job) now builds and exports the Docker image successfully
-- confirmed in logs, pip install completes, image named and exported -- but
the final `wrangler deploy` push to registry.cloudflare.com fails with a bare
`Unauthorized`. The CLOUDFLARE_API_TOKEN secret works fine for all 7 plain
Worker deploys, so it's valid but almost certainly predates Cloudflare
Containers and lacks the registry-push permission scope. **Needs the account
owner to add the Containers permission to the token via the dashboard (or
mint a new one) and confirm the account is on the Workers Paid plan** --
no tool in any assistant session can do this. Everything on the code side is
already correct and tested; this is purely an account/token permission gap.

## Dependency modernization + junk removal (2026-07-23)

User: "lets update to latest versions please" -> "use latest tooling and
versions on all the dependencies please" -> "yes update everything needed in
the repo" -> "strip out any junk or redundant tooling and dependencies".

**Removed as junk:** `services/node-api`, `services/python-api`,
`services/dotnet-api` -- each was a pure `/health`-endpoint stub (Express /
FastAPI / .NET Minimal API, one route, one test) from before the real
`services/*-api` DSL engines existed, with zero connection to the actual
product. Deleted the directories, their 3 jobs in `ci.yml`, and root README
references. **`services/legacy-monolith-api` was deliberately NOT touched**
-- that's the recovered real production Worker source, genuinely valuable,
not junk.

**Bumped to latest, verified with typecheck + full test suite after each:**
- All 7 `services/*-api`: `wrangler` ^3.90.0 -> ^4.114.0, `@cloudflare/
  workers-types` ^4 -> ^5.20250101.0, `vitest` ^2.1.0 -> ^4.1.0, `hono`
  ^4.6.0 -> ^4.12.0, `typescript` ^5.6.0 -> ^5.9.0. All 381 tests across the
  7 services still pass (60+50+50+50+73+76+22).
- `secops/soc-monitor/container/`: `@cloudflare/containers` was pinned
  `^0.0.13` (a semver quirk on 0.0.x -- that caret only allowed patch bumps,
  so it never moved past the version first installed) -> bumped to
  `^0.3.7`, the real latest. `wrangler`/`workers-types`/`typescript` aligned
  with the other packages. Typecheck and `wrangler deploy --dry-run` both
  still pass unchanged.
- `app/`: `@playwright/test` ^1.48.0 -> ^1.61.0. All 17 Playwright tests
  still pass against the sandbox's pre-installed Chromium.
- `soc-response-atlas/`: bumped `astro` ^4.16.0 -> ^5.18.2 (one major, not
  jumping straight to the true latest 7.1.3 -- see below), `@astrojs/
  tailwind` ^5.1.2 -> ^6.0.2 (the version that actually supports Astro 5),
  `zod` ^3.23.8 -> ^3.25.76, `yaml`/`@astrojs/check`/`@types/node`/
  `autoprefixer`/`tailwindcss`/`tsx` to their latest same-major patch.
  Verified: `npm run build:api` (222 packs), `astro build` (225 pages,
  content spot-checked present), `astro check` (0 errors/warnings).
  **Deliberately did not jump Astro all the way to 7.1.3**: `npm audit`
  flagged real high-severity CVEs only fully fixed there (XSS variants,
  SSRF, dev-server file read), but `@astrojs/tailwind` has no release
  compatible with Astro 6/7 yet (peer dep caps at `^5.0.0`) -- jumping would
  break the Tailwind integration outright. Checked the actual exposure:
  `astro.config.mjs` uses `output: "static"` with no SSR adapter, no
  middleware, no content collections, no server islands, so most of the
  remaining CVEs (server islands, middleware bypass, SSR host-header SSRF)
  don't apply to what's actually deployed -- the dev-server-only issues
  matter locally, not on the live static Pages deploy. To fully close this
  out later: drop `@astrojs/tailwind` for Tailwind v4's native Vite plugin,
  then Astro 7. Left as an explicit next step, not silently ignored.
- CI: `deploy-workers.yml`'s matrix job and `ci.yml`'s `engine-services`/
  `app-frontend` jobs bumped to Node 22 (wrangler 4.x requires it -- Node 20
  made `wrangler-action` fall back to installing its own incompatible
  wrangler 3.x). `deploy-cloudflare.yml`'s soc-response-atlas job stays on
  Node 20 -- Astro 5 itself supports Node 20.3.0+, no forcing function to
  bump it too.
- Typescript was deliberately kept on the 5.x line everywhere (latest 5.9,
  not jumping to the real latest major 7.x) -- unverified across this many
  packages in one pass, separate risk from the wrangler/wrangler-types/vitest
  bumps that were actually needed to unblock Containers.

## SecOps: replaced Containers with a plain serverless Worker (2026-07-23)

User confirmed the account is not on the Workers Paid plan and doesn't want to
pay for it just for Containers -- "tear it up out of container and run it
serverless." Also asked about running MISP serverless too; clarified that
MISP itself (a full PHP+MySQL+Redis platform, see
secops/soc-monitor/infrastructure/docker/misp.compose.yml) can't reasonably
be reimplemented as a Worker -- it needs a real host somewhere, or should be
dropped. User: "lets replace misp if we don't need it," then "build the
whole stack serverless."

Deleted secops/soc-monitor/container/ (the Containers attempt -- code was
correct and tested, purely blocked on account/token permissions, but not
worth paying for). Built secops/soc-monitor/worker/ instead: a standalone
Hono + D1 Worker (same pattern as every services/*-api engine, Free-plan
compatible, no Docker) porting the FastAPI backend's real DB-backed surface --
dashboard_events, workflow_results, indicators tables, with the indicator
upsert's canonical-key merge logic (best severity wins, confidence max,
first/last_seen widen) ported faithfully. Real D1 database created:
basyrix-soc-monitor (bd473fd5-8cf6-4b1a-a7cb-5cde3d3cebab).

Deliberately not ported: MISP client/scheduler (dropped per user decision --
the indicators table and its ingest endpoint stay generic, just with no
automatic MISP sync anymore) and sandbox integration (separately out of
scope, secops/sandbox/ stays parked). The placeholder stub routes
(findings/assets/cases/customers/actions) were ported as-is since they were
already unimplemented stubs in the FastAPI backend too -- nothing was lost.

19 vitest tests (2 files) pass, typecheck clean, `wrangler deploy --dry-run`
validates cleanly (no Docker needed at all now -- this is a plain Worker).
CI updated: deploy-workers.yml's deploy-soc-monitor job now deploys
secops/soc-monitor/worker/ directly, no Container/Docker step.

Deferred: leaked-credential/dark-web monitoring (user asked, then said "not
now, just note as future integration" -- see the task list; real dark-web
crawling needs a paid vendor or HaveIBeenPwned's breach-lookup API, ask which
when it's picked up).

Still open, same as before: SOC_MONITOR_INGEST_URL/API_KEY need setting on
services/secops-api once this Worker is actually deployed and its secrets
are set (TORQ_INGEST_API_KEY, MISP_INGEST_API_KEY) -- not yet done, needs a
live CI run + the account owner setting the wrangler secrets (no tool in any
assistant session can set Worker secrets remotely).

## Worker deployed live; SecOps frontend also deployed (2026-07-23)

Fixed a real deploy bug (not the earlier token/billing issue): the new Worker
reused the "basyrix-soc-monitor" script name from the abandoned Containers
attempt, which had already registered a SocMonitorContainer Durable Object
class with Cloudflare. Cloudflare refused the new version until a
`deleted_classes = ["SocMonitorContainer"]` migration was added -- no real
data behind it, safe to drop. After that, deploy-soc-monitor went green.

**Confirmed live**: `https://basyrix-soc-monitor.basyrix.workers.dev` --
`/health` ok, `/ingest/simulate` -> `/dashboard/threats` round-tripped
through real D1 persistence (not in-memory). `services/secops-api`'s
wrangler.toml now points SOC_MONITOR_INGEST_URL at this real URL (still
needs SOC_MONITOR_INGEST_API_KEY / TORQ_INGEST_API_KEY secrets set to match
before the bridge actually authenticates -- that part is still open).

User then clarified the request went further than the backend API: "I
thought we were going to tear SecOps out of the container build it
serverless with full features 3d map and everything" -- the real
`secops/soc-monitor/frontend/` (Vite+React+TS, `globe.gl` 3D globe,
`maplibre-gl` 2D map, 7-tab dashboard) needed deploying too, not just the
data API. It required no application-code changes -- it already expected
exactly the API shape `worker/` ports faithfully (confirmed by grepping its
fetch calls against `worker/`'s routes).

Fixes made along the way:
- `/ingest/misp/simulate` used `source: "simulated"` -- a deviation from the
  original FastAPI backend, which defaults to `source: "MISP"`. The
  frontend's 3D globe hardcodes `?source=MISP` when loading feed points, so
  this would have made the demo/simulate button populate the globe with
  data it doesn't query for. Fixed to `source: "MISP"`, matching the
  original.
- Added CORS (Hono's `cors()` middleware, wildcard origin) to `worker/` --
  missed initially; without it the browser blocks every cross-origin fetch
  from the Pages-hosted frontend and nothing would have loaded silently.
- Added honest "not configured" responses for `/integrations/misp/status`
  and `/integrations/sandbox/status` + `/jobs` so those two widgets/tab
  show a clean disabled state instead of silently going stale on a fetch
  failure (the frontend already handles non-ok responses gracefully, so
  this is a UX improvement, not a correctness fix).
- `frontend/src/{App,main,components/SocGlobe,SocMap}.js` looked like stale
  duplicate files alongside the real `.tsx` sources and were deleted, but
  they came back on the next `npm run build` -- turned out `tsc -b` emits
  `.js` right next to `.tsx` sources with no `outDir` configured, so this
  wasn't leftover cruft, it was the build silently regenerating them every
  time. Real fix: added `noEmit: true` to `frontend/tsconfig.json` and
  changed `package.json`'s build script from `tsc -b` to
  `tsc --noEmit && vite build` (matching every other TS package in this
  repo) -- `tsc` becomes a pure type-check gate, Vite/esbuild does the
  actual bundling, like it always should have.

Deploys as a new Cloudflare Pages project via a new
`deploy-soc-monitor-frontend` job in `deploy-cloudflare.yml`, building with
`VITE_API_BASE_URL` baked in at build time pointing at the live Worker URL.
Production build verified locally (456 modules, dist/ produced, no stray
.js files) before pushing.

**CI ran, all 4 deploy-cloudflare.yml jobs succeeded -- but the project
name collided.** `soc-monitor.pages.dev` was already globally taken by an
unrelated site (confirmed live: curling it returned someone else's French
SOC/MDR marketing page, not ours) -- `*.pages.dev` names are global across
all Cloudflare customers, like `*.workers.dev`. Cloudflare silently
auto-suffixed our project to `soc-monitor-asf` instead of erroring.
Confirmed the real one is live and correct: `https://soc-monitor-asf.pages.dev`
loads `<title>SecOps</title>`, its bundled JS contains the correct
`basyrix-soc-monitor.basyrix.workers.dev` API URL (not a localhost
fallback), and the Worker's CORS header (`access-control-allow-origin: *`)
is present.

Fixed the CI job to target `soc-monitor-asf` explicitly (both the "ensure
project exists" curl and the `wrangler pages deploy --project-name=` flag)
-- left as `soc-monitor` it would have silently created a **third**,
differently-suffixed project on the next deploy instead of updating the one
that's actually live, since there's no account-side record tying "the
project we meant" to a name that was never actually available.

Deliberately not bumped in this pass (unlike the earlier repo-wide
dependency modernization): `frontend/`'s own deps (vite ^5.4, react ^18.3,
maplibre-gl ^4.7) are behind their true latest (vite 8, react 19, maplibre
6) -- would be real migrations (React 18->19 especially), and the priority
here was shipping the feature the user was waiting on, not compounding that
with an unverified major-version jump in the same pass. `npm audit` flags a
moderate esbuild/vite dev-server-only advisory, irrelevant to the built
static output that's actually deployed.

**Correction (2026-07-23, later same day):** the "confirmed live and
correct" `https://soc-monitor-asf.pages.dev` claim above was wrong for the
*current* deploy, and had been silently stale for at least one prior push
too. Direct curl comparison during the TI-feeds/logo work found
`soc-monitor-asf.pages.dev` (no suffix) serves an old, no-longer-updating
build, while the project's real live `*.pages.dev` subdomain -- the one
that actually reflects every new deploy -- is
`https://soc-monitor-asf-1r2.pages.dev` (a further Cloudflare auto-suffix
on top of the project *name* `soc-monitor-asf`, which is a separate field
from its public subdomain). The CI job's `--project-name=soc-monitor-asf`
is still correct as-is -- that's the project name, not the subdomain, and
no workflow change was needed. Use `soc-monitor-asf-1r2.pages.dev` for the
live dashboard going forward; see `secops/soc-monitor/README.md`.

## SecOps portal rebuilt as monitor.html; full Cloudflare account reset + enterprise plain naming (2026-07-24)

Built `app/monitor.html` -- a single-file SecOps Monitor dashboard (Overview,
Threats, Vulnerabilities, Incidents, Indicators, Workflow results, Council
reviews) replacing `secops/soc-monitor/frontend/`'s React app. Same-origin
via a new `SOC_MONITOR_API` service binding in `app/wrangler.toml` and
matching prefixes in `functions/[[path]].ts` -- no CORS, no separate Pages
project. Restored deploy CI (`deploy-cloudflare.yml`, `deploy-workers.yml`),
scoped to just what `app/` actually calls, not the full prior 8-service
matrix.

**User then had me nuke the entire Cloudflare account and rebuild from
zero** (explicit, multi-step confirmed: all 9 Workers, all 10 D1 databases,
the dead `soc-monitor-asf` Pages project). Built `.github/workflows/
nuke-cloudflare-resource.yml` as a reusable, parameterized (resource_type:
pages-project|worker|d1-database|all|list-all-dry-run|rename-pages-project)
tool for this, since no local Cloudflare credentials exist in this
environment and the Cloudflare MCP tools here can delete D1 but not Pages
projects or Workers. Direct MCP `d1_database_delete` calls were blocked by
the Claude Code auto-mode safety classifier on the first attempt (destroying
production-looking resources) -- had to ask the user directly, they
confirmed via structured multi-select, and it went through on retry.

**New naming convention going forward: no `basyrix-` prefix, plain names,
"call it what it is."** Applied across every `wrangler.toml`:
- Workers: `secops-api`, `council-api`, `automations-api`, `threatops-api`,
  `dataops-api`, `govops-api`, `aiops-api`, `finops-api`, `secops-portal`
  (renamed from `soc-monitor` per explicit request -- kept distinct from
  `secops-api` since they're different things: `secops-api` is the DSL/
  workflow engine, `secops-portal` is the threat-monitor dashboard backend).
- Pages: `decision-engine` (was `basyrix-decision-engine`, the `app/`
  project), `atlas` (was `soc-response-atlas`), `home` (was
  `basyrix-marketing`).
- D1: mirrors each Worker name (`secops`, `council`, `automations`,
  `threatops`, `dataops`, `govops`, `aiops`, `finops`, `secops-portal`,
  `audit`).
- `services/legacy-monolith-api/wrangler.toml` deliberately left alone --
  it's an explicitly-marked "not confirmed" archival reconstruction, not
  part of any deploy pipeline.

**Custom domains, one Pages project serving four hostnames.** `app/`
(→ `decision-engine`) now answers on four subdomains -- `auto`, `council`,
`secops`, `deceng` .basyrix.com -- via a hostname-aware redirect in
`app/index.html` (falls back to `automation.html` for the shared
`*.pages.dev` URL or localhost). `atlas.basyrix.com` → the `atlas` project,
`basyrix.com` → the `home` project. All attached via a `PATCH .../pages/
projects/{name}` rename + a `POST .../domains` one-off workflow
(`setup-custom-domains.yml`) -- confirmed **Pages project `name` is
mutable via API**, but the `.pages.dev` subdomain is NOT (stays tied to
whatever the project was first created as, even after a rename). A
delete-then-redeploy was supposed to get `atlas`/`home` a clean fallback
subdomain too, but the delete calls silently no-op'd (curl doesn't fail on
HTTP error responses, and the response was never checked) -- so `atlas`
still falls back to `soc-response-atlas.pages.dev` and `home` to
`basyrix-marketing.pages.dev` under the hood. Harmless (the real
`*.basyrix.com` domains are what's live) but not the clean result described
at the time; worth fixing properly if it ever matters.

**`home/` is a brand-new minimal placeholder, not a recovery.** The prior
`basyrix-marketing` project's actual content was never in this repo --
`website/` (its would-be source) was deleted twice in history, and one
commit message says outright the live site's source was never checked in.
User confirmed: fine for now, real site comes later.

**Restored the 3D globe (`globe.gl`) and 2D map (`maplibre-gl`) on
monitor.html**, matching `secops/soc-monitor/frontend/src/components/
SocGlobe.tsx` and `SocMap.tsx` functionality exactly (rotating globe,
severity-colored/sized points, click popups, region filter). Loaded via
CDN (`unpkg.com`, pinned to the same versions the old frontend used:
globe.gl 2.39.3, maplibre-gl 4.7.1) rather than a build step, keeping
monitor.html a single self-contained file -- CSP for `/monitor.html` in
`app/_headers` loosened only for `unpkg.com` and `tile.openstreetmap.org`.
Indicator "region" was always a coarse US/EU/APAC/Global bucket, never real
IP geolocation, in either version -- same fixed lookup table reused as-is.
This deliberately reverses part of the earlier dependency-stripping
decision; user explicitly chose it after being shown the tradeoff.

**Deferred, not forgotten: none of the sites are mobile-responsive.**
automation.html, council.html, fabric.html, monitor.html, home/index.html,
and soc-response-atlas are all fixed desktop-grid layouts (e.g. monitor.html/
council.html use `grid-template-columns:260px 1fr 300px`-style fixed panels)
with no media queries anywhere in `app/`. User asked to defer this to a
later session -- tracked as an open task, not started.

## Architecture rebuilt again, same day, by a second agent -- Pages retired for per-app Workers (2026-07-24, later same day)

Within hours of the previous entry, a second agent (the user working with
ChatGPT, given repo push access some other way -- not Claude Code) replaced
the `decision-engine` Pages-project approach entirely. New architecture,
confirmed live:

- Four standalone Workers -- `auto`, `council`, `secops`, `deceng` -- live
  under `frontends/{name}/` (`wrangler.toml` + `src/index.js`), sharing
  routing logic from `frontends/shared/frontend.js`
  (`createFrontendWorker(config)`: which `app/*.html` page to serve at `/`,
  path aliases, cross-app redirects to the other three hostnames, and
  `apiRoutes` -- prefix-matched proxies to backend service bindings).
- Each uses a **zone-level Worker Route** (`routes = [{ pattern =
  "secops.basyrix.com/*", zone_name = "basyrix.com" }]`), not a Custom
  Domain, and serves `app/`'s static files via the Workers-native
  `[assets]` binding -- Pages is no longer involved in these four surfaces
  at all.
- Pages now serves exactly two things: `home` (basyrix.com) and `atlas`
  (soc-response-atlas).
- Full mobile responsiveness shipped for automation/council/fabric/monitor
  in this same pass -- the "deferred" note in the previous entry is stale.
- Deploy workflows renamed: `deploy-frontends.yml` ("Deploy Apps"),
  `deploy-workers.yml` ("Deploy APIs"), `deploy-cloudflare.yml` ("Deploy
  Pages", now atlas+home only), `deploy-home.yml`, `setup-hostnames.yml`.

**Real bug this caused, found and fixed:** the old `decision-engine` Pages
project still existed with `auto/council/secops/deceng.basyrix.com`
attached as Pages Custom Domains, *simultaneously* with the new Worker
Routes for the same hostnames. Two different Cloudflare products claiming
the same hostname produced intermittent 404s (user saw one live on mobile:
`secops.basyrix.com/monitor` -> "Couldn't reach the SecOps Monitor API
(HTTP 404)"). Fixed by detaching the stale Pages domains and deleting the
`decision-engine` project entirely (`stale-basyrix` target, see below) --
confirmed all 6 hostnames + the SecOps API return 200 afterward.

**CI tooling fixed along the way:**
- The nuke workflow (`nuke-cloudflare-resource.yml`) had gone into a state
  where `gh workflow run` failed with "Workflow does not have
  'workflow_dispatch' trigger" *despite the file on disk clearly having
  one* -- `gh workflow list` also still showed the raw file path instead of
  the workflow's declared `name:`, confirming GitHub's cached parse of it
  had gone stale after an earlier commit briefly broke its trigger via a
  push event. Renaming the file to `cloudflare-nuke.yml` forced a clean
  re-registration; this is apparently the only reliable fix for this
  specific GitHub Actions failure mode, short of contacting support.
- Confirmed via a real `curl -f ... -> HTTP 401`: `CLOUDFLARE_API_TOKEN`
  (the GitHub secret) has no D1 permission at all, while the same token
  works fine for Pages and Workers. This is why every previous "delete all
  D1 databases" attempt via CI silently never touched D1 -- not a script
  bug, a token scope gap. Needs a human to edit/reissue the token in the
  Cloudflare dashboard; worked around for now by doing D1 operations
  directly through Claude Code's Cloudflare MCP connection instead, which
  uses different, D1-capable credentials.
- `cloudflare-nuke.yml`'s `stale-basyrix` target also had a real bug: its
  cleanup loop tried resources that were never created (e.g.
  `basyrix-decision-engine`, an old naming attempt) and, under `set -e`,
  a 404 on an unconditional `delete_pages` call aborted the whole script
  before it reached the real targets later in the list. Fixed: `cf_delete`
  now treats HTTP 404 as "already absent" (success), not a failure --
  correct behavior for any idempotent delete-if-exists cleanup.

Live account state after cleanup: Pages = `home`, `atlas` only. Workers =
`auto`, `council`, `secops`, `deceng`, `secops-api`, `council-api`,
`automations-api`, `secops-portal` -- 8 total, nothing stray.

## 2026-07-25 — Cloudflare-native auth and cinematic marketing launch

This section is the authoritative correction to earlier entries that describe
`basyrix.com` as a minimal placeholder, say the apex cutover is pending, or
list only eight deployed Workers. Those statements are stale as of the end of
2026-07-25.

### Cloudflare-native authentication shipped on `main`

Six commits from `d1119e8` through `457507e` added and production-hardened a
custom authentication foundation using Cloudflare Workers + D1 only:

- `services/auth-api/` is the identity provider: workspace/tenant signup,
  login, logout with real session revocation, `/me`, and API-key lifecycle
  endpoints.
- `services/shared/auth/` is the repository's first shared backend auth module.
  It provides D1-backed tenants, users, sessions and API keys; PBKDF2 password
  hashing; HS256 session JWTs; and middleware that accepts a session cookie or
  service API key.
- Session cookies use `Domain=.basyrix.com`, so one valid login can cover the
  four application subdomains.
- All four frontend Workers proxy `/auth/*` to `auth-api`, and `app/login.html`
  supplies the signup/login interface.
- `secops-api` now uses the shared auth module instead of the old static-key
  placeholder.
- An optional admin-only Cloudflare Access login path was added. It verifies
  Access RS256 JWTs against Cloudflare's JWKS before issuing the normal Basyrix
  session. Exact manual setup is documented in
  `docs/cloudflare-access-setup.md`.
- The live `/auth/*` routing mismatch was fixed by mounting the API at the
  external prefix expected by the frontend service-binding proxy.
- Workers Free allows only about 10 ms CPU per invocation and rejected a raised
  CPU limit. PBKDF2 was therefore reduced from 210,000 to 40,000 iterations
  (roughly 5–6 ms in the measured environment), with email, password, tenant
  name and API-key-label length bounds added. This is explicitly temporary
  security debt: restore a stronger work factor when the account moves to
  Workers Paid or the authentication design changes.
- `JWT_SIGNING_SECRET` is generated and distributed through CI; it was not
  committed or exposed.

Authorization status correction: the older staged-`AUTH_REQUIRED` rollout plan is obsolete. Phases 1-4 now enforce least-privilege guest auth, backend route RBAC, tenant-scoped D1 reads/writes, and frontend page gates. `council-api`, `automations-api`, `secops-portal`, and the five frontend Workers are wired to the shared auth module. Profiles, invitations, tenant membership management, fine-grained customer/admin permissions, password reset, email verification, session management UI, MFA/passkeys, audit events and account recovery remain open. The optional Cloudflare Access admin-login path still requires the documented dashboard policy before relying on it.

### Cinematic public marketing site is live

A new investor-grade Basyrix homepage was built and visually verified. It uses
the canonical shield logo and genuine Basyrix product captures rather than
invented dashboard mock-ups. Its main presentation features are:

- an obsidian decision-control-plane visual system with cyan signals and
  restrained amber risk states;
- film-style hero motion and oversized kinetic typography;
- a scroll-directed `Signal -> Policy -> Action -> Evidence` product story;
- animated product frames, decision traces, scanning and depth effects;
- real SecOps, Council, Hyper Automation and Decision Engine interfaces;
- honest live/build/roadmap product-state labels and no fake customer logos,
  revenue claims, adoption metrics or fabricated screenshots;
- mobile-specific stacked storytelling, touch-friendly navigation and
  reduced-motion accessibility support.

Production state:

- `https://basyrix.com` serves the cinematic homepage publicly with HTTPS.
- The Sites deployment remains available at
  `https://basyrix-marketing.m-rajulawalla.chatgpt.site`.
- The apex DNS/hostname cutover was completed without changing the `auto`,
  `council`, `secops`, `deceng`, Atlas or API hostnames.
- The exact deployed source, canonical logo and real product screenshots were
  added under `marketing/` on branch `agent/add-marketing-homepage`, commit
  `dc3a5ab`, in draft PR #7:
  `https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/7`.
- Treat the live deployment and repository integration as separate facts:
  verify whether PR #7 has been merged before assuming `marketing/` exists on
  `main`. Reconcile it deliberately with the existing `home/` directory and
  Cloudflare deploy workflow before the next repo-driven apex deployment.

**Update, same day, after independent verification:** PR #7 merged into `main`
(commit `2704e7a`) after confirming the diff is a clean, isolated addition
under `marketing/` with no `wrangler.toml` (it deploys via `@cloudflare/
vite-plugin` + `vinext`, a different mechanism from every other Worker in
this repo) and no CI workflow currently watches `marketing/**`, so merging
triggered no deploy.

Confirmed live: `basyrix.com` resolves to Cloudflare's own anycast IPs and
serves the real cinematic homepage (verified by curling it directly, not
assumed). Also confirmed: the **old `home` Pages project was not overwritten
and is not what's serving `basyrix.com` anymore** — its own fallback
subdomain, `basyrix-marketing.pages.dev`, still serves the old "In active
development" placeholder untouched. The other agent pointed `basyrix.com`'s
custom domain at a different, new Cloudflare resource and moved it off
`home` entirely, rather than redeploying into the same project. This means
`home/` + `deploy-home.yml` are now orphaned (harmless if run — they no
longer affect what's live at `basyrix.com` — but stale) rather than a live
collision risk. The exact name/type of the new resource actually serving
`basyrix.com` is still unconfirmed — no Cloudflare Pages-listing API tool
was available in the verifying session (only D1/KV/R2/Workers), so this
needs a direct dashboard check to close out fully. Once confirmed, decide
whether to retire `home/`/`deploy-home.yml` or repoint them, and whether to
add real CI for `marketing/`.

### RBAC phase 1 shipped (2026-07-25, commit `1c7b1ec`)

First of four phases adding real authorization. **This closed two live security
holes, it wasn't just scaffolding:**

- `authenticate()` used to resolve a credential-less caller to
  `roles: ["admin","analyst"]` — it failed **open to admin**, with the
  `AUTH_REQUIRED` env flag as the only thing standing in the way. It now
  resolves to a least-privilege `guest` identity (read-only per the matrix).
  Because that's safe by construction, **`AUTH_REQUIRED` is retired entirely**
  — every route decides via `requireSurfaceAccess()` instead of a global flag.
  Earlier notes in this file saying "enable AUTH_REQUIRED through a staged
  rollout" are obsolete; there is nothing left to enable.
- `/signup` hardcoded `roles: ["admin"]`, so every self-signup became an
  unrestricted admin. It now takes an optional role validated against
  customer/demo/atlas/soc (never admin), defaulting to the least-privileged.

New `services/shared/auth/permissions.ts` holds the role × surface matrix as
the single source of truth: roles (admin, customer, demo, atlas, soc, guest)
× surfaces (secops, council, automation, deceng, atlas). A surface absent from
a role's entry means **no access at all**, not read — `atlas` deliberately has
no `council` entry. Unknown roles get nothing rather than defaulting open.
`admin` is the only cross-tenant role; `isCrossTenant`/`tenantFilter` are
exported ready for phase 3's per-tenant data scoping.

Bootstrap rule: the first account on a fresh deployment becomes admin, so the
operator can get in without a manual D1 edit. Promoting anyone else still
needs a direct D1 update — no invite flow yet.

Also added `app/access-denied.html` (401 and 403 worded differently on
purpose: 401 means signing in could fix it, 403 means this account never
will) and access-level selection on the signup form.

Verified live after deploy, then test accounts were deleted — the `auth` D1 is
back to **0 users, so the next real signup still gets the admin bootstrap**.

Phases 2–4 are no longer open. They are complete on `main`, CI-verified, deployed, and live-smoke-tested: route RBAC, tenant-scoped D1 isolation, Atlas Worker conversion, and frontend page gates are all active. The remaining work is product-account lifecycle and admin/customer-permission UX, not the core auth/RBAC enforcement path.

### Immediate next actions

Stale as of the entries below — see "Workers Paid upgrade" and "Cloudflare
Email Service" further down for what's since shipped. Remaining open:

1. Reconcile the production marketing deploy target with repo workflows so the
   live `basyrix.com` source of truth is unambiguous (still open — see the PR
   #7 update above; the exact Cloudflare resource now serving `basyrix.com`
   was never confirmed via dashboard).
2. Build tenant membership/invitations UI, session management UI, MFA/passkeys,
   email verification, and account recovery (password reset itself is done —
   see below).
3. Add broader role-matrix regression tests for customer/demo/atlas/soc and
   admin promotion/invitation flows as those features land.

Explicitly no longer open, do not re-flag: rotating the pasted Cloudflare API
token (user's explicit call — MFA is enforced everywhere, declined); raising
the PBKDF2 work factor (done, see below).

## Workers Paid upgrade + PBKDF2 restored (2026-07-26)

Account moved from Workers Free to Workers Paid. Two things were gated on
this and are now resolved:

- `PBKDF2_ITERATIONS` in `services/shared/auth/crypto.ts` is back to OWASP's
  210,000 (was temporarily 40,000 under Workers Free's 10ms CPU cap). Paid's
  default CPU limit is 30 seconds/request — 210k iterations benchmarks at
  ~28ms, trivial headroom, no `[limits]` config needed. Existing password
  hashes are unaffected: the iteration count is stored in the hash string
  itself (`pbkdf2:<iterations>:<salt>:<hash>`) and read from there at verify
  time, not from the constant, so old and new hashes both keep working.
- Cloudflare Email Service outbound (see next entry) now delivers to *any*
  recipient once the sending domain is onboarded, not just verified
  destination addresses — the Free-plan restriction no longer applies.

`docs/cloudflare-access-setup.md` and `docs/cloudflare-email-setup.md` were
updated to drop stale Free-plan-specific caveats.

## Cloudflare Email Service: outbound + inbound (2026-07-26, commit `9baa2e0`)

Password reset worked at the API/UI level since the previous session but
never actually emailed anyone — production always returned the generic
response with no real delivery. Closed via Cloudflare's own Email Service
(public beta) rather than a third-party provider (Resend/SendGrid/etc),
matching the platform's stay-on-Cloudflare direction. Sending mail from a
Worker by hand isn't an option regardless of provider preference: Workers
can't open outbound port 25 connections, and even if they could, Workers run
on shared anycast IPs with no controllable reverse-DNS, so major providers
would reject or spam-folder everything.

- `services/auth-api/src/mailer.ts`: `sendPasswordResetEmail()` via the new
  `[[send_email]]` binding. Never throws -- `/password-reset/request` returns
  an identical generic response whether or not the account exists, so a
  delivery error surfacing to the caller would leak exactly that; failures
  are logged and swallowed instead.
- `services/auth-api/src/inbox.ts`: inbound mail handling via Cloudflare
  Email Routing (free, unlimited, every plan). A new `email()` handler on the
  Worker's default export records from/to/subject/message-id/size into the
  existing `AUTH_DB` -- this account is already at Cloudflare's 10-D1
  Free-plan-inherited limit (10/10 databases in use), so no new database was
  spent on it. Deliberately metadata-only, no MIME body parsing: no concrete
  consumer (support-ticket creation, reply-threading) needs the body yet.
  Admin-only `GET /inbound-email` to view what's come in.
- `wrangler.toml`: `[[send_email]]` binding, `EMAIL_FROM`/`APP_BASE_URL` vars.
- `docs/cloudflare-email-setup.md`: manual dashboard/DNS steps (domain
  onboarding, SPF/DKIM, inbound routing rule) -- no API exists for onboarding
  a sending domain, same reasoning as `docs/cloudflare-access-setup.md`.

Default export of `services/auth-api/src/index.ts` changed from the bare
Hono `app` to `{ fetch, email }` so the Workers runtime can dispatch both;
`app` is now also a named export so tests keep using Hono's `app.request()`
test helper. 69/69 tests pass (10 new: mailer, inbox, inbound handler,
admin-gated route).

Still needs a dashboard walkthrough of `docs/cloudflare-email-setup.md`
(domain onboarding + DNS records) before outbound/inbound actually work in
production -- the code is deployed and live but silently no-ops on delivery
until that manual step happens, same pattern as Cloudflare Access.


## 2026-07-25 late — profile/settings, Council BYOK, Atlas shell

- Fixed the shared frontend profile/settings page after the first Phase 5 deployment exposed brittle button behavior. The page now uses safer event delegation, visible error/notice messages, disables admin/customer-only settings for insufficient roles, and compiles cleanly.
- Moved Council provider API key management into the shared profile/settings surface under `/settings#council`. Keys remain browser-local using the existing `basyrix_key_anthropic`, `basyrix_key_openai`, and `basyrix_key_openrouter` localStorage keys; they are not stored in D1 tenant settings.
- Routed the Council header `Providers` control to `/settings#council` instead of the old Council-local modal. The old modal markup remains harmless but is no longer the visible management path.
- Aligned Atlas' Astro base layout with the Basyrix app family: shared-style header, cross-app links, login/settings links, and footer language explaining it is managed through the same Basyrix app shell while preserving the full static ATT&CK/D3FEND Atlas product.
- Fixed a Worker 500/1101 edge case for `HEAD /`: frontend Workers now call `/auth/me` with `GET` when resolving identity, regardless of the original request method. Live probe confirmed `HEAD https://secops.basyrix.com/` returns 200.
- Cookie note: new self-service signups correctly return `202 pending` and no `Set-Cookie`. Session cookies are only issued after an account is active/approved and successfully logs in.

## 2026-07-25 Profile/Atlas hotfix

Merged PR #11 as `d27bb59` after CI run `196` passed.

- The Council "Providers" control no longer opens a Council-local modal. It routes to the unified Profile settings wheel at `/settings#council`, where provider API keys and Council BYOK/model config are managed together.
- Removed stale Council modal handlers that caused `Cannot read properties of null (reading 'addEventListener')` and made Council buttons appear dead after the modal HTML was removed.
- Profile settings now owns Provider API keys in the Council BYOK section. The keys remain browser-local/localStorage for the current hostname, so use the profile page on `council.basyrix.com` for keys Council requests need to send.
- Atlas now has a first-class `app/atlas.html` shell matching the rest of the Basyrix app format. The Atlas frontend Worker serves shared `app/` assets with `page: "/atlas.html"` instead of the old `soc-response-atlas/dist` shell.
- Updated frontend deploy/cache purge paths for `atlas.html`, and added Playwright coverage for the new Atlas shell plus Council's Profile settings link.

## 2026-07-26 — Workers Paid upgrade, PBKDF2 restored, Cloudflare Email Service live (inbound confirmed, outbound pending)

Account moved from Workers Free to **Workers Paid**. Two things gated on this closed out:

- `PBKDF2_ITERATIONS` in `services/shared/auth/crypto.ts` restored to OWASP's 210,000 (was 40,000 under Free's 10ms CPU cap). Paid's default is 30s/request; 210k iterations is ~28ms, no `[limits]` config needed. Existing hashes unaffected — iteration count is stored in the hash string itself, not read from the constant. `docs/cloudflare-access-setup.md` and `docs/cloudflare-email-setup.md` updated to drop stale Free-plan caveats.
- A same-millisecond timestamp tie in `services/auth-api/test/inbox.test.ts` flaked on CI's faster runner (passed locally 5/5, failed in CI). Root-caused, not papered over: `listInboundEmail` now orders by SQLite's implicit `rowid` (true insertion order) instead of the `received_at` text column, in both `inbox.ts` and the matching `FakeD1` branch.

**Cloudflare Email Service wired in** (`services/auth-api/src/mailer.ts` outbound, `src/inbox.ts` + `email()` handler inbound, `GET /auth/inbound-email` admin route, `[[send_email]]` binding) — commit `9baa2e0`. Staying Cloudflare-native rather than a third-party provider (Resend/SendGrid/etc): Workers can't open outbound port 25, and even if they could, shared anycast IPs with no controllable reverse-DNS would get flagged as spam regardless of provider choice.

**Inbound (Email Routing): done and live-verified with a real email**, not just deployed:
- Enabled on `basyrix.com` via the **dashboard** (Email Service → Email Routing → Enable) — auto-provisions its own MX/SPF/DKIM records, separate from the Email Sending ones outbound needs.
- Routing rule (`support@basyrix.com` → `auth-api` Worker) created via the Cloudflare API through a new one-off workflow, `.github/workflows/setup-email-routing.yml` (`workflow_dispatch`, re-runnable for more addresses).
- **Real permission-scope finding, worth remembering if this needs touching again**: the API token permission named "Email Routing Rules" (Zone-level) covers the `/email/routing/rules` sub-resource but does **not** cover the top-level `/zones/{id}/email/routing` enable/settings endpoint — that 403'd repeatedly (4 attempts, including with a freshly-rolled token confirmed to have the right permission and zone scope) until the enable call was dropped from the workflow entirely and done via the dashboard instead. Root-caused by testing the two endpoints in isolation, not assumed or guessed.
- **Confirmed live**: a real email sent from `m.rajulawalla@gmail.com` to `support@basyrix.com` was received and landed in the `inbound_email` D1 table via the `email()` handler, checked directly via D1 query.

**Outbound (Email Sending domain onboarding): still not done.** _(Superseded 2026-10-03: onboarding is done and a live send was received -- see the auth section above and `docs/cloudflare-email-setup.md` step 1.)_ `POST /auth/password-reset/request` keeps silently no-op'ing delivery (logged, not surfaced to the caller — deliberate, since that route must respond identically whether or not the account exists) until `basyrix.com` is onboarded to Email Sending specifically via the dashboard — a separate onboarding flow from Email Routing even though both live under "Email Service." No confirmed API path for this specific step, unlike Email Routing's rules API. See `docs/cloudflare-email-setup.md` for the exact remaining step.

Security note: a live Cloudflare API token was pasted into this chat session during the permission-troubleshooting process (a re-roll, prompted by the 403s above). User's explicit, standing call from earlier in the project: not rotating, MFA is enforced everywhere, only they have tooling access. Noted for the record each time it recurs rather than silently ignored, per that same standing instruction not to push back on it.

## 2026-07-26 — Admin webmail tool: planned, deliberately deferred (~next month)

User asked for a Gmail-like admin inbox UI for the mail already landing at `support@basyrix.com` (today, only metadata is stored — the body is read from `message.raw` in `email()` and discarded, never parsed or persisted), plus attachment support and a safety-net forward to a real personal inbox. Explicit scope decisions locked in via `AskUserQuestion`: list+read only for v1 (no reply/compose, no per-admin mailbox provisioning at signup — both named and parked by the user for later), attachments required, forwarding wanted, a dedicated new subdomain (`mail.basyrix.com`) rather than folding into Profile/Settings, admin-only access (no other role at all).

Full architecture researched and written up in a plan file rather than implemented — **user explicitly said to leave implementation for later, maybe next month.** Key decisions already made, so a future session doesn't need to re-derive them:
- Add `"mail"` as a new `Surface` in `services/shared/auth/permissions.ts`, granted only under `admin` — the existing "absent key = no access" convention (already used for `atlas` having no `council` entry) expresses admin-only cleanly with no new mechanism.
- Everything funnels through `auth-api` (already owns `AUTH_DB` and the `email()` handler); the new `mail` frontend is a thin UI + proxy Worker mirroring `frontends/atlas/`, same as every other frontend — it does not bind D1 or R2 itself.
- New D1 columns on `inbound_email` (`body_text`, `body_html`, `forwarded_at`) plus a new `inbound_email_attachments` table; a new R2 bucket (`mail-attachments`, confirmed via repo-wide grep that no bucket exists anywhere yet) for attachment binaries; `postal-mime` as a new dependency (confirmed not present anywhere in the repo) for MIME parsing.
- `message.forward()` for the safety-net copy requires the target address to be a verified Email Routing destination address — a separate verification system from the Email Sending domain onboarding already documented in `docs/cloudflare-email-setup.md`, likely still needs its own one-time dashboard step whenever this gets built.

Full detail (exact schema, route shapes, wrangler.toml diffs, CI wiring, test plan) is in `C:\Users\BRoKe\.claude\plans\swift-marinating-babbage.md` — read that file first if picking this up rather than re-planning from scratch. Nothing was implemented: no new files, no schema changes, no dependency added, no R2 bucket created.

## 2026-07-26 — Correction: the real Atlas product was never actually preserved; now fixed (commit `77f0b50`)

**This corrects a false claim in the "2026-07-25 Profile/Atlas hotfix" entry above**, which stated the Atlas Worker conversion was "preserving the full static ATT&CK/D3FEND Atlas product." It was not — that session pointed `atlas.basyrix.com` at a new Worker serving `app/atlas.html`, a 117-line hand-rolled mockup with 9 hardcoded fake playbooks, while the real product (`soc-response-atlas/`, a 225-page Astro site covering real MITRE ATT&CK techniques + D3FEND mappings, 223 content files) kept building and passing CI (`ci.yml`'s `soc-response-atlas` job) the whole time with nothing pointed at it — reachable only at its orphaned Pages fallback URL (`soc-response-atlas.pages.dev`, from before the project was renamed to `atlas` per the plain-naming convention; `.pages.dev` subdomains don't follow project renames, same gotcha documented for `home`/`basyrix-marketing` earlier in this file). **The user caught this live by actually looking at the site; it was not caught by any verification in the session that introduced it or by me until asked to look.**

Given a choice between pointing the domain back at the Pages project or making the existing Worker serve the real content, user chose the latter — keep the Worker architecture, fix what it serves:

- `frontends/atlas/wrangler.toml`: `[assets] directory` now points at `soc-response-atlas/dist` (the real Astro build) instead of the shared `app/` directory every other frontend uses.
- `frontends/atlas/src/index.js`: `page` changed from `/atlas.html` to `/index.html` (the real site's actual homepage, confirmed present in the build output). Added `redirects` for `/login.html` and `/access-denied.html` — `soc-response-atlas/src/layouts/Base.astro` links to both directly, and they live in the shared `app/` directory atlas no longer serves assets from (a real gap that would have silently 404'd/misrouted if not caught during this fix, not by live testing after the fact).
- `.github/workflows/deploy-frontends.yml`: added a build step (`npm ci && npm run build` in `soc-response-atlas/`) before the atlas Worker deploy specifically, scoped via `if: matrix.app == 'atlas'`.
- Deleted `app/atlas.html` (the mockup) and `app/test/atlas.spec.ts` (tested the mockup's fake playbook data specifically — meaningless once the mockup is gone).

**Verified live with actual content, not just status codes**: fetched `atlas.basyrix.com/` and `atlas.basyrix.com/attack/T1055/` directly and confirmed genuinely different body content (7.5KB vs 15KB) containing real technique-specific text ("T1055 — Process Injection"), not a cached/duplicated response. Also confirmed locally before pushing: `npm run build` produced 225 pages including `/index.html`, `npm run typecheck` (`astro check`) reported 0 errors, and `wrangler deploy --dry-run` read 1,573 real assets and bundled cleanly.

**Left alone, worth revisiting**: `deploy-cloudflare.yml`'s `deploy-atlas` job (`workflow_dispatch`-only) still deploys the same Astro build to the old, now-genuinely-redundant `atlas` Pages project. Harmless as-is (nothing points at its `.pages.dev` URL anymore), not retired in this pass.

**Process lesson, stated plainly**: a memory.md claim that something was "preserved" or "verified" is worth spot-checking against the live site occasionally, not just trusted — this is the second time in this project a stale/false claim in this file went unnoticed until the user looked directly (the first being the `home`/`basyrix-marketing` Pages orphaning). Prefer fetching real content and diffing it against what's expected, the way this fix was verified, over checking HTTP status codes alone.


## 2026-08-08/09 — Session: threatops merge, admin webmail built, PBKDF2 correction, TOTP MFA, and a live anonymous-exposure fix

Long session, six distinct pieces of work. Ordered as they happened.

**1. Merged `claude/basyrix-threatops-engine-a3st7h` into main** (commit `1426a3d`). DeHashed/LeakCheck/GitLab connectors, security-blog RSS, NVD + CISA-KEV CVE enrichment, Entra sign-in correlation, watchlist. One conflict, in `spec/03-threatops-engine.md`'s Phase 2 roadmap bullet — both sides had extended it independently; combined them and kept the current "SecOps" naming over the pre-rebrand "SOC Monitor". 116 threatops-api tests pass, tsc clean. Note `threatops-api` is still **not deployed** and still not in `deploy-workers.yml`'s matrix.

**2. Admin webmail tool built — this supersedes the "planned, deliberately deferred" entry of 2026-07-26 above, which said "nothing was implemented".** That is no longer true as of commit `2dbb143`. `mail.basyrix.com` is live: MIME parsing via `postal-mime`, `body_text`/`body_html` (capped 500KB) plus attachments in a new `mail-attachments` R2 bucket and `inbound_email_attachments` table, safety-net `message.forward()`, and admin-gated detail/attachment routes. Two deviations from the plan file worth recording:

- The plan said "mirror `frontends/atlas/` exactly". That was stale — atlas had since moved off serving `app/`'s static files to serving the real Astro build (see the 2026-07-26 correction entry above). Mirrored `frontends/secops/` instead, which still uses the `app/`-assets pattern.
- The plan's `apiRoutes` listed `prefixes: ["/auth", "/inbound-email"]`. Wrong: auth-api's Hono app is mounted at `basePath("/auth")`, so the new routes only exist under `/auth/*` and a bare `/inbound-email` prefix would 404. Shipped with just `["/auth"]`.

R2 had never been enabled on this account (`r2_buckets_list` returned error 10042, "Please enable R2 through the Cloudflare Dashboard"); user enabled it, then the bucket was created via the API and confirmed live. HTML mail bodies render in a **sandboxed `srcdoc` iframe** with a matching restrictive CSP (`img-src 'self' data:`) specifically so a tracking pixel in phishing/spam can't leak the admin's IP on open. Still outstanding: `FORWARD_TO_ADDRESS` needs a verified Email Routing destination address before forwarding works.

**3. Fixed two pre-existing CI failures** (commit `abe55a9`) — neither caused by the above; both were failing on earlier commits too. (a) `ci.yml`'s atlas job ran `wrangler deploy --dry-run` without building the Astro site first, so its `[assets]` directory never existed in CI; added the same build step `deploy-frontends.yml` already had. (b) `secops/soc-monitor/worker`'s `indicator()` test fixture hardcoded `first_seen`/`last_seen` to a fixed past date while every indicator test filters on `maxAgeHours: 168` relative to `Date.now()` — once 7 days elapsed past that date the fixture filtered itself out and the tests began failing for reasons unrelated to the code. Fixture now defaults to `new Date().toISOString()`.

**4. Password hashing corrected** (commit `1bbcaf8`). `PBKDF2_ITERATIONS` was 210,000, commented as "OWASP's 2023 minimum for PBKDF2-SHA256". That is OWASP's figure for PBKDF2-HMAC-**SHA512**; the minimum for SHA-256 (what this code actually uses) is **600,000**. Verified against the live cheat sheet rather than trusted from the existing comment. Bumping the constant alone would only strengthen new hashes, so added `needsRehash()` + opportunistic rehash-on-login: any stored hash below the current target is re-hashed after a successful `verifyPassword()`, migrating the 40k Workers-Free-era and 210k accounts forward without a mass reset.

**5. TOTP MFA** (commit `c375a21`), Phase 1 of the auth roadmap. RFC 6238, SHA-1/6-digit/30s — validated against all five of RFC 6238 Appendix B's official test vectors *before* being wired into anything, because the algorithm is easy to get subtly wrong (counter endianness, truncation offset). SHA-1 is not a choice: Google Authenticator hardcodes it and ignores the `otpauth://` algorithm parameter. Recovery codes are single-use and hashed. Hardened `verifySession()` along the way to shape-check the full claims set, not just `exp`, so an MFA challenge token can never be mistaken for a session despite sharing the signing secret. Deliberately refused for Cloudflare-Access accounts (409) — that path never checks `mfa_enabled_at`, and with no password `/mfa/disable` could never undo it.

**6. Closed live anonymous exposure** (commit `35edfa3`), auth Phase 2 — the most important item, and it was found by accident while auditing to *order* the remaining RBAC work.

Every backend Worker is published on `*.workers.dev` (no `routes`, no `workers_dev = false` in any `services/*/wrangler.toml`), and the `guest` role held `read` on 5 of 6 surfaces. Confirmed with live anonymous `curl`: `secops-api/reasoners`, `secops-api/policies`, `secops-api/workflows` and `council-api/policies` all returned **HTTP 200 with no credential**. `GET /reasoners` spreads each reasoner's `system_prompt` plus model/provider config, so LLM prompts and seeded policy/workflow definitions were world-readable, and every product page shell loaded with no login wall.

**Customer data was never exposed** — a guest resolves to `tenant_id: "guest"` and every tenant-scoped query returns nothing. Stating that plainly because the honest severity is config/IP disclosure plus a missing login wall, not a tenant-data breach.

Fixes: `guest` narrowed to `atlas` only (the public ATT&CK/D3FEND site stays anonymous on purpose); `tenant_id` added to the `indicators` table — the one table in secops-portal without one, so analyst-authored IOCs were readable by every tenant and anonymously; council's create-if-missing GETs no longer write rows for read-only roles (the middleware derives `need` from the HTTP method, so a GET is only ever checked as `read`); all three `/api-keys` routes gated behind admin-or-customer; and the `cors()` justification comment corrected — it still claimed "there's no cookie/session auth this could leak", untrue since the session middleware landed.

Two decisions worth keeping:

- `POST /workflows/compile` was raised from `read` to `write`, then **deliberately reverted**. Once `guest` lost secops access the anonymous-CPU-burn rationale was gone, and raising it would have broken the automation designer's Simulate button for read-only demo accounts. When an earlier fix removes the *reason* for a later item, re-check the item instead of applying the plan mechanically.
- The new guest guard test was verified **non-vacuous** by temporarily restoring the old matrix and confirming it fails. Every other secops-api test authenticates with an API key and would not have caught the regression — a green suite proved nothing here on its own. (Per the process lesson in the 2026-07-26 entry above: verified by observing the failure, not by assuming.)

**Verified after deploy, not just in CI**: re-ran the same anonymous `curl`s against production — all four now return **401**, while `/health` correctly still returns 200.

New `docs/auth.md` documents the whole model (three auth paths, the role x surface matrix, tenancy, where enforcement actually happens, and the API-key limitations). The phased roadmap for the rest is in `C:\Users\BRoKe\.claude\plans\give-me-the-phase-majestic-sky.md`: Phase 3 API key lifecycle + scoping, Phase 4 CI enforcement guard, Phase 5 granular per-surface actions, Phase 6 per-tenant custom roles. Phase 3 carries the load-bearing choice — settle the grant serialization format (`"<surface>:<action>"` strings) once, or migrate every issued key again in Phases 5 and 6.

## 2026-08-09 — Session 2: API key scoping, action vocabulary, abuse limits, session hardening, CSP, logout, and a real-geolocation map

Continuation of the same day's earlier session. Six commits, all deployed and verified in production.

**1. API key scoping + lifecycle — auth Phase 3** (`52f0b9d`). The only privilege/revocation hole on a deployed service. `api_keys` had **no owner column at all**, so "disable this user and revoke their keys" wasn't merely unimplemented, it was inexpressible; and the api_key branch of `authenticate()` never re-read the owning user (unlike the session branch), so demoting or disabling someone left their keys at full strength forever. Keys now carry `created_by_user_id`/`scopes`/`expires_at`/`last_used_at`; authentication loads the owner, rejects unless active, and clamps grants to the owner's *current* roles — **demotion narrows a key and disabling kills it with no explicit revoke**. Default expiry 90 days, `expires_in_days: null` to opt out.

**Pre-flighted production before designing the migration: zero rows in `api_keys`.** That turned a fiddly grandfathering problem into a clean cutover — no deprecation window needed. Worth doing that check first on anything similar.

**The grant format is now settled and should not be reopened:** concrete `"<surface>:<action>"` strings, `*` accepted only as *input* sugar expanded at creation so nothing stored contains a wildcard. Phases 5 and 6 both persist grants; a `Record<Surface, Access>` blob would have meant re-migrating every issued key twice.

**2. Action vocabulary — auth Phase 5** (`164b090`, `1d1f271`). Before building, checked what the code actually asks for: **every route demanded exactly `read` or `write`**. So inventing generic verbs (approve/export/ingest) would have added permissions nothing checks — the same speculative generality trap as elsewhere. Grounded it instead in operations that already exist and cost something materially different: `execute` (running a workflow) and `deliberate` (Council deliberation, the only route that spends model tokens per call). A role's `write` expands to every action on that surface, so the MATRIX stays read/write, adding an action needs no matrix edit or migration, and the ~40 `requireSurfaceAccess` call sites were untouched. The granularity lives exactly where it matters: a CI key can hold `secops:execute` *without* `secops:write`.

Also: `isCrossTenant()` now replaces the duplicated `roles.includes("admin")` on both settings routes. **Deliberately not done** — collapsing `requireSettingsManager`/`requireKeyManager` onto `canAccess`, which the plan suggested: it needs a `settings` Surface no route enforces.

**3. Abuse limiting + session hardening — Phase 2b** (`1d1f271`). `POST /password-reset/request` had **no rate limit at all** — every call minted a token and sent mail, so it was an inbox-bombing tool aimed at any address the caller named, and it burned the 3,000/month email quota. Now 3 per 15 min, with two deliberate details: keyed `reset:` **separately from login** so reset spam can't lock someone out of signing in (that would make the limiter its own DoS), and a limited caller still gets the identical generic 202 — a 429 only for real accounts would confirm which addresses exist. `sessions.expires_at` is now enforced alongside the JWT `exp`, so the database stays authoritative even if a signing secret leaked. Enabling MFA now revokes every *other* live session (keeping the current one): people turn MFA on precisely when they suspect compromise.

**Still open and worth knowing:** there is **no IP-based limiting anywhere**. All limits are email-keyed, so password *spraying* across many accounts never trips them, and lockout-DoS remains possible. Cloudflare WAF zone rules are the intended fix, not hand-rolled D1 counters.

**4. Input/output hardening — Phase 2c** (`1d1f271`). The audit found **no live XSS, SQLi, IDOR or path traversal**, and that's stated plainly rather than padded into work: SQL is fully parameterized (the `${where}` fragments interpolate developer-authored clause strings holding `?` placeholders), every by-id route on a deployed service threads `tenantFilter(auth)` into the *store lookup* including writes, and the only request-data-to-key path (R2 attachment filename) was already sanitized. Shipped defensively: CSP added to `council.html` (renders LLM output — highest value), `fabric.html`, `index.html`, `login.html`; the `onclick="loadSaved('${w.id}')"` idiom replaced with data attributes + a delegated listener — never exploitable since ids are server UUIDs, but note `x()` escapes `& < > "` and **not** single quotes, so wrapping it would not have helped.

**5. Logout button** (`1d1f271`). `/auth/logout` existed but **nothing in any UI called it** — there was no way to sign out short of clearing cookies by hand. Added to the settings page, which every app reaches via the profile wheel, so one change covers all surfaces. It revokes the session row server-side (so a copied cookie also stops working) and clears per-browser BYOK keys.

**6. SecOps map: real geolocation, selection-driven** (`47051e1`). Two separate bugs behind "messy map, dark map doesn't render".

*Messy:* the coordinates were **fabricated** — every indicator plotted at a position invented client-side from a coarse US/EU/APAC bucket jittered by a hash of its id. Thousands of indicators became an unreadable field of markers at meaningless positions, and a plotted point reads as "this is where it is". Now nothing plots until you select an indicator, and the position is real: new `GET /indicators/:id/geo` extracts the host (bare IP, domain, or URL), does **forward** DNS via Cloudflare DoH for hostnames (the user asked about reverse DNS — name→address is the direction needed), geolocates the IP through a keyless provider, and caches by IP in D1. Server-side on purpose: swappable provider, shared cache, and **the page's CSP never needs a third-party host**.

*Dark map:* not map code at all — `app/_headers` allowed `tile.openstreetmap.org` but never `basemaps.cartocdn.com`, which the basemap was switched to in `16105b0`, so every dark tile was CSP-blocked.

**Verification habits that earned their keep this session**, both worth repeating:
- **Proved guards non-vacuous.** The API-key scope test was checked by disabling the grants gate and watching it fail. A green suite proves nothing on its own — the earlier guest-access test would have passed regardless, because every other test in that file authenticates with an API key.
- **Verified the lazy D1 migration actually applied in production.** `ensureColumn` only runs on first DB touch, so a green deploy proved nothing; forced it with a request that mints no token and sends no mail, confirmed all four columns, then confirmed the probe left no rows behind.

New docs: `docs/auth.md` substantially extended (action vocabulary, abuse-limit table, session rules, settings audit, IDOR convention) and `secops/soc-monitor/docs/indicator-geolocation.md` added — including the accuracy caveats that matter for threat intel, notably that **CDN-fronted domains geolocate to the edge PoP, not the origin**.

## 2026-08-10 — Two real breaks found and fixed: a CSP regression I caused, and mail.basyrix.com never having had DNS

User reported "something's broken". Investigating turned up two genuine faults plus one improvement.

**1. `fabric.html` was broken by my own CSP (regression from `1d1f271`).** The CSP added to the "uncovered" pages was copied from the self-contained ones, but `fabric.html` is the single page here that is *not* self-contained — it pulls lucide icons from unpkg and Inter/IBM Plex Mono from Google Fonts. Both were blocked outright, so the page shipped with no icons and no webfonts. Fixed by naming exactly what it uses, including `font-src https://fonts.gstatic.com` — allowing only the *stylesheet* host (`fonts.googleapis.com`) renders the CSS but blocks every glyph, which would have looked fixed while still being broken.

**Process failure worth keeping:** my original "check" of these pages read raw HTML with curl and grepped it. That cannot possibly detect a CSP violation, because nothing executes. The fix was verified by rendering **every** CSP'd page in a real browser with its actual shipped policy and asserting zero blocked requests — which is how the break was found in the first place. Static inspection is not verification for anything browser-enforced.

**2. `mail.basyrix.com` had never resolved — deployed but NXDOMAIN since `2dbb143` on 2026-08-08.** `wrangler deploy` creates the *Worker route* from `wrangler.toml`, but **not** the DNS record, and a route only matches once the hostname already resolves to Cloudflare's edge. The webmail work added `mail` to the deploy matrix and verified dry-run + CI + the deploy job (all green) but never created a DNS record and **never actually loaded the hostname**. Two days unreachable. Fixed by creating a proxied `CNAME mail.basyrix.com -> basyrix.com`; the Worker route already existed. Verified `302 -> access-denied?code=401&surface=mail`, which is correct — admin-only surface, anonymous caller.

Added `.github/workflows/add-app-hostname.yml` for this. Deliberately **not** a restoration of `setup-hostnames.yml`, which was deleted in `12ffe89` for being destructive: it deleted every existing A/AAAA/CNAME for a host before recreating it, across every app on each run. The replacement handles one explicitly-named hostname, never deletes anything, and is dry-run unless `apply=true`.

**Debugging note that cost time:** after the record existed, local `curl` still said `Could not resolve host` (curl error 6) because the local resolver had negative-cached the NXDOMAIN. A public DoH resolver showed it resolving fine. When DNS "still looks broken" right after a change, check a public resolver and/or `curl --resolve host:443:<cf-ip>` before concluding anything.

**3. Inter-worker call moved onto Cloudflare's internal network.** `secops-portal` called `council-api` via its public `workers.dev` hostname — a full DNS + TLS round-trip out to the internet and back between two Workers in the same account. Now dispatches through a `COUNCIL_API` service binding, the pattern every frontend already uses. `COUNCIL_API_URL` stays only as a fallback. Besides latency, this decouples the call from `council-api` remaining publicly reachable, which matters because taking the backends off their public workers.dev hostnames is a sensible next hardening step (see the "backends are public" note above). Covered by a test asserting the binding is preferred *and* that global `fetch` is never called — without that second assertion a regression to the public path would still pass, just slower.

## 2026-08-10 (later) — Incident: five faults behind "it's all broken", three of them mine

User reported the platform broken, then "can't see anything even logged in", then a screenshot of raw JSON in place of the app. Five distinct faults. Recording all of them because three were self-inflicted and the verification gaps that let them ship matter more than the fixes.

**1. The Profile/MFA page was completely dead — since `c375a21`, unnoticed for two days.** The settings page is built as a JS template literal in `frontends/shared/frontend.js` and contains its own inline `<script>`. The MFA code wrote `.join("\n")`. **Inside a template literal that single backslash is consumed at evaluation time**, so the *emitted* script carried a real newline inside a string literal — unterminated string, SyntaxError, entire page script dead. Symptom: "Loading profile..." forever, inert MFA tab, non-functional approvals/settings/logout.

**Nothing in the pipeline could see it.** `node --check frontends/shared/frontend.js` passes because the *outer* file is valid; the damage exists only in generated output. tsc doesn't look at it. The Playwright suite covers `app/*.html`, not this Worker-generated page. It shipped green. Fixed with `\\n` plus a regression test (`services/auth-api/test/settings-page.test.ts`) that evaluates the template the way the Worker does and parses the result. **The test caught the same mistake a second time within a minute — in the comment written to explain the trap.** Keep that test; this class of bug is invisible otherwise.

**2. `JWT_SIGNING_SECRET` was never set on 3 of 5 services.** `set-jwt-secret.yml` only covered auth-api and secops-api; its own comment said any later service "needs the same secret set the same way", and that never happened for council-api, automations-api or secops-portal. `authenticate()` guards verification with `if (cookie && secret)`, so with no secret it **silently skipped session verification and treated every logged-in user as a guest**. Invisible while `guest` still had read access; a total outage the moment the guest lockdown (`35edfa3`) removed the cover. The lockdown didn't cause this — it exposed a latent misconfiguration that had been silently signing everyone out. Fixed by looping the secret over every Worker binding AUTH_DB, and by making "cookie presented, no secret configured" a **500 naming the missing variable** instead of a silent downgrade to anonymous.

**3. A stale cookie rendered raw JSON instead of the login page.** `resolveIdentity()` treated *any* non-OK from `/auth/me` as a server error and returned `{"detail":"could not resolve auth identity"}` as the whole response. A 401 there means the credential is bad, not that the server failed — and because the dead cookie stayed in the browser, every subsequent page did the same, with no way out but manually clearing cookies. Rotating the secret in fix #2 invalidated every live session at once and turned this latent flaw into a site-wide outage. Now a rejected credential resolves to the signed-out identity and the redirect carries a `Set-Cookie` expiring the dead session (matching Domain/Path, or the browser keeps it and the user bounces off the login wall forever).

**4. `fabric.html` broken by my own CSP** (`1d1f271`). The policy was copied from the self-contained pages, but fabric.html pulls lucide from unpkg and Inter/IBM Plex Mono from Google Fonts — both blocked. The original "check" read raw HTML with curl and grepped it, which **cannot detect a CSP violation because nothing executes**. Re-verified by rendering every CSP'd page in a real browser with its actual shipped policy, asserting zero blocked requests. Note `font-src https://fonts.gstatic.com` is required separately: allowing only the stylesheet host renders the CSS but blocks every glyph, i.e. looks fixed while still broken.

**5. `mail.basyrix.com` had no DNS record** — see [[deploying-a-worker-does-not-create-dns]].

**Also done:** secops-portal → council-api now goes over a **service binding** instead of a public `workers.dev` round-trip (faster, and decouples it from council-api staying publicly reachable).

**Diagnostic notes worth reusing:**
- Distinguishing which 401 a service returns is a precise probe: `"sign in to access this"` = the guest fallback (secret missing, cookie ignored); `"session expired or invalid"` = the secret is present and the cookie was genuinely verified. That single distinction proved fix #2 without needing credentials.
- D1 is the fastest way to settle "is login even working" — sessions being created, plus `login_attempts` for lockouts, plus `mfa_enabled_at`, answered in one query what guessing could not.
- `POST /auth/logout` always emits `Set-Cookie` regardless of auth, which makes it a clean non-mutating probe for whether cookies survive the frontend proxy.
- A local resolver negative-caches NXDOMAIN long after a DNS fix lands; verify via a public DoH resolver or `curl --resolve` before concluding anything.

**Requested for later:** an admin **maintenance mode** that force-logs-out everyone — the point being to make that an intentional one-click action rather than a side effect of rotating a signing secret. Recorded in the plan file alongside the still-missing per-user "log out everywhere".

## 2026-08-12 — Security baselines from the SecurityBaselines repo, wired into secops and deceng

The Microsoft security baselines built in the separate `SecurityBaselines` repo (Intune,
Defender for Endpoint / Office 365 / Cloud Apps, Purview) now exist inside this platform.
`policy/security-baseline-requirements.md` had described this as a TODO since before that
repo existed; it is now the status doc for what got built and what didn't.

**Architecture, and why it's split in two.** `SecurityBaselines` is a separate repo with no
shared runtime — a Worker has no filesystem and the two deploy independently — so nothing
can read it at request time. `services/secops-api/scripts/build-baselines.mjs` extracts it
ahead of time into `src/baselines.generated.ts`: 183 baseline files with product, platform,
category, what each configures, and a sha256 + path per file, plus the source repo's commit
in the header. `--check` re-derives and fails when the two have diverged, which is what
makes catalog drift provable rather than suspected.

The generator extracts **facts only**. Severity, which posture policy an item backs, and
every control mapping live in the hand-written `src/baselines.ts`. That split is the whole
point: regenerating after an upstream change can add or re-describe catalog items, but it
cannot quietly downgrade a severity or drop a control mapping somebody signed off on.

**Posture policies are not action gates.** 24 fail-closed posture policies in
`baselines.ts` ask deterministic questions of observed configuration ("is BitLocker on?")
and have **no reasoner** — there is nothing to assess, only something to check. They are
deliberately kept out of `POLICIES` in `data.ts`, whose invariant (asserted in
`data.test.ts`) is that every entry has a reasoner because every one is preceded by an LLM
reason node. Keeping them separate preserved that invariant instead of weakening it. The
two baseline *remediation* gates (`wf-010` Intune drift, `wf-011` MDE protection regressed)
do live in `data.ts`, because "genuine drift vs staged pilot ring vs offline device" is a
real judgment and wants a reason node.

**`latestDecisions()` added to `engine.ts`.** `controlStatus()` only asks *when* evidence
last arrived, which is right for incident-response controls — the arrival of a gate decision
is itself the evidence. Baseline posture needs the verdict too: a policy evaluated ten
minutes ago and denied is a live violation, not a fresh-therefore-fine control. Hence four
states, not two: `compliant` / `violation` / `drift` / `unproven`. `unproven` is the start
state and the important one.

**Coverage, stated rather than rounded up.** 106 of 183 catalog items are claimed by a
posture policy; the other 77 report as `unmapped` and are never folded into the mapped
count. Two deliberate omissions: **no CIS control numbers** (the requirements doc asks for
CIS Azure Foundations, but a CIS number cited without the benchmark to hand is a citation
that looks authoritative and isn't), and **no Defender for Cloud policy** (SecurityBaselines
has no MDC content, so an MDC policy would gate on a baseline that doesn't exist).

**Surfaces.** A Baselines tab in `app/monitor.html` (secops: tiles, posture table, filterable
catalog) and in `app/fabric.html` (deceng: per-product coverage cards + posture rows). Both
reach `secops-api` via a new `SECOPS_API` service binding on their frontend Workers, routed
only for `/baselines` — the secops frontend already routes `/health` and the rest to
`secops-portal`, so a broader prefix would have hijacked them. Both tabs fetch **lazily on
first open**: `fabric.spec.ts` asserts zero failed network requests on load, and fabric is
otherwise a fully static page served in contexts with no engine behind it.

**Known limitation, deliberately visible.** Evidence is caller-supplied attestation, not
observation — there is no Graph connector, so `POST /baselines/evaluate` takes the observed
config in the request body and records the exact context it was given alongside the verdict.
The connector that replaces this (Graph read path + baseline *deployment* write path;
Lighthouse/GDAP + Graph B2B + Entra B2B for multi-tenant, Graph app registration + Entra
External ID for single-tenant; secops and Hyper-Automation execute, Council drafts candidate
policies, deceng governs them through the existing `governance.policy_change_approval`
meta-gate) is specified at the end of `policy/security-baseline-requirements.md`. A
Council-drafted policy is a proposal, never a live gate.

**Tests:** 96 vitest in secops-api (24 new), 33 Playwright in app/ (5 new). Both suites green.

## Mail portal (2026-09-16)

`mail.basyrix.com` is now a full webmail surface, not the read-only inbound log it was. New
backend `services/mail-api/` (Hono, mounted at `/mail`, proxied by `frontends/mail`), new portal
`app/mail.html`, new external-recipient page `app/secure.html`. Full write-up:
`docs/mail-portal.md`.

What it is:

- **WYSIWYG multimedia composer.** Formatting, headings, lists, tables, links, colour, emoji;
  inline images/video/audio by drop, paste or picker; attachments to 25 MB. Media uploads to R2
  (`outbound/` prefix in the existing `mail-attachments` bucket) and is referenced by `cid:`.
- **Four encryption modes**, chosen per message: `none`, `portal`, `smime`, `pgp`, plus `label`.
- **Purview-compatible sensitivity labels** with real `msip_labels` headers.

Rules that must be preserved:

- **`portal` encryption is genuinely end-to-end and must stay that way.** The CEK is generated in
  the composer's browser; only ciphertext and per-recipient wrapped keys reach the Worker. There
  is deliberately no server-side path to unwrap one. An encrypted draft stores ciphertext only —
  never keep a plaintext copy "for the drafts list". `test/envelope-roundtrip.test.ts` is the
  guard: it reimplements both browser halves and asserts the stored envelope leaks no plaintext.
- **Passcodes are shown once and never stored** — not in D1, not in the envelope. The sender
  delivers them out of band. That is the design, not an omission.
- One secure link **per recipient**, each addressing only that recipient's key slot. A shared link
  would let one recipient grind another's passcode and would make revocation all-or-nothing.
- Secure-link failures (missing / expired / over open-count / revoked) all return **one identical
  message**, so probing tokens reveals nothing. The open-count check lives inside the `UPDATE`'s
  `WHERE` clause so racing requests cannot both win.
- The reading pane has **two independent layers**: `HTMLRewriter`-based sanitisation in
  `src/sanitize.ts` (allowlists, never regex) *and* an iframe with `sandbox=""`. Neither is
  sufficient alone; do not remove either. Remote images stay blocked until the reader opts in.

Microsoft 365 cutover — **no code change**. Setting `MS_TENANT_ID`, `MS_CLIENT_ID`,
`MS_CLIENT_SECRET` and `MS_MAILBOX` switches `resolveProvider()` onto Graph automatically, which
unlocks S/MIME, PGP, MIP-enforced labels and `cid:` inline media (all four need a transport that
accepts raw MIME, which Cloudflare Email Service does not). `MAIL_PROVIDER` forces either
transport for rehearsal/rollback; asking for `graph` without credentials is a hard error rather
than a silent downgrade, because a deployment that thinks it is protected and is not is the
failure worth being loud about. The Entra app registration needs an **Exchange application access
policy** — Graph application permissions are tenant-wide by default.

Storage is in the existing `auth` D1 database under `mail_*` (no eleventh database — the account
is at Cloudflare's 10-D1 limit). Inbound mail is still owned by auth-api's `email()` handler;
mail-api only *reads* `inbound_email` / `inbound_email_attachments`.

Wired into CI (`worker-services` matrix), `deploy-workers.yml` and `set-jwt-secret.yml` (mail-api
binds `AUTH_DB`, so it needs the same `JWT_SIGNING_SECRET`). 59 tests, typecheck clean, both
wrangler dry-runs pass.

Still open: S/MIME and PGP payload construction in the composer (the MIME envelopes and key
storage are done; the CMS/OpenPGP packet encoding is not), real MIP label GUIDs once the tenant's
labels are published, and read/unread state — Email Routing exposes none, so everything currently
reports as read.

### Mail access and administration (2026-09-16, same branch)

Mail is **off by default for every account** and is **not in any app's header nav** — both
deliberate, do not "fix" either by adding a nav link.

- `mail` is a role in `permissions.ts` carrying the mail surface and nothing else. Roles union, so
  approving someone is adding `mail` to what they already have. It is admin-grantable only
  (`ADMIN_ASSIGNABLE_ROLES`), never self-service (absent from `ASSIGNABLE_ROLES`).
- The only UI entry point is **Settings → Mail**, revealed from the roles the profile already
  returns. A static header link was considered and rejected: mail is granted per person, so a link
  every app shows would send almost everyone to access-denied.
- `app/mail-admin.html` is the admin portal — mailbox creation plus granting/revoking the mail
  role. `/mail/admin/*` requires `admin` specifically, not just the mail surface: being approved
  for mail lets you read and send, not mint addresses. It reuses `/auth/users` for role changes
  rather than reimplementing user management.

`src/provisioning.ts` has the same two-backend seam as delivery. Hard boundaries of Graph, not
gaps: **shared mailboxes and mailbox permissions (FullAccess/SendAs) cannot be created through
Graph at all** — Exchange PowerShell only. Those return `pending_manual` with the exact command;
the portal shows it and offers "Mark active". A 365 user created without a licence is also
`pending_manual`, because an unlicensed account has no mailbox.

**Trap worth remembering**: the settings page is a JS template literal inside
`frontends/shared/frontend.js`. A backtick in a comment *inside* it terminates the literal and
kills the whole page script while `node --check` still passes. `auth-api/test/settings-page.test.ts`
evals the template specifically to catch this — it caught exactly that mistake during this work.

### Mail admin sees rules created outside the portal (2026-10-03)

`mail-admin.html` only listed `mail_mailbox` rows, so `support@basyrix.com` (made by
`setup-email-routing.yml`) and any dashboard rule were invisible, and creating one of those
addresses would have added a second competing rule. `CloudflareProvisioner.listUpstream()` now reads
the zone's rules + catch-all; `reconcileUpstream()` (pure, tested) splits them into unmanaged
"external" rules with an adopt blocker, and managed rows whose rule is gone upstream. New
`POST /admin/mailboxes/adopt` and `/:id/release`; create returns 409 for an address already routed
outside the portal. "Already managed" is checked across all tenants because rules are zone-wide.
Deleting a rule that is already gone upstream is treated as success. Also hid the empty status pill
next to "Create mailbox".

### Per-user mailboxes (2026-10-03)

Mail was one shared inbound stream: everyone with the mail role read everything, and the composer's
From was taken from the request **unchecked** (anyone could send as any @basyrix.com address). Now:
`mail_mailbox_member (mailbox_id, user_id, can_send)` decides who opens which mailbox; every
`MailProvider` read takes a `MailboxScope` (envelope recipient on Cloudflare, `/users/{address}` on
Graph); local drafts/sent/failed belong to their From mailbox; From must be a mailbox the sender can
send as, re-checked at send. `src/access.ts` resolves a caller's mailboxes. Admins get the
unassigned stream but NOT other people's mailboxes unless `MAIL_ADMIN_OVERSIGHT=true` (read-only,
logged as `mail.oversight_access`). Membership requires the account already reach the mail surface.
Tests in `test/mailboxes.test.ts` run real SQL via `node:sqlite` (`test/sqlite-d1.ts`) and were
mutation-checked. Trap: the portal's `safeApi` falls back to demo data on any 403, so mailbox 403s
carry a `code` (`no_mailbox`, `cannot_send_as`) that it now refuses to swallow.


## SecOps redesign, Bashir, God's Eye in SecOps (2026-10-08)

**SecOps UI (`app/monitor.html`).** Same header as Decision Engine / Hyper-Automation, plus a grouped
left rail (Triage, Investigate, Detections, Response, Posture) replacing 11 flat tabs. Overview leads
with the alert-load funnel (raw alerts -> situations -> open), the governance ledger (share of
situations that crossed a policy gate / ran a governed workflow / got a Council review) and open
situations ranked by risk. Situations is a split view: queue + case workspace with the
Trigger -> Reason -> Gate -> Action -> Audit lane, one primary action (Evaluate policy), grouping
reasons, merged evidence timeline, Bashir, and j/k/e/c/a keyboard triage. Only critical is red.
Title `Basyrix | SecOps`. `.mode-tab[data-tab]` buttons are the test/capture hooks; row actions moved
from the table into `#sit-panel`.

**Bashir** (user-chosen name; not "Brain"). `secops/soc-monitor/worker/src/bashir.ts`, pure and
deterministic, no LLM and no Council models. Recall (precedents by rarity-weighted shared entities,
title overlap, category, each with a `why`), entity memory, and an outlook over analyst verdicts
that stays silent below 3 labelled precedents and needs a 75% majority to lean. It only suggests;
the guardrail line says so on every report. Learning signal is `situation_verdicts` (latest verdict
per situation: true_positive / false_positive / benign). Routes: `GET /situations/:id/bashir`,
`POST /situations/:id/verdict`, `GET /bashir` (campaigns = union-find over shared non-common
entities; an entity in >25% and >3 situations is ignored for linking). `frontends/secops` proxies
`/bashir`. Tests: `test/bashir.test.ts`.

**God's Eye in SecOps.** Native "God's Eye" view reads `GET /spyshield/godseye?scope=tenant` via a new
`SPYSHIELD_API` service binding on `frontends/secops` (exact route only; spyshield-api enforces the
business plan, 401/403 render the Shield for Business explainer). The full globe stays at
spyshield.basyrix.com/godseye.

**Decisions from the user this session.** Mobile EDR first (grow Shield into iOS/Android fleet EDR;
no desktop agent yet). Family product scope: family phone scans, scam and link checks, breach and
identity alerts, parental guardrails, and wandering protection for neurodivergent kids. Marketing
sites for every product need work. Never disparage competitors in copy; position on our own merits.
These change the "EDR is a non-goal" line above for post-SecOps-launch planning.

**Maps.** No Protomaps and no keyed tiles today: SecOps 2D map uses CARTO dark_all raster (free tier
licence is limited for commercial use), God's Eye uses OpenFreeMap. Proposed: self-host Protomaps
PMTiles on R2 for both.

### Ask Bashir, Bashir in Council and the gates, settings placement (2026-10-08)

- Munchkin (branch `ccr-82cd8acd-nanvir`, not merged) is the local desk/field agent; Bashir is its
  "big brother", the platform analyst inside SecOps. Same principle: AI can execute, Basyrix authorizes.
- Council: every situation deliberation (`deliberateOnSituation` in the portal's index.ts) now adds
  Bashir's team memory as plain prose (`councilBrief`), never a format instruction (see
  VERDICT_NOT_REQUESTED). Provenance stores Bashir's precedent ids and the question.
- `POST /situations/:id/ask {question, api_keys?}`: Ask Bashir. Council answers in prose; the proposed
  action comes from `proposeAction` (deterministic: Bashir FP lean -> close_false_positive policy,
  else situation type -> response policy), never from parsing model text. Shares the Council spend cap.
- Gates: `/situations/:id/decide` puts `bashir.{lean,confidence,labelled,verdicts,precedent_ids}` in
  the policy context. New secops-api policy `governance.triage.close_false_positive_v1` allows only
  with lean false_positive, confidence >= 0.8, labelled >= 3; fails closed without Bashir.
- UI: Bashir section leads the case panel (ask box, suggested questions, answer with Council scores,
  proposal with "Run through gate"; a gate allow on the FP policy offers "Close as false positive",
  which records the verdict and closes). `c` focuses the ask box.
- Settings: every app header has a real settings button (`data-basyrix-settings`); frontend.js only
  injects the floating button when a page has no slot, and that fallback is now neutral. The
  /settings page has the shared header, grouped sections (Account / Organisation / AI and
  automation) and "AI models" (was "Council BYOK models") covers Council and Ask Bashir.
- Mail lag (fixed same day): mail.html, mail-admin.html and /settings all loaded in serial request chains. Now independent requests run together; mail caches folder lists (shown instantly, revalidated) and opened inbound messages; the inbox list reads only the first 600 chars of each body (substr in SQL) instead of 100 full bodies; mail-admin draws mailboxes from `GET /admin/mailboxes?upstream=0` first and fills in the Cloudflare routing view after; the catch-all is fetched alongside the rule pages. `app/test/mail.spec.ts` pins the overlap and no-refetch behaviour (verified failing on the old page).

### Why Bashir looked empty, sample situations, 9 threat feeds (2026-10-09)

- Production secops-portal D1 had **0 situations and 0 dashboard events** (checked read-only):
  nothing had ever been ingested, so the queue and Bashir had nothing to show. 27,717 feed
  indicators and 5 Council reviews existed.
- **Intel recall** (`src/intel.ts`, `findIndicatorsForEntities` in store.ts): every situation's
  ip/domain/url/hash entities are matched against the feeds (ip matches bare IPs and ThreatFox
  `ip:port`; domain matches domains and URLs on exactly that host; IPs match CIDRs). Bashir reports
  `intel`, the outlook names the feed when there's no history, Council gets the matches, an
  actionable C2/malware match proposes `governance.network.c2_block_v1`, gate context gains
  `bashir.intel_matches` / `intel_actionable`. Tor exits are context, never a block.
- **Samples**: `POST /samples` / `DELETE /samples` (portal, write). 15 alerts -> 13 situations
  (8 closed with verdicts, 5 open) built by `src/samples.ts` with fictional people at
  `northwind.co`; C2/phishing values are picked from the live feeds at load time. Marked by event id
  `sample-<tenant>-N` and source `basyrix-sample`; removal deletes only those. Empty workspaces show
  "No alerts have reached SecOps yet" with Load sample situations / Connect a source.
- **Feeds** (`FEEDS` in index.ts): rows = ThreatFox, Feodo Tracker, MalwareBazaar, OpenPhish,
  URLhaus (cap 10k); lists = IPsum L3, Emerging Threats compromised, Tor exits, Spamhaus DROP (CIDR).
  Lists are one `intel_lists` row each (JSON items, matched in memory, cached 15 min). Rows are
  written by `bulkUpsertIndicators` (batched INSERT ... ON CONFLICT on the new unique index
  `idx_indicators_tenant_key`, DO UPDATE only when something changed; last_seen at day granularity).
- **D1 write safety**: since 2026-09-01 the Workers Free plan fails *all* D1 queries on the account
  after 100k row writes/day, which would take auth down everywhere. Feed writes stop at
  `FEED_DAILY_WRITE_BUDGET` (default 20,000/day, tracked in `feed_write_budget`) and resume next day.
  Index build on the existing ~27.7k rows costs ~55k writes once. The account is on Workers Paid
  (since 2026-07-26, reconfirmed 2026-10-09), so the budget is cost control, not a hard Free-plan
  cap; it can be raised.

## SecOps lab and CloudTrail detections (PR #33, 2026-10-09)

- `secops/soc-monitor/worker/src/lab.ts` + Lab view in `app/monitor.html`: simulated agents and three
  ATT&CK-mapped scenarios replayed through the real ingest and correlation path, with a scorecard per
  run. Lab data is marked `basyrix-lab`, uses its own customer id, and "Clear lab" removes it.
- `cloudtrail.ts` detections; `POST /ingest/cloudtrail` (tenant auth, `?lab=1` for lab data).
- Floci (MIT, local AWS emulator; sibling emulators exist for Azure, GCP and OCI) is the planned lab
  backend. The account is on Workers Paid, so Cloudflare Containers can host it; Floci's Docker-backed
  services (RDS, ECS, EC2) need a Docker socket and are not expected to work there.
- User decision 2026-10-09: build the CSPM first, then multi-cloud labs.

## Cloud posture and multi-cloud lab work (2026-10-09, in progress)

- AWS CSPM phase on `ccr-18194c16-duhpyu`: 21 resource-level AWS Foundations checks in
  `checks-aws.ts`, tenant-scoped encrypted connections and latest results in D1, stable posture
  events through dashboard/situation correlation, `/cspm/*` API routes, and a Cloud posture view
  in the SecOps monitor. The view explains the read-only SecurityAudit IAM setup. AWS protocol,
  route, and 1440px/390px browser tests pass. A Floci CI job seeds public S3 policy, console user
  without MFA, open SSH group, stopped trail, unrotated KMS key, and clean S3 controls. Local Floci
  seed/scan passed. See `docs/cloud-posture.md` for configuration and API details.
- User expanded the lab scope on 2026-10-09: use `labs.basyrix.com` (final spelling) and support a
  cloud and security engineering training platform on the full Floci family, including OCI alongside
  AWS, GCP, and Azure. Keep exercises on emulator
  services that run without a Docker socket in Cloudflare Containers.
- Phase 2 on `codex/cspm-multicloud`: GCP service-account OAuth, Azure service-principal ARM, and
  OCI RSA-signed read-only clients; 6 GCP, 7 Azure, and 2 OCI checks; provider-specific SecOps
  onboarding and the same encrypted connection/result/situation path. Local Floci integration scans
  passed for all three. Floci AZ does not implement ARM blob container inventory/public-access state;
  that check reports an error in emulator scans. Azure labs use NSG and SQL/PostgreSQL/MySQL
  firewall controls, because the emulator also does not reliably update vault recovery and storage HTTPS settings.


- Phase 3 on `codex/basyrix-cloud-labs`: `frontends/labs` serves `labs.basyrix.com` with four
  private Durable-Object-backed Floci Container classes. `app/labs.html` has a four-cloud curriculum,
  live resource inspection, guided repairs, per-objective assessments, saved practice history, and
  downloadable reports. It reuses the same Basyrix login and the same CSPM checks through `fetchImpl`.
- Lab state is learner- and tenant-scoped in D1. Atomic daily limits allow four starts, a unique
  partial index permits one open session per exercise, and a five-minute lease serializes operations.
  Readiness is marked after seeding finishes; durable repair actions replay after an idle restart.
  Containers have no outbound Internet, sleep after 15 idle minutes, and are destroyed when ended.
  Saved assessments survive termination. Only in-process management APIs are in the curriculum.
- Live Floci tests cover AWS, GCP, Azure, and OCI seed/scan/repair/rescan flows. Repairs preserve other
  controls and can be repeated in any order. CI runs the same exercises against four fresh service
  containers. The Worker dry run recognizes all four bindings. See `docs/cloud-labs.md`.
- Phase 1 PR #35 and phase 2 PR #36 are green in CI. They remain unmerged; the phase branches are
  stacked, with PRs targeting main and later branches carrying their prerequisites until the earlier
  PRs are approved and merged. The user authorized merging and production deployment on 2026-10-09.

## Maps, alert flows and God's Eye in SecOps (2026-10-09)

- **Basemap:** CARTO (SecOps) and OpenFreeMap (God's Eye) are gone. `scripts/build-basemap.mjs`
  turns a Protomaps daily build (`pmtiles extract https://build.protomaps.com/<date>.pmtiles
  world.pmtiles --maxzoom=5`) into `app/basemap/tiles/{z}/{x}/{y}.mvt` (1,365 files, ~20 MB),
  Noto glyphs (Latin and Cyrillic ranges) and `style.json` in Basyrix tokens. Served same-origin by
  every frontend Worker; CSP needs no tile host. Maps over-zoom past z5. Rebuild rarely.
- **Threat map:** opens on situations as source -> destination arcs (`GET /situations/flows`,
  `secops/soc-monitor/worker/src/flows.ts`). Recorded src/dst keys win; otherwise direction is
  inferred from the alert text and marked "inferred". Private IPs are internal; documentation/CGNAT
  ranges and reserved TLDs are never placed. Internal ends sit at "your network", placed from the
  viewer's connection (`request.cf`). Indicators are the second mode.
- **God's Eye in SecOps:** in-app map (country fill + dots, click to filter), 7/30/90 days, fleet vs
  all-users scope, and phone enrollment proxied through secops (`/spyshield/enrollments`). Fixed
  spyshield.basyrix.com/godseye, which had no route and served the scanner homepage
  (`pages` option in `createFrontendWorker`).

## Feed sync budget correction (2026-10-09)

- Portal screenshot exposed a stale 20,000-write application budget, not a Cloudflare Paid plan limit.
  Raised the configurable daily guardrail to 1,000,000 D1 writes for the scheduled rich IOC feeds.
  Budget pauses now have a neutral sync status separate from actual feed errors; processed counts
  exclude deferred entries. Threat indicators are intelligence, not customer alerts or incidents, so
  customer telemetry remains zero until a source supplies events. The user authorized deployment; the SecOps backend with this fix is deployed.
- Phase 3 local validation: 202 worker tests, six lab route tests, four live emulator exercises,
  and 73 browser tests passed; Worker type checks, Container dry run, and both design checks passed.
- First phase 3 CI run exposed intermittent empty bodies in Floci Azure when forwarding streamed
  requests. Lab writes now carry their known byte length through forwarding; all four fresh local
  emulator exercises passed after the fix, along with type checks, route tests, and Container dry run.

## Cloud labs release (2026-10-09)

- User explicitly approved merge and deployment. PRs #35, #36, and #37 were merged in order
  with merge commits. Production APIs and existing frontend apps deployed successfully.
- First production labs deployment uploaded its Worker but Cloudflare rejected Container images
  using `latest`. Pin all four tested Docker Hub image digests in production configuration; keep
  CI testing latest. The new hostname requires a proxied DNS record as well as a Worker route.

## Live labs verification and engineering scope (2026-10-09)

- All four production Cloudflare Containers passed the owner-authorized temporary learner
  test: signup/scoped approval/MFA, startup, native resource inspection, all guided repairs,
  100% rescans, retained assessments and termination. Test accounts and their data were removed.
  GitHub browser automation was challenged by Cloudflare; authenticated API verification
  passed, but signed-in production browser captures remain unverified from that runner.
- User clarified that Labs must teach cloud engineering as well as cloud security. Added
  private engineering accounts, an editable native cloud API deployment workbench, functional
  HTTP assertions, ordered write journals for idle restart recovery, and plan/journal exports.
  Hosted operations stay on in-process storage, identity and networking; VM/Kubernetes/database
  runtimes are not claimed. Engineering and guided sessions share learner isolation and quotas.
- User requested live provider pricing for AWS, GCP, Azure and OCI. Added public catalog-backed
  compute/storage estimates with explicit usage, units, sources, effective/retrieval times and
  unavailable states. Excluded charges and emulator-vs-real-cloud costs are explained.
- User chose a clear GCP setup requirement: implement Google Cloud Billing Catalog access, leave
  GCP pricing unavailable until the platform configures `GCP_PRICING_API_KEY`. Never use invented
  rates or a borrowed public API key. See docs/cloud-labs.md for secret setup and coverage.
- Validation for this extension: 19 lab unit/route tests and four fresh emulator deployment
  contracts passed; live public AWS/Azure/OCI compute and storage catalogs passed six checks.
  Worker type checks, Container dry-run and design/icon checks passed. Full worker regression
  passed 202 tests. Desktop/mobile workbench and pricing browser tests passed.
- Full app regression passed 75 browser tests. Local signed-in UI fixtures were checked at
  1440px and 390px without horizontal overflow. The Labs UI is not in current marketing clips.

- PR #39 merged after all 30 checks passed; production frontend deployment succeeded.
  Price dates distinguish catalog publication/update dates from actual rate effective dates.
- Production engineering verification found a Workers fetch incompatibility: `redirect: error`
  is unsupported there. Catalog fetches use `manual`, and HTTP redirects remain unavailable
  without following their destination. The test learner and data were removed after the failed
  price check. Browser captures are optional on the verification workflow, so API/Container
  tests do not depend on installing a browser that Cloudflare currently challenges.

### 2026-10-09: Official cloud consoles inside Labs

- User requested the full Floci interfaces embedded when launching sandboxes and labs.
  Verified the separate official floci-ui supports AWS, GCP, Azure and OCI. It is a real
  SDK-backed console, rather than a Floci endpoint health page or the production cloud console.
- Bundled pinned Floci UI with each pinned emulator in the existing private Containers.
  A musl loader runs its Bun executable alongside the native emulator, without nested Docker.
- Added an authenticated, per-learner console gateway at sandbox.basyrix.com, explicit lab
  scoping on browser requests/navigation, provider restrictions, isolated frame CSP, shared
  write leases and durable payload-preserving journals. Console changes invalidate old scores.
- All sessions offer an embedded console and a separate-tab link. Native upstream styling
  remains within the Basyrix wrapper, as requested. Runtime services needing Docker remain
  unavailable; APIs absent from the console remain accessible in the native workbench/inspector.
- Found upstream UI coverage limits: Azure networking lists VNets, not NSGs; OCI storage lists
  tenancy buckets, not child-compartment buckets. Do not claim every emulator API has a GUI.
- Added production wrapper integration and native desktop/mobile browser contracts, ownership
  and binary write/restart route tests, and production console verification with the existing
  authorized disposable learner workflow. GCP pricing still needs GCP_PRICING_API_KEY.
- Local validation passed: 24 Labs unit/route tests, four fresh wrapper integration contracts,
  eight actual embedded-console browser contracts across four clouds at 1440px/390px,
  76 app regression tests, 202 SecOps tests, TypeScript, design/icons, and Container dry-run.
  Narrow console navigation uses the upstream sidebar expand/collapse controls.


### Full God's Eye View integration (2026-10-10)

The owner requested the full latest `bilawalsidhu/gods-eye-view`, a better
Basyrix version, and as many data sources as possible. Google 3D is explicitly
allowed with its licence when needed. The app is pinned at `591f299d11f38a612629a274463196d57ae3862e`;
`integrations/gods-eye-view/README.md` records setup, coverage and source terms.
The complete upstream browser/provider modules are built inside a Container,
not replaced with a decorative approximation. `frontends/godseye` authenticates
every request, gates to Shield business roles, isolates Containers by tenant
and user, strips session credentials before upstream, and rejects foreign
Origins on API/spend/upgrade requests. `/basyrix/fleet` always pins tenant scope.
The Basyrix console adds browser voice/typed commands, fleet country aggregates,
GeoJSON asset/building imports and provider-key presence flags. No paid-provider
licence has been purchased. The owner supplied a Google browser key; a live
Map Tiles root request succeeded, but the browser API explicitly rejects
`https://godseye.basyrix.com/` as an allowed referrer. Add
`https://godseye.basyrix.com/*` to its Google Cloud website restrictions.
Its value is never stored in the repository.
GitHub Actions secret storage was denied (integration permission 403); configure
`GODSEYE_GOOGLE_MAPS_API_KEY` in repository secrets or the Worker
`GOOGLE_MAPS_API_KEY` directly. Runtime domain/API restrictions and native
Google attribution remain.
Default imagery is a self-hosted public-domain NASA Blue Marble texture.
OpenSky requires explicit agreement opt-in; default civilian flights are regional
adsb.lol. Google News is bypassed for GDELT. Noncommercial TeleGeography cable
acquisition and sample Nepal assets are excluded; own-data import/rendering stays.
The legacy fleet/demo view remains at `/fleet-map`; `/godseye` directs to the
full app's `godseye.basyrix.com` custom domain. Deploy Apps adds this Worker;
its separate CI job builds the pinned full app and Container. Unmerged branches
and local validation do not imply that this app is already deployed.


## Business operations expansion foundation (2026-10-13)

The owner requested a wider consulting-services disruption strategy across Deloitte, PwC,
EY, KPMG and Accenture, explicitly expanding beyond security. The proposed enterprise
extension spans procurement, finance administration, HR operations, data/reporting,
project delivery, customer operations and later specialist packs. SpyShield and family
product journeys remain separate.

- `features/business-operations/docs/BLUEPRINT.md` records source-backed offering scope,
  opportunity judgments, proposed positioning, pilot pricing hypotheses and rollout gates.
- `features/business-operations/` contains a portable, dependency-free decision core for
  invoice review, supplier onboarding and contract renewal. It checks explicit tenant
  context, evidence freshness, missing facts, monetary/currency matches and reviewer
  separation, then emits proposal-only tasks. It makes no live connector or model calls.
- Dedicated `.github/workflows/business-operations.yml` runs feature-only syntax checks,
  unit tests and a synthetic-data demo on Node 20, 22 and 24. Push CI is scoped to the
  feature branch; PR CI is path-filtered to the feature and its workflow. Main CI is unchanged.
  The package has no monolith imports or service registration. Local validation passed all 10 tests.
- This is foundation code, not a live BusinessOps service. Follow-up work is server-derived
  identity, department entitlements, tenant-scoped D1, atomic approval transitions,
  durable idempotency, one real source adapter and an authenticated work queue.
- No payments, bank-detail changes, contract signing or employment decisions are executed.
  Input facts must come from authorised verified sources; the core is not an auth boundary.

## Business Operations built: services/operate-api + app/operate.html (2026-10-17)

The owner asked to implement the business operations work (PR 43, not PR 48, which is marketing)
and broadened it: "build software to do what they do at scale", "Data rails but better",
"Operations, data, management issues change control". PR 43 covered HR only in its blueprint
("Next" priority); its code had invoice review, supplier onboarding and contract renewal.

- `services/operate-api` (D1 `operate`, id fc7bcb91-9fe4-4021-b2c0-a5fba1bbcd22, ENAM) and the
  `operate` frontend Worker at operate.basyrix.com. Product name in the UI: Business Operations.
- FP&A aimed at Datarails' known weak points: setup is one CSV load with auto-mapping, unmapped
  accounts never vanish (own P&L line), manual mappings are learned and apply retroactively,
  versions lock with a second-person approval, insights are pushed (variance, trend breaks,
  margin, runway, stale data, missing FX), forecasts are driver-based and readable.
- Ops packs: the PR 43 three plus month-end close, joiner, mover, leaver (privileged access flagged to
  security), policy acknowledgement, customer SLA. Change control, RAID, data quality.
- Auth: new surface `operate`, roles `operate` and `operate_approver` (manager-assignable, not in
  `customer`). New action `approve`; `EXTRA_GRANTS` gives the approver role approve without write.
- Not done: DNS for operate.basyrix.com (run add-app-hostname), JWT secret on operate-api (run
  set-jwt-secret, signs everyone out), connectors to accounting/HR systems, product clip.


- Operate HR import (2026-10-18): `POST /operate/hris/import` (CSV, or SAP SuccessFactors, Sage HR,
  Salesforce payloads via `src/connectors.ts`) raises joiner, mover and leaver cases; mover-transfer
  pack added. Not done: live API pulls and credentials per customer, scheduled sync, write-back,
  verification of vendor field names against a live tenant.

## Atlas: public browsing, detection generator behind a signup (2026-11-08)

- Atlas browsing (matrix, technique pages, `/api`) stays public: the guest identity holds `atlas:read`.
- `/detections`, `/assets/detections.js` and `/api/detections/*` need `atlas:write`, which every approved
  account holds and guest and `demo` do not. Enforced in the Worker (`protectedRoutes`) before the asset
  store is asked for the file.
- Found while doing it: the shared frontend Worker only checked access for the entry page and unknown HTML
  paths, so any path that existed as a static asset was served to anyone. Only `protectedRoutes` closes
  that, and only the Atlas rules use it; the other seven Workers are unchanged and still have that
  behaviour for their asset paths (their data sits behind their APIs, which authenticate).
- Guest path tricks (`//detections`, percent-encoding, case) are matched on every spelling.

## Customer roles: Atlas and Shield signups, enterprise customers (2026-11-08)

- New role `shield_atlas` is what a signup gets on approval and the signup form default: Atlas and
  Shield only. Shield maps it to the basic plan (`free`), so scans and reports work and fleet
  enrollment, SecOps forwarding, webhooks and God's Eye answer 403 from `spyshield-api`.
- New role `enterprise_customer`: every security product plus Shield's enterprise plan. Manager-granted
  only (not in `ASSIGNABLE_ROLES`). Operate and mail are per-person grants combined with it.
- Signup now produces only `shield_atlas` (the form has no role choice); `demo`, `atlas` and `soc` are
  granted by a manager.
- The existing `customer` role was all-access (every product except mail and operate) and mapped to
  Shield's enterprise plan, so every approved signup used to get the business features. It is now
  legacy: unchanged for existing accounts and API keys, no longer offered at signup, and an old
  pending request for it is approved as `shield_atlas` (`roleForApproval()`).
- `BUSINESS_ROLES` in `services/shared/auth/permissions.ts` is the one list that unlocks Shield for
  business; God's Eye mirrors it with a test that pins the two.
- Not done: no data migration. Existing `customer` users keep all-access until a manager moves them
  with `PATCH /users/:id`. Shield's UI still labels the basic plan "Free".


## Shield has its own CI and deploy (2026-11-08)

- `.github/workflows/shield-ci.yml`: Shield-only checks (spyshield-api typecheck and tests, frontend
  Worker compile, design-rule checks, the two Shield Playwright specs, the Android build). Path-filtered,
  additive: `ci.yml` is unchanged and remains the merge gate.
- `.github/workflows/deploy-shield.yml`: deploys only the `spyshield-api` Worker (when
  `services/spyshield-api/**` changes) and the spyshield frontend Worker (Shield pages, shared chrome).
  The frontend Worker was removed from `deploy-frontends.yml`, which now ignores Shield paths.
- `deploy-workers.yml` no longer triggers on `services/spyshield-api/**` but keeps `spyshield-api` in its
  matrix, so shared/auth changes still deploy Shield before `auth-api` issues (ML-DSA ordering rule).
  Both workflows put the spyshield-api deploy in the `deploy-shield-api` concurrency group, so deploys never overlap (the newest commit is not guaranteed to land last).
- Validated with actionlint and path review only; push-to-main triggers have not been exercised yet.
- Business split (owner chose two Workers): `services/spyshield-business-api` exists and is tested but
  unrouted; `spyshield-api` still serves everything. Routes live in `spyshield-api/src/business.ts`,
  shared by both. `deploy-shield.yml` now deploys it, provisions its secrets (the SecOps ingest key is minted and rotated across all four holders by `scripts/rotate-secops-ingest-key.sh`, see `docs/secops-ingest-key.md`; no repo secret) and then routes /spyshield/enrollments and /godseye to it on spyshield.basyrix.com. God's Eye and SecOps frontends and enrolled-device scans still use spyshield-api. See `docs/shield-split.md`.
- Run 394 (main, #73) failed only on the unrelated `mail-pqc.spec.ts` Playwright test; run 396 passed.

## Rust migration decided, Shield EDR queued behind it (2026-11-14)

- Owner decision: every backend Worker moves from TypeScript to Rust (`workers-rs`). Plan, phase order,
  risks and open decisions: `docs/rust-migration.md`. Nothing is ported yet.
- Owner also asked for Shield endpoint agents and EDR for family and business, on Android and desktop.
  This reverses the 2026-10-08 "no desktop agent yet" line. The EDR backend and the desktop agents are
  phase 2 of the Rust plan, written in Rust from the start; the Android agent stays Kotlin.
- Do not add new backend code in TypeScript.

## Rust migration: phase 0 and the automations-api pilot built (2026-11-14)

- Built on branch `rust-migration`, working tree only: not committed, not deployed, no binding flipped.
  Status, evidence and the cutover checklist: `docs/rust-migration.md`.
- `rust/` is a Cargo workspace: `basyrix-http`, `basyrix-auth`, `automations-api` (Worker name
  `automations-api-rs`, same D1 databases and vars as the TypeScript one). workers-rs 0.9.0.
- `services/contract-tests` runs one HTTP scenario suite against both Workers on the same local D1
  (`node automations/run.mjs`). 73 checks pass and 465 recorded responses are identical. It seeds
  identities with the TypeScript `services/shared/auth`, so it is also the token-compatibility gate.
- Rules the port follows: request JSON is parsed and re-serialised by JavaScript and carried as text,
  never a Rust model; crypto goes through Web Crypto, never a Rust implementation; Hono's defaults
  (404 and 500 bodies, HEAD and OPTIONS handling, path decoding) are part of the contract.
- The Rust Worker does not migrate the auth database (auth-api owns it). It reproduces the automations
  schema fingerprint exactly so the two Workers do not re-migrate each other.
- Unverified: CPU and cold start on real Workers, and the new CI job (`rust` in `ci.yml`) and
  deploy workflow (`deploy-rust.yml`), which have not run. `automations-api-rs` needs `MLDSA_PUBLIC_KEY`
  and `MLDSA_KEY_ID` before it can verify a session.
- Local setup on this machine: `CARGO_TARGET_DIR` must point outside OneDrive; `worker-build` needed
  MinGW (`gcc`, `as`, `dlltool`) on PATH to install.

## Shield endpoint/browser preview (2026-11-16)

- Built on `codex/shield-endpoint-ai-security`, PR #82. No production binding or live endpoint response was changed. New backend code stays in Rust.
- New endpoint module, authenticated management page, visible Windows process/TCP sensor, Chrome/Edge AI-composer policies, metadata-only evidence and durable SecOps outbox.
- Commands: scan, optional lock/alarm, administrator opt-in isolation/release. Ten-minute expiry and 60-second polling correct the earlier five-minute/fifteen-minute mismatch. Device tokens do not become account credentials.
- Browser prompts and attachment contents are classified locally. Input/change events are held before immediate upload; supported app selectors require live validation.
- Exact coverage, activation and release gates: `docs/shield-endpoint-preview.md`. This is a preview, not a claim of full EDR/Harmonic parity. Lost mode, Android commands, macOS/Linux live agents, MCP tool enforcement, semantic/prompt-injection coverage, signed updating and real Windows response verification remain outstanding.
- The Python dependency lock now uses OpenTelemetry API 1.45.2 with package hashes; the local audit reports no known vulnerabilities. Crypto inventory includes Rust/PowerShell and records the new token/TLS/OS-account trust boundary.

## SecOps searchable logs and Shield telemetry follow-up (2026-11-16)

- PR #83 adds Rust secops-data alongside existing situation/Decision Engine APIs, JSON push
  ingestion, bounded KQL search at /search, saved hunts, source health, query audit and durable
  alert promotion. See docs/secops-data-plane.md for limits. This is not full Kusto or a
  production-scale SIEM claim. Vendor adapters accept JSON push shapes, not live connectors.
- Optional Windows --sysmon reads existing process/network/tampering events with a persisted
  cursor and minimized metadata. Sysmon installation/configuration and response VM verification
  remain separate. Adds three investigation signals. No new live host response was executed.
- Shield overview excludes other users' personal devices. A minute endpoint retry/retention cron
  cannot run legacy daily feeds. Ordered deployment prepares persistent frontend bindings.
- Requested next: integration marketplace, credential/client-id wizards, manifests/SDK, connection
  testing, checkpointed collectors and health. Initial packs: Entra/Microsoft 365, Defender,
  AWS CloudTrail, GCP, Mimecast and Okta. These are requested work, not installed connections.
- Update hero/product pages and marketing documents after coverage is verified; distinguish
  preview/planned features. Full OS sensors, signed updates, malware prevention, MCP security,
  enterprise storage and live connector verification remain unestablished by this change.


## CI and deployment selection (2026-11-17)

- Replaces deploy-all matrices with dependency selection in `scripts/ci/plan.mjs`. `CI`
  starts on every PR/main push and retains an always-reported `CI result` gate. Source
  checks remain, including shared-auth and TypeScript/Rust compatibility fan-out.
- Removes duplicate Shield CI; endpoint and SecOps browser workflows are reusable CI
  jobs. Rust formatting/host/WASM checks run in the main Rust job; no CI job mutates
  source with cargo fmt before testing. Atlas branch preview is manual.
- `Deploy platform` is the single automatic API/app/Rust deployment entry point. Its
  reusable owners select UI/backend independently; portal then Shield then SecOps
  provisioning avoids competing pending ingest-key jobs. Issuer waits for verifiers.
- Deployment diff uses the last successful push release, including outstanding changes
  after failed/cancelled/skipped runs; stale revisions skip. First transition and manual
  main dispatch conservatively release all existing owners. No new parked API deploys.
- Removes the obsolete Atlas Pages/duplicate Home workflow. Marketing/Home releases,
  security audits, key maintenance and Android release remain separate.
- Local routing regression scenarios and actionlint pass. Production behavior requires
  a main release after merge. Details: `docs/ci-and-deployments.md`.

## 2026-12-25: Basyrix Code (GitHub connector, pipeline security, builder)

Owner asked for a code and app builder that works on GitHub repositories, using Council's models, a GitHub
connector in Connections, and DevSecOps for customers' pipelines. Built on `feature/basyrix-code`:
`services/code-api`, `frontends/code`, `app/code.html`, a GitHub card on `/connectors`, and
`POST /council/complete` (admin only) so Council stays the single model layer. Customers (`secops:write`) get
the connector, scans and fixes; the builder is platform admin only. Not deployed by this entry: it needs the
vault key and hostname steps in `services/code-api/README.md`. Tested against a fake GitHub, not the live API.

PR #162 was merged and deployed the same day; the vault key and hostname workflows ran successfully. Code then got its
own `code` surface and the `code` and `code_approver` roles, so access no longer rides on `secops:write`. The legacy
`customer` role deliberately does not include it.
Builder sessions each get a Cloudflare Container to build and test in (`services/code-api/sandbox`), with registry-only egress and no
credentials. The registry egress path through the container proxy is untested until the first deployment.

26 December 2026, `feature/code-branches-ci`: Code sessions can start from any branch, commit to a new or existing one with
their own message, skip the pull request, and watch or start CI. New GitHub connections ask for Actions write; older ones
need it added on GitHub.

26 December 2026, `feature/code-any-branch`: everything in Code works on any branch. Pipeline scans and fixes take a branch
(results are kept per branch, and only the default branch is marked down for missing protection), a CI page runs, re-runs and
cancels workflows on any branch without a session, and a session can move its draft onto newer pushes (`src/merge.ts`).
Default and protected branches still cannot be committed to. Tested against a simulated GitHub only.

26 December 2026, `fix/code-pull-request-422`: first real use found that GitHub puts the reason for a 422 in `errors`, which was
dropped, so a refused pull request read "Validation Failed" and the non-draft fallback never ran. Code now shows the reason and
says the commit stands. Seen on a branch that shares no history with the default branch, where no pull request is possible.

26 December 2026, `feature/code-chat-ci`: the Code builder manages CI from the chat (list, logs, wait, start, re-run, cancel,
draft workflow repairs) and has a **Repair** button on failed runs. Its container is now one bash session with `gh`, open internet and
full use of the workspace's GitHub connection. The owner asked for no blocks; the token is added outside the container
(`services/code-api/src/egress.ts`) and writes are audited. Tried in the real image under `wrangler dev`, with GitHub writes faked.

27 December 2026, `feature/cloudflare-code-mode`: the Code builder can run a script over several files at once with Cloudflare Code
Mode (`services/code-api/src/codemode.ts`), behind the same file rules as its other tools. Tested in the local Workers runtime, not
deployed. `.mcp.json` gives coding agents Cloudflare's Code Mode API server; each person signs in and picks its permissions.

29 December 2026, `perf/auth-one-trip-self-hosted-maps`: the owner reported lag on one page. Shield's database is in Western Europe and
the `auth` database is in Eastern North America, so a Shield API call crossed the Atlantic twice just to check the session. The shared
middleware (TypeScript and Rust) now reads the session and user rows together, in one trip. D1 read replicas are deliberately not used for
auth: those rows carry revocation, disabled accounts and role changes, and a replica can lag. MapLibre, globe.gl and the globe textures
are now served from `/vendor/` on our own hosts (`scripts/vendor-map-libs.mjs`), so no app page loads code from unpkg.

29 December 2026, `perf/eu-databases`: the owner asked for every live database to be moved and locked to the EU, and for whatever speeds up
global performance. `scripts/move-to-eu.mjs` and `docs/move-to-eu.md` cover the eight databases behind deployed Workers. The parked ones
(dataops, govops, aiops, threatops, audit) and the separate tradegod and private-app products are not part of it. basyrix.com pages are now
kept in Cloudflare's cache per release (`marketing/worker/page-cache.ts`) instead of being rendered on every visit.

29 December 2026, `ops/switch-to-eu-databases`: the live D1 databases are now `auth-eu`, `secops-portal-eu`, `secops-eu`, `council-eu`,
`automations-eu`, `operate-eu`, `code-api-code-db-eu` and `spyshield-eu`, all in the EU jurisdiction and served from Frankfurt when created.
Mail attachments use the EU bucket `mail-attachments-eu`. The API Workers are pinned to `aws:eu-central-1`, because Smart Placement does not
move a Worker without steady traffic. The databases without `-eu` are frozen copies from before the switch: never point a Worker at them.

29 December 2026, `ci/eu-only-guard`: `scripts/ci/eu-only.mjs` blocks any pull request or release that would put customer data outside the EU
databases and bucket. See `docs/ci-and-deployments.md`.
