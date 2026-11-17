# spyshield-api (Rust) progress

Phase 2 of `docs/rust-migration.md`: the Rust build of `services/spyshield-api` and
`services/spyshield-business-api`. This file is the resume point. Keep it current.

## Status

The Shield port is built and verified locally (2026-11-15). Nothing is deployed. An endpoint control-plane, Windows sensor and browser AI-policy preview was added on 2026-11-16. The follow-up adds optional Sysmon cursors/signals, owner-scoped fleet overview, dedicated endpoint-only maintenance and ordered persistent frontend activation. See `docs/shield-endpoint-preview.md`; live activation and Windows response validation are outstanding.

| Slice | State |
| --- | --- |
| 0. Inventory | done (below) |
| 1. Golden vectors for pure logic | done: `tests/vectors/*.json`, `tests/vectors.rs` (6 suites) |
| 2. JS semantics rule | done: `src/js.rs` seams, `src/worker.rs` on workerd, `src/testing.rs` on the host |
| 3. Port by module | done: every file under `services/spyshield-api/src` has its Rust module |
| 4. Contract suite `services/contract-tests/spyshield/` | done: 38 checks, 240 identical responses |
| 5. Config, CI, docs | done: both `wrangler.toml`, `ci.yml`, `docs/rust-migration.md` (Phase 2) |

| TypeScript | Rust |
| --- | --- |
| `index.ts`, `business.ts`, `shared.ts`, business Worker `index.ts` | `routes.rs` (`Service::Consumer` / `Service::Business`) |
| `family.ts`, `family-schema.ts` | `family.rs` (schema statements live in `store.rs`) |
| `ops.ts`, `outbound.ts` | `ops.rs`, `outbound.rs` |
| `store.ts`, `iocs.ts`, `malware.ts`, `stix.ts`, `feed-catalog.ts`, `entitlements.ts`, `validate.ts`, `types.ts`, `detect/*` | same names (`catalog.rs` for the feed catalog; `detect/heuristics.rs` holds android, ios, exposure and links) |

Left for the owner, in order (details in `docs/rust-migration.md`, "Before the Shield Workers take
traffic"): add both Workers to `deploy-rust.yml` and provision their secrets; measure CPU and cold
start; flip the service bindings and move the cron line; endpoint development continues independently using the preview routes. Do not treat these gates as completed response or production throughput verification.

Not compared with the TypeScript on workerd (host tests only, stubbed network): feed refresh,
malware refresh, a retro-hunt with hits, a delivered webhook, an accepted SecOps link. On workerd
the suite proves only that the webhook is signed without a fault and the fetch is attempted.

TypeScript tests with no Rust counterpart: `test/parsers.test.ts` (in-browser sysdiagnose and bug
report extraction, not Worker code). The individual spyware-family cases of `test/detect.test.ts`
are not ported one by one; the vectors scan every indicator of every bundled feed instead.

## Inventory (from the TypeScript at 66f90a9)

### Middleware order, spyshield-api (`src/index.ts`)

1. `app.use("/spyshield/public/*")` CORS. `origin` header in {`https://basyrix.com`, `https://www.basyrix.com`} is "allowed".
   - OPTIONS: not allowed gives 403 with a null body; allowed gives 204 with `access-control-allow-origin: <origin>`,
     `access-control-allow-methods: GET, POST`, `access-control-allow-headers: content-type`,
     `access-control-max-age: 86400`, `vary: Origin`. Both are `c.body(null, ...)`: no content-type.
   - Otherwise runs the rest, then if allowed sets `access-control-allow-origin` and appends `vary: Origin`.
     This wraps everything downstream on a `/spyshield/public/*` path, including accountAuth's 401 for an
     unknown public path and Hono's 404.
2. `GET /spyshield/health` public.
3. `GET /spyshield/public/status`, `POST /spyshield/public/check-link` public.
4. `fleetScan`: `POST /spyshield/scans` with `x-spyshield-enrollment` (truthy) is served here; without it falls through (`next()`).
5. `app.use("/spyshield/*", accountAuth)`: OPTIONS passes through (then no route: 404). Otherwise `authenticate`, then
   `requireSurfaceAccess(spyshield, GET ? read : write)` (HEAD is routed as GET but asks for write), sets `auth`, `plan`.
6. `app.route("/spyshield/family", family)`: its `use("*")` gate (session only, else 401, then `ensureSchema`) runs for every
   path under `/spyshield/family` before route matching.
7. Consumer routes, `business`, admin routes.
8. Paths outside `/spyshield/*` never authenticate: Hono 404.

### Routes

| Method and path | Auth | Gate | Rate limit (key, max, window s) | Notes |
| --- | --- | --- | --- | --- |
| GET `/spyshield/health` | none | | | `{"service":"spyshield-api","status":"ok"}` (business Worker: `spyshield-business-api`) |
| GET `/spyshield/public/status` | none, CORS | | | index total, malware stats, feed summary, ENTITLEMENTS |
| POST `/spyshield/public/check-link` | none, CORS; plan from credentials if any header `cookie`/`authorization`/`x-api-key` is truthy and auth succeeds as non-guest | | `link:<sha256(JWT_SIGNING_SECRET ?? "spyshield" + ":" + cf-connecting-ip ?? "unknown")>`, 60, 3600 | rate limit is checked before the body is read; body `.catch(() => ({}))`, a `null` body throws (500); 400 `no link found in the text`; 429 `too many checks, try again later` |
| POST `/spyshield/scans` + `x-spyshield-enrollment` | enrollment code (sha256 lookup, not revoked) | | `scan:enr:<id>`, 30, 3600 | 413 `scan too large` (content-length > 4 MiB) first; 401 `unknown or revoked enrollment code`; 429; 400 from parseSubmission; label defaults to enrollment label; outbound SecOps and webhook in `waitUntil`, each recorded in `enrollment_deliveries`; answers `view(scan, "enterprise")` |
| GET `/spyshield/me` | account | | | subject, tenant_id, roles, plan, entitlements, admin |
| POST `/spyshield/scans` | account (write) | | `scan:<subject>`, 30, 3600 | 413, 429 `too many scans, try again later`, 400; enterprise plan and verdict compromised/suspicious: `forwardToSecops` in `waitUntil` (not recorded); `protectionAlert`; `view(scan, plan)` |
| GET `/spyshield/scans` | account | history_limit (free 3, else 200) | | free plan filters families to `Pegasus` |
| GET `/spyshield/scans/:id` | account | scope | | 404 `scan not found` |
| DELETE `/spyshield/scans/:id` | account | scope | | `{"deleted":true}` or 404 |
| POST `/spyshield/account/delete` | account, session only (else 401 `sign in to delete your data`) | | | `{"deleted":{"scans":n,"alerts":n,"circles_left":n}}` |
| GET `/spyshield/alerts` | account | scope | | raw rows, limit 100 |
| POST `/spyshield/alerts/:id/read` | account | scope | | `{"read":true}` or 404 `alert not found` |
| GET `/spyshield/enrollments` | account | enterprise, else 403 `fleet enrollment is part of Basyrix Shield for business` | | with `delivery` |
| POST `/spyshield/enrollments` | account | enterprise | | 400 `label is required (max 128 chars)`, 400 `webhook_url must be a public https URL`; 201 with `code`, `webhook_secret`; `null` body throws (500) |
| DELETE `/spyshield/enrollments/:id` | account | enterprise | | `{"revoked":true}` or 404 `enrollment not found` |
| POST `/spyshield/enrollments/:id/test` | account | enterprise | `test:enr:<id>`, 6, 3600 | 404, 400 `this enrollment sends detections nowhere; nothing to test`, 429 `too many tests for this enrollment, try again within the hour`; SecOps verify + webhook `spyshield.test`, both awaited and recorded |
| GET `/spyshield/godseye?days=&scope=` | account | enterprise, else 403 `God's Eye is part of Basyrix Shield for business` | | admin and scope != tenant: global |
| GET `/spyshield/feeds` | account | admin, else 403 `admin only` | | |
| POST `/spyshield/feeds/refresh?feed=` | account | admin | | `feed=malware` runs the abuse.ch refresh; outbound fetches |
| POST `/spyshield/retrohunt` | account | admin | | outbound SecOps and webhooks, awaited |
| `/spyshield/family/*` (18 routes, `family.ts`) | account, session only (401 `sign in to use Family Shield (API keys cannot reach it)`) | member: 404 `no such circle`; guardian: 403 `only a guardian can do this` | `family:invite:<s>` 10/3600, `family:accept:<s>` 10/3600, `family:loc:<s>` 12/60, `family:sos:<s>` 3/600, `family:checkin:<s>` 20/3600 | every rule in `docs/family-shield.md` |

spyshield-business-api mounts: health, `fleetScan`, `accountAuth` on `/spyshield/*`, `business`. No CORS middleware,
no cron, no consumer, family or admin routes.

Plan: `hasBusinessAccess(roles)` gives enterprise, role `spyshield_pro` gives pro, otherwise free.
Scope: enterprise sees `tenant_id` only; others `tenant_id` and `subject`.

### Outbound

| Call | From | Request |
| --- | --- | --- |
| SecOps event | `env.SECOPS_PORTAL.fetch("https://secops-portal/ingest/torq/dashboard-event")` | POST, `content-type: application/json`, `x-api-key: SECOPS_INGEST_KEY`, body `secopsEvent(scan, reason)`. Skipped (recorded as not configured) when the binding or key is missing |
| SecOps link check | same binding, `/ingest/torq/verify` | POST, same headers, body `{}` |
| Webhook | global `fetch(enrollment.webhook_url)` | POST, `content-type: application/json`, `x-spyshield-timestamp: <unix s>`, `x-spyshield-signature: sha256=<hmac(secret, ts + "." + body)>` |
| MVT index | global `fetch(MVT_INDEX_URL)` | GET, only when no `feed` filter |
| 19 STIX feeds (22 minus 3 bundled, plus discovered) | global `fetch(feed.url)` | GET, sequential |
| abuse.ch x3 | global `fetch(url, { headers: { "user-agent": "BasyrixShield/1.0 (+https://basyrix.com)" } })` | GET, order malwarebazaar, threatfox, urlhaus |

### Cron

`17 3 * * *` on spyshield-api only: `ctx.waitUntil(scheduled(env))` = `refreshFeeds`, `refreshMalwareFeeds`,
`retrohunt`, `expireArtifacts`. The Rust wrangler.toml must not carry `[triggers]` (both Workers would run it).

### Bindings, vars, secrets

- D1 `SPYSHIELD_DB`, `AUTH_DB`. Service `SECOPS_PORTAL` (`secops-portal`). `[placement] mode = "smart"`.
- Var `AUTH_TOKEN_PROFILE = "ML-DSA-87"`. Business Worker also has `workers_dev = false`.
- Secrets: `MLDSA_PUBLIC_KEY`, `MLDSA_KEY_ID`, `JWT_SIGNING_SECRET` (salts rate-limit keys), `SECOPS_INGEST_KEY`.

### Schema

`store.ts` has no `_schema_versions` marker: `ensureSchema` runs 5 + 10 `CREATE ... IF NOT EXISTS` once per isolate.
`loadIndex`/`saveFeed` run `FEED_SCHEMA` on every call. `malware.ts` runs its 2 statements once per isolate.
The Rust port must issue the same statement text at the same call points and add no marker.

## Open questions

- An OPTIONS request under `/spyshield/family` answers 500 in both builds (account auth lets
  OPTIONS through and the family gate reads a missing identity). Reproduced, not fixed: fixing it
  is a behaviour change for the TypeScript first.
