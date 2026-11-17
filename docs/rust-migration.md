# Rust migration plan for the Basyrix backends

Status (2026-11-14): phase 0 (foundations) and phase 1 (pilot, `automations-api`) are built and
verified locally. Nothing is deployed, no service binding has changed and nothing is committed.
See "Phase 0 and 1: what exists" below. Owner decision: every backend moves to Rust, and the Shield
endpoint agents and EDR build waits until Shield itself is on Rust (phase 2 below).

## What is being moved

Measured on `main` at `d6a5c8c`. Lines are source and test lines in each directory.

| Backend | Source | Tests | Bindings beyond D1 | Notes |
| --- | ---: | ---: | --- | --- |
| `services/shared` (auth, used by every Worker) | 2,717 | in auth-api | | Sessions (ML-DSA-87), PBKDF2, TOTP, API keys, roles, QR |
| `services/automations-api` | 297 | 641 | | Plain CRUD |
| `services/spyshield-api` | 3,823 | 1,693 | service, cron | Detection, feeds, Family Shield |
| `services/spyshield-business-api` | 28 | 108 | service | Mounts spyshield-api routes |
| `services/aiops-api`, `dataops-api`, `finops-api`, `govops-api` | 6,268 | 3,509 | Workers AI | Same `engine.ts` copied into each |
| `services/secops-api` | 8,227 | 1,875 | Workers AI, service | Fifth engine plus baselines |
| `services/threatops-api` | 3,654 | 1,902 | Workers AI, cron | |
| `services/operate-api` | 3,555 | 620 | | |
| `services/council-api` | 1,758 | 1,856 | Workers AI, Browser Rendering | |
| `secops/soc-monitor/worker` | 6,584 | 4,118 | services, cron | Bashir, situations, AWS signing, XML |
| `services/mail-api` | 5,394 | 1,533 | R2, send_email, inbound email | HPKE with ML-KEM |
| `services/auth-api` | 2,008 | 4,889 | R2, send_email, inbound email | Issues every session |
| `services/legacy-monolith-api` | 1,242 | 0 | Workers AI | No tests |

About 46,000 lines of TypeScript and 23,000 lines of tests across 16 Workers.

Not in this plan unless you say so (see Decisions): the frontend Workers (`frontends/*`, about 2,500
lines, mostly static assets and proxying, two of them using Cloudflare Containers) and
`secops/sandbox` (a Node service on Azure, 4,333 lines).

## Target shape

- One Cargo workspace at `rust/`, one crate per Worker, built with `workers-rs` to WASM and deployed
  with the same `wrangler.toml` bindings and the same D1 databases. No schema changes and no data
  migration: a Rust Worker reads and writes the tables its TypeScript version did.
- Shared crates replace copied code: `basyrix-auth` (today's `services/shared/auth`),
  `basyrix-http` (errors, body limits, rate limiting, CORS), `basyrix-engine` (today's five copies
  of `engine.ts`).
- HTTP behaviour is identical: same paths, status codes, JSON field names and error `detail` strings.
  The web apps, the Android app and API-key customers must not notice.

## How each service is cut over

1. Port the service and its unit tests to Rust.
2. Run the same contract tests against both versions. Today's tests call the Hono app in-process with
   a fake D1, which cannot drive a WASM Worker. Phase 0 builds a harness that runs the scenarios over
   HTTP against `wrangler dev` (real local D1), so one suite judges both implementations.
3. Deploy the Rust Worker beside the old one under a new name (for example `automations-api-rs`),
   pointing at the same D1.
4. Flip the service binding in the frontend Workers. Rollback is flipping it back.
5. After two clean weeks, delete the TypeScript service and rename.

## Phases

| Phase | What | Why this order |
| --- | --- | --- |
| 0. Foundations | Toolchain and CI (`cargo test`, `clippy`, `worker-build`), the contract-test harness, `basyrix-auth` verifying sessions and API keys read-only, deploy workflow changes | Everything depends on auth and the harness |
| 1. Pilot | `automations-api` | Smallest service, D1 only. Proves build, test, deploy and cutover end to end |
| 2. Shield | `spyshield-api`, `spyshield-business-api`, then the EDR backend written in Rust from the start, and the Rust desktop agents | Gets to the EDR build soonest |
| 3. Engines | `basyrix-engine`, then aiops, dataops, finops, govops | One port serves four Workers |
| 4. Mid-size | `threatops-api`, `operate-api`, `council-api` | Independent of each other |
| 5. SecOps | `secops-api`, `secops/soc-monitor/worker` | Largest, and the MVP 1 product: moves only when the pattern is proven |
| 6. Identity and mail | `mail-api`, then `auth-api` last | Highest risk: a fault here signs everyone out or loses mail |

Each phase is its own set of PRs and can stop without leaving the system half-working, because
TypeScript and Rust Workers interoperate over the same service bindings and databases.

## Risks to settle in phase 0

These decide whether a service can be pure Rust. Where each one stands after phase 0 is in
"Risks: settled, open, unverified" below.

- **Password hashing and session verification cost.** PBKDF2 at 600,000 iterations and ML-DSA-87
  run natively through Web Crypto today. Compiled to WASM they are much slower, and the PBKDF2
  history in `memory.md` shows how tight the CPU limit already is. Plan: call Web Crypto from Rust
  through JS interop, never a pure-Rust implementation, and measure before porting anything else.
- **Token compatibility.** A session signed by TypeScript `auth-api` must verify in Rust and the
  reverse, byte for byte, including the custom chained PBKDF2 format. Phase 0 ships shared test
  vectors that both sides must pass.
- **Bindings without a confirmed Rust API.** Inbound email handlers and `send_email` (mail-api,
  auth-api), Browser Rendering (council-api) and Workers AI. Where `workers-rs` has no binding, the
  fallback is a small JS shim around the Rust WASM module, or the product's REST API.
- **Mail cryptography.** `mail-api` uses HPKE with ML-KEM from JS libraries. The Rust replacement must
  decrypt mail already stored, proven against real ciphertext fixtures before cutover.
- **Bundle size and cold start.** `spyshield-api` embeds an 11,000-indicator snapshot. Check the
  WASM size against the Worker limit and compare cold-start latency with today's.
- **The engine independence rule.** `services/README.md` says the five engines duplicate
  `engine.ts` on purpose so none depends on another. A shared crate keeps separate deploys and audit
  databases but makes the compiler one piece of source. See Decisions.

## Decisions needed

Phase 0 and 1 were built on these assumptions, which are still the owner's to confirm: the frontend
Workers stay JavaScript, `legacy-monolith-api` is retired and not ported, and the engines become
one shared `basyrix-engine` crate (phase 3). Decision 1 is done on this machine.

1. **Install the Rust toolchain on this machine** (rustup, the `wasm32-unknown-unknown` target,
   `worker-build`). Nothing can be compiled or tested here without it.
2. **Frontend Workers and `secops/sandbox`:** in scope or left as they are? Recommendation: leave the
   frontend Workers in JavaScript (they are asset servers and Containers has a JS-only class), and
   decide on the sandbox separately because it runs on Azure, not Workers.
3. **`legacy-monolith-api`:** port or retire? It has no tests. Recommendation: retire.
4. **Engine duplication:** one shared `basyrix-engine` crate (recommended), or keep five copies.

## What does not change

- The Android app stays Kotlin. Web pages, the marketing site and Atlas are untouched.
- D1 schemas, R2 buckets, secrets, hostnames and the ML-DSA deploy ordering rule.
- `ci.yml` remains the merge gate. Rust jobs are added next to the existing ones and a service's
  TypeScript job is removed only when that service's TypeScript is deleted.

## Phase 0 and 1: what exists

| Piece | Where | What it is |
| --- | --- | --- |
| Contract suite | `services/contract-tests/` | HTTP scenarios run against `wrangler dev` with real local D1. `node automations/run.mjs` runs the TypeScript Worker, then the Rust Worker, on the same `--persist-to` directory and requires identical transcripts |
| Shared crate | `rust/basyrix-http/` | Replies with Hono's defaults, JSON carried as text, the path and parameter rules Hono applies, the schema marker from `services/shared/migrate.ts`, and the seams to the JS runtime and D1 |
| Shared crate | `rust/basyrix-auth/` | `authenticate` (session cookie, API key, guest), the permissions matrix, session verification for the ML-DSA-87 profile and the HS256 profile |
| Pilot Worker | `rust/automations-api/` | `automations-api-rs`: same routes, same two D1 databases, same compat settings and vars as `services/automations-api` |
| Vectors | `rust/*/tests/vectors/`, written by `services/contract-tests/vectors/generate.mjs` | Tokens, digests, permission decisions and the schema fingerprint produced by the TypeScript code, which the Rust tests must reproduce |
| CI | `ci.yml` job `rust` | fmt, clippy (host and wasm32), tests, `worker-build`, vector check, contract suite against both Workers |
| Deploy | `deploy-rust.yml` | Reusable automations pilot owner, selected by `Deploy platform` for automations/shared Rust/build changes. SecOps/Shield Rust changes do not deploy it. Routes nothing to it |

Results on this machine (Windows, Rust 1.100.0, workers-rs 0.9.0, wrangler 4.158.0, workerd
1.20261104.1, Node 24.13.1):

- Contract suite: 31 checks pass against TypeScript alone, 31 against Rust alone, and 73 with both
  (the extra ones are the cross-checks). 465 recorded responses are identical between the two:
  status, every response header except `date`, and body text with ids and timestamps normalised.
- `cargo test`: 91 tests pass. 12 store tests and 11 route tests are ports of
  `services/automations-api/test/*.test.ts`; the rest cover what that suite leaves to Hono and
  the shared middleware.
- WASM: `index_bg.wasm` is 370,859 bytes (123,425 gzipped), with a 24 KB JS shim.

### How the port stays identical

- **JSON never becomes a Rust data model.** The TypeScript does `JSON.parse`, passes JavaScript
  values around and answers with `JSON.stringify`, so callers see `1.0` come back as `1`,
  `1e21` as `1e+21`, integer-like keys first and the last duplicate key winning. The Rust Worker
  has JavaScript parse and re-serialise the body, then carries each value as opaque text and copies
  it into the response. Rust only decides what a handler decides: is it a string, nullish, truthy.
  Values are bound to D1 as the JavaScript value they parse to, because the TypeScript binds request
  values unchecked and D1 treats each type differently (a number is stored as a float and comes back
  as `"123.0"`, a byte array becomes a blob, a plain object is refused).
- **Rows keep D1's column order.** `SELECT *` rows are spread into responses, so a table that
  gained `tenant_id` by `ALTER` returns it last. The suite has a fixture database built that way.
- **Hono's behaviour is part of the contract** and is ported: HEAD is routed as GET while the
  access check sees HEAD (so HEAD asks for write access), OPTIONS skips auth and then matches no
  route (404), a body that is not JSON or is `null` ends as the plain-text 500, a guest gets 401
  for an unknown path because auth runs before routing, and a path parameter is decoded the way
  Hono decodes it (the 404 `detail` quotes it).
- **No primitive is implemented in Rust.** SHA-256, HMAC and ML-DSA-87 verification call
  `crypto.subtle` through `wasm-bindgen`. Timestamps, `Date.parse`, `decodeURIComponent` and
  UUIDs are the JavaScript built-ins too.
- **Handlers are plain Rust over two traits** (`Runtime`, `Db`), so they run in `cargo test` on
  the host with in-memory doubles and against workerd in production. Host tests check signatures
  with pure-Rust crates that are dev-dependencies only.

### Two deliberate differences from the TypeScript

1. **The Rust Worker never migrates the auth database.** The TypeScript auth store runs
   `ensureSchema` on every consumer, so any Worker can create or alter auth tables. auth-api owns
   that schema. The Rust side only reads (plus the best-effort `last_used_at` stamp on an accepted
   API key, which both do). Visible only on a database auth-api has never touched: TypeScript would
   create empty tables and answer 401, Rust answers 500.
2. **The automations schema marker is reproduced exactly instead.** The Rust store runs the same
   statements and computes the same fingerprint (`3e8612cf:4`), so neither Worker sees the other's
   marker as stale. The suite checks the marker written by the first implementation is untouched
   after the second has run, on a fresh database, and on one that needed the `ALTER`.

Not reproduced, and not reachable through auth-api as it stands: a `roles` or `scopes` column
that is valid JSON but not an array of strings (TypeScript iterates whatever it is, Rust fails the
request), a role named after an `Object.prototype` member such as `constructor` (TypeScript
throws), and `/health` on a Worker deployed without its D1 bindings (TypeScript answers, Rust
resolves the bindings first and answers 500).

## Phase 2, first part: the Shield port

Built on 2026-11-15, not deployed. Both Shield Workers have a Rust build that answers the same
bytes as the TypeScript on local workerd. The rest of phase 2 (the EDR backend and the desktop
agents) is not started.

| Piece | Where | What it is |
| --- | --- | --- |
| Worker | `rust/spyshield-api/` | `spyshield-api-rs`: detection, feeds, malware table, plans, scans, alerts, Family Shield, fleet, God's Eye, admin routes, and the daily cron handler |
| Worker | `rust/spyshield-business-api/` | `spyshield-business-api-rs`: 19 lines that serve `spyshield_api::routes` as the business Worker, so the two cannot drift |
| Vectors | `rust/spyshield-api/tests/vectors/`, written by `services/contract-tests/vectors/spyshield.mjs` | The TypeScript's output for detection (a scan carrying every indicator of every bundled feed, twice), STIX, the feed catalog, the abuse.ch parsers, validation, plans, webhook URL checks, SecOps events, signatures and every schema statement |
| Contract suite | `services/contract-tests/spyshield/` | `node spyshield/run.mjs`: both Workers, TypeScript then Rust, each on its own empty spyshield database; then each reads the database the other wrote |
| CI | `ci.yml` job `rust` | Builds all three Rust Workers, checks each bundle size, runs both contract suites |

Results on this machine (same toolchain as above, Node 26.13.0):

- Contract suite: 38 checks pass. 240 recorded responses are identical between TypeScript and Rust
  (status, every header except `date`, body with ids and timestamps normalised), including the CORS
  preflight, Hono's 500 for a `null` body, rate limits, delivery health after `waitUntil`, and the
  whole Family Shield flow. The schema both create (`sqlite_master` text), stored scans,
  enrollments, deliveries and rate-limit rows are identical too.
- `cargo test --workspace`: 119 tests pass. Shield adds 6 vector suites and 15 route tests over a
  real SQLite (`rusqlite`, dev-only). The route tests cover the cases of
  `services/spyshield-api/test/{index,family,malware}.test.ts` that need a clock or a network the
  contract suite cannot give them: invite expiry, timed sharing running out, a stale fix losing its
  coordinates, the feed and malware refreshes, the daily cron, artifact expiry and a retro-hunt
  that alerts a fleet's destinations. They are written against the Rust harness, not ported line
  for line. `test/detect.test.ts` is covered by the vectors (every bundled indicator is scanned);
  `test/parsers.test.ts` tests the in-browser extraction, which is not part of the Worker.
- WASM: `spyshield-api` is 1,343,573 bytes (525,549 gzipped) and `spyshield-business-api`
  1,361,330 (531,580 gzipped), against a 10 MB limit. The indicator snapshot is most of it.

How Shield stays identical, beyond the rules above:

- **JavaScript built-ins whose behaviour callers can see are still JavaScript's.** `new URL`, the
  link pattern (`RegExp`, flags `gi`), `Number()`, `toLowerCase`/`toUpperCase`, `Math` for the
  geofence distance, `JSON.parse` error messages and `crypto.getRandomValues` are called through
  `wasm-bindgen` (`rust/spyshield-api/src/worker.rs`). Host tests use doubles (`url`, `regex`),
  and the vectors hold those doubles to what the TypeScript produced.
- **Schema statements are issued with the same text at the same call points**, with no version
  marker, because the TypeScript has none: either Worker can meet a database the other created.
- **`waitUntil` work is returned, not run inline.** The router hands back what the TypeScript
  passes to `ctx.waitUntil` (SecOps forwarding, fleet deliveries) and the entry point schedules it.
- **Each implementation gets its own spyshield database in the suite**, unlike the pilot: rate
  limits and "one circle per person" would otherwise make the second run differ for reasons that
  have nothing to do with the port. The cross-read step covers shared data.

Not reproduced: a JSON string holding an unpaired UTF-16 surrogate, or JSON nested deeper than 256
levels, is treated as unreadable (a Rust string cannot hold the first). A request body like that is
handled as "not JSON". Concurrent `waitUntil` deliveries (SecOps and webhook) run one after the
other; they write different rows.

Not covered by the contract suite, because it would leave the machine: the feed refreshes
(`POST /spyshield/feeds/refresh` against GitHub and abuse.ch), a retro-hunt that finds something,
a webhook that is delivered, and a SecOps link that answers. The Rust host tests cover the logic of
all four against a stubbed network, which means the code in `src/worker.rs` that makes the real
calls is only partly exercised:

- Outbound `fetch` and the webhook's HMAC both run on workerd in the suite (the Worker logs
  `fetch https://hooks.contract.invalid/...: internal error`, which is the DNS failure, and no HMAC
  fault), so signing completes and the request is attempted. The signature's value from Web Crypto
  has not been compared with the TypeScript's on workerd; the host vector checks the algorithm.
- A successful outbound response (status and body read back), the `SECOPS_PORTAL` binding answering
  2xx, and the text of a real feed error in `failed[].error` have not run anywhere but production
  TypeScript. Check them on the deployed Worker before cutover: one `POST
  /spyshield/enrollments/:id/test` against a real webhook and one `POST /spyshield/feeds/refresh`.

### Before the Shield Workers take traffic

1. The Rust endpoint preview now has its own reusable Shield deploy owner; the Rust business
   port remains unrouted. Any further cutover must deliberately select its owner and provision `MLDSA_PUBLIC_KEY`, `MLDSA_KEY_ID`,
   `SECOPS_INGEST_KEY` and the same `JWT_SIGNING_SECRET` the TypeScript Workers hold. A different
   signing secret gives the two builds separate link-check counters per visitor.
2. Measure CPU and cold start on the deployed Worker: a 1.3 MB module is instantiated per isolate,
   and the indicator index is built on first use.
3. Flip the service bindings in the Shield frontend. Move the `[triggers]` cron line from
   `services/spyshield-api/wrangler.toml` to `rust/spyshield-api/wrangler.toml` in the same change:
   the Rust config has none on purpose, or both Workers would run the daily refresh.
4. Then the EDR backend (`docs/shield-edr.md`), written in Rust from the start.

## Risks: settled, open, unverified

| Risk | State | Evidence |
| --- | --- | --- |
| Session verification through Web Crypto from Rust | Settled functionally | Sessions signed by the TypeScript code with ML-DSA-87 verify in the Rust Worker on local workerd, with the same compat date and flags as production. Wrong key, wrong key id, undecodable key, stripped envelope, guessed handle and a valid HS256 token under the strict profile are all rejected identically |
| CPU cost of that path on real Workers | **Unverified** | Local `wrangler dev` cannot measure CPU time (the clock does not advance during compute). The verify itself is the same native code as today; what is new is WASM instantiation on a cold isolate and the interop calls. Measure on a deployed `automations-api-rs` before cutover |
| PBKDF2 cost | Not exercised | Only auth-api hashes passwords. Same plan: Web Crypto through interop. Phase 6 |
| Token compatibility, TypeScript to Rust | Settled for verification | Host vectors (HS256 and ML-DSA-87 tokens, API-key and handle digests, 22 role sets, grant expansion and intersection, all produced by the TypeScript) and the contract suite, which seeds with the current TypeScript auth code on every run, so a token-format change that Rust has not followed fails CI |
| Token compatibility, Rust to TypeScript | Open | Nothing in Rust issues tokens yet. Phase 6 |
| Shared D1 and schema marker | Settled | See above. Rows written by either Worker read back byte for byte from the other |
| Bundle size and cold start | Size settled, cold start **unverified** | 124 KB gzipped for the pilot and 526 KB for `spyshield-api` with its indicator snapshot, against a 10 MB limit |
| Bindings without a confirmed Rust API | Open | Not needed by the pilot. workers-rs 0.9 covered everything used here; raw rows needed `D1PreparedStatement::inner()` |
| Mail cryptography | Open | Phase 6 |
| Engine independence rule | Open | Decision 4 |

Also unverified:

- **CI and deploy jobs have not run.** The YAML parses and the same commands pass locally on
  Windows. The Linux run, the cache, and `wrangler-action` running the `[build]` step are untested
  until the branch is pushed. `actionlint` was not available here.
- **Nothing is deployed.** Smart placement, real D1 latency and the Cloudflare edge in front of the
  Worker are untested. One local observation to recheck there: the dev proxy drops an empty
  `Authorization` header, so that request reaches both Workers as a guest.
- **`worker-build` downloads `wasm-opt` and `esbuild` at build time.** Pinned by the
  `worker-build` version, not by this repo.

## Before `automations-api-rs` takes traffic

1. Merging this deploys a new Worker (`deploy-rust.yml`). It is unrouted, but like every Worker
   here it is reachable on its `workers.dev` hostname with production D1 bindings, and it accepts
   API keys from the first deploy.
2. Provision `MLDSA_PUBLIC_KEY` and `MLDSA_KEY_ID` on `automations-api-rs` (the values every
   verifying Worker holds). Until then any request with a session cookie answers 500 by design.
   `.github/workflows/set-jwt-secret.yml` and the ML-DSA staging scripts list Workers by name and
   do not know this one yet.
3. Measure CPU and cold start on the deployed Worker with real sessions.
4. Flip the `automations-api` service binding in the frontend Workers, and in the same change make
   `deploy-workers.yml` deploy `automations-api-rs` before `deploy-auth` (ML-DSA ordering rule:
   verifiers before the issuer). The platform orchestrator already waits for selected Rust
   deployments; include the pilot in shared-auth selection once its binding is routed.
5. After two clean weeks, delete `services/automations-api` and its CI matrix entry and rename.

## Working on the Rust side

```
cd rust
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace
for w in automations-api spyshield-api spyshield-business-api; do (cd $w && worker-build --release); done
cd ../services/contract-tests && npm ci && node automations/run.mjs && node spyshield/run.mjs
```

- Needs Rust 1.100 with the `wasm32-unknown-unknown` target and `cargo install worker-build
  --version 0.9.0 --locked`. On Windows with the GNU toolchain, installing `worker-build` failed
  until MinGW's `gcc`, `as` and `dlltool` were on PATH (WinLibs). Every command above was then run
  with MinGW on PATH; whether the workspace alone builds without it was not tested.
- This checkout lives under OneDrive: set `CARGO_TARGET_DIR` to a folder outside it (for example
  `%LOCALAPPDATA%\basyrix-cargo-target`) before building. Never commit an absolute path.
- The contract suite keeps its D1 files, derived wrangler configs and signing keys in a temp
  directory outside the repo and removes it afterwards. The ML-DSA private key it generates never
  leaves the process.
- The Shield suite also needs `npm ci` in `services/spyshield-api` (the TypeScript Worker's Hono).
- When `services/shared/auth` or the automations store changes: port the change, run
  `node vectors/generate.mjs` in `services/contract-tests`, then the suite. CI runs
  `generate.mjs --check` and fails while the committed vectors lag the TypeScript.
- To add a service: give it a folder beside `services/contract-tests/automations/` with its own
  seed, scenarios and runner. `lib/` (server, D1 access, config derivation, transcript) is shared.

