# secops/sandbox/worker — `sandbox-api`

A serverless Cloudflare Worker (Hono + D1, same shape as `secops/soc-monitor/worker`) that ports
the artefact-triage app in `secops/sandbox/` (Node/Express) and gives it real, self-hosted
detonation for the first time. It is the always-on control plane: submissions, engine routing, URL
detonation, and the job queue a self-hosted CAPE box polls for file detonation.

## Cost posture — nothing here can spill past the plan's included allowance

The whole design is shaped by one constraint: **run entirely inside the Workers Paid plan's
included usage, and make overage structurally impossible**, not just unlikely.

| Concern | How it's held |
|---|---|
| Browser Run time (10 h/month included) | `BROWSER_DAILY_BUDGET_SECONDS` (default 1080 s = 18 min/day ⇒ 9.3 h/month max) enforced by a D1 ledger; every launch reserves a full capture-timeout up front so two captures can't both squeeze through the last seconds of budget (`store.reserveBrowserSlot`). |
| Browser Run concurrency (10 included) | `BROWSER_MAX_INFLIGHT` (default 2), same ledger, optimistic-UPDATE guarded. |
| Leaked browser sessions | `browser.close()` in a `finally` on every capture path — an unclosed session keeps billing until it times out. A crashed invocation's in-flight counter is zeroed by the 5-minute cron. |
| Queues / Containers / R2 | Not used. D1 + Cron Triggers do the queueing; samples are never stored, so there is nothing for R2 to hold. |
| CPU | Captures are I/O wait; no multi-MB report parsing happens in the Worker. |

`GET /api/browser/budget` shows today's spend against the cap.

## Engines

Routing is `src/router.ts`, a port of the Express app's `engineRouter.js` with every
`routing_reason` / `blocked_reason` string preserved. One deliberate change: **`url` now routes to
the `browser` engine**, which replaces the old Lookyloo adapter (that assumed a Lookyloo on
localhost the Worker could never reach).

| Engine | Handles | Where it runs | Status |
|---|---|---|---|
| `browser` | `url` | **Cloudflare Browser Run** — a real headless Chrome on this account, driven by `@cloudflare/puppeteer` from `src/engines/browser.ts`. Records the redirect chain and landing URL, title, every form (and whether one asks for a password), contacted hosts, cookies, and a JPEG screenshot; scores it with legible, named signals (`credential_form`, `brand_impersonation:microsoft`, `cross_host_redirect`, `ip_literal_host`, …). | **Live** |
| `cape` | `exe dll msi docm xlsm ps1 js vbs html htm` | **Your own Windows detonation box, poll-based.** `submit` enqueues a job in D1; the box polls `POST /jobs/claim` outward with `CAPE_POLLER_KEY`, detonates, posts to `POST /jobs/:id/result`. No inbound ports, no static IP, box can be off between jobs. | Queue live; box + poll agent are `secops/sandbox/infra/cape/` follow-up work |
| `assemblyline` | `file pdf zip hash sha256 unknown` | Remote Assemblyline 4, bring-your-own. | Scaffold (`engine_not_configured`) — the static-triage Container is the intended replacement |
| `localMockEngine` | everything | In-process, never fetches or executes anything. | Live (the fallback for anything unconfigured, and the whole engine in `SANDBOX_ENGINE_MODE=mock`) |

**Samples are never persisted.** Uploads are hashed (SHA-256) and described (name, size, type) in
the request and then dropped. A CAPE job carries the hash and metadata; the box fetches the sample
from wherever the analyst staged it and can prove it got the right one. That hand-off is Tier 3
follow-up work and is deliberately not hidden behind an R2 bucket of live malware.

**Sensitive submissions** (`sensitive: true`) never reach a real engine unless
`ALLOW_EXTERNAL_SUBMISSION=true`, because Browser Run fetches the URL from Cloudflare's network.
Same guard the Express app had; same `sensitive_external_submission_disabled` reason.

## API

Authenticated via `services/shared/auth` (session cookie or `X-Api-Key`), surface `secops`.

- `GET /health`, `GET /api/health`, `GET /version`
- `GET /api/engines/status` — secret-free view of which engines are enabled/configured
- `GET /api/browser/budget` — today's Browser Run spend vs cap
- `GET /api/ops/overview` — queue metrics + engines + budget
- `POST /api/submissions` — JSON (`sampleName`, `source`, `url`, `artifact_type`, `sha256`,
  `sensitive`, `requested_engine`, `source_case_id`, `notes`) or multipart with a `file` field
- `GET /api/submissions`, `GET /api/submissions/:id`, `DELETE /api/submissions/:id`
- `POST /api/submissions/:id/analyze` — route + run; synchronous engines return the verdict inline
- `GET /api/submissions/:id/task-status` — for queued (CAPE) jobs; pulls the verdict in when done
- `GET /api/submissions/:id/evidence/:evidenceId` — brokered evidence (screenshot); never a link into an engine
- `GET /api/jobs` — the CAPE queue, for analysts

Poller endpoints (machine auth: `x-api-key: <CAPE_POLLER_KEY>`, no session):

- `POST /jobs/claim` `{ worker_id }` → `{ job, lease_seconds }` or `204` when idle. 15-minute lease;
  an expired lease goes back to `pending` (fails after 3 attempts).
- `POST /jobs/:id/result` `{ status: "completed" | "failed", result: { verdict, confidence, summary, malscore?, signatures?, iocs?, report_url? } }`

## Setup

```bash
cd secops/sandbox/worker
npm install
npx wrangler d1 create sandbox          # once; paste the id into wrangler.toml's SANDBOX_DB
npx wrangler secret put JWT_SIGNING_SECRET   # must match auth-api's
npx wrangler secret put CAPE_POLLER_KEY      # only when a CAPE box exists; then set CAPE_ENABLED = "true"
npm run deploy
```

Browser Run has to be enabled on the account (Workers & Pages → Browser Run) for the `browser`
binding to resolve; until it is, the engine reports `configured: false` and URL submissions fall
back to the mock with `browser_not_configured` recorded — nothing breaks.

## Local development

```bash
npm run dev          # local; Browser Run isn't emulated, so URL submissions fall back to the mock
npm run dev:remote   # `wrangler dev --remote`: real Browser Run against your account's allowance
npm run typecheck && npm test
```

`SANDBOX_ENGINE_MODE=mock` in a `.dev.vars` file makes every submission take the mock path.

## Tests

`test/router.test.ts` and `test/engines.test.ts` are ports of the Express app's suites (every
routing assertion carried over). `test/browser.test.ts` runs the capture against a scripted fake
page — asserting `close()` on every path and the budget gate refusing work before a launch — and
the pure verdict scoring. `test/index.test.ts` covers the routes end to end with an in-memory D1,
including the CAPE claim/report cycle and lease expiry.

## What was deliberately left behind from the Express app

- In-process ZIP expansion (`unzipper`) — needed the bytes on disk; a zip routes to the file group.
- `enrich-intel`, `export-secops`, `publish-main` — stubs in the original too.
- The `public/` UI — the SecOps dashboard's Sandbox tab (via `secops/soc-monitor/worker`'s
  `sandbox-bridge.ts`) is the UI now.
