# secops/soc-monitor/worker

A standalone, serverless Cloudflare Worker (Hono + D1 -- same pattern as every `services/*-api`
engine) that ports the **real, DB-backed** endpoints from `secops/soc-monitor/backend`'s FastAPI
app: dashboard events, ingested workflow results, and indicators. This is what's actually
deployed to Cloudflare; the FastAPI backend stays in git for local dev/testing via
`infrastructure/docker/fullstack.compose.yml`.

## Why this exists instead of the FastAPI backend directly

The FastAPI backend needs a real container (MISP client dependencies, a background sync
scheduler, pyodbc/SQLAlchemy) -- it was first ported to Cloudflare as a
[Container](https://developers.cloudflare.com/containers/). This Worker instead reimplements the
parts that are actually load-bearing for the rest of this repo (secops-api's workflow-result
bridge) without carrying along MISP, which this Worker doesn't need to run at all.

> **Correction (2026-09):** earlier revisions of this README and `wrangler.toml` said Containers
> were ruled out because "the account isn't on the Workers Paid plan". The account *is* on Paid.
> The serverless design stands on its own merits (nothing here needs a container); it was never a
> budget constraint, and Containers are available for workloads that do need one.

## Deliberately not ported

- **MISP client/scheduler.** MISP itself is a full PHP + MySQL + Redis platform (see
  `infrastructure/docker/misp.compose.yml`), not something a Worker could reimplement. The
  `indicators` table and its ingest endpoint (`POST /ingest/misp/indicator`) are kept -- they're
  generic, accepting an indicator from any source -- there's just no automatic MISP sync feeding
  them anymore. Point whatever feed you actually use at that endpoint instead.
- ~~**Sandbox integration** (`/integrations/sandbox/*`).~~ **No longer parked (2026-09).** These
  routes now bridge to [`secops/sandbox/worker`](../../sandbox/worker/README.md) (`sandbox-api`)
  via `src/sandbox-bridge.ts`: URL detonation on Cloudflare Browser Run, file detonation queued
  for a self-hosted CAPE box. `GET /integrations/sandbox/status` reports which engines are ready;
  when neither the `SANDBOX_API` binding nor `SANDBOX_API_URL` is set it still returns an honest
  "not configured" so the Sandbox tab shows a clean disabled state.
- **MISP sync scheduler.** There's no MISP client here (see above). `GET /integrations/misp/status`
  (path kept for continuity with the FastAPI backend this ports) now reports the real state of the
  URLhaus/ThreatFox cron sync described below, not MISP -- see "Real threat intel feeds."

## Ported as-is (including the placeholders)

`/findings`, `/findings/{id}`, `/assets`, `/cases` were unimplemented stubs in the FastAPI backend
too (empty lists / a `not-implemented` marker) -- not something lost in this port. `/customers`
returns the same one static row. The `/actions/*` endpoints were fire-and-forget stubs there as
well (`{"status": "queued"}`, no real logic) and stay that way here.

## Real threat intel feeds

`src/feeds.ts` fetches abuse.ch's **URLhaus** (recent malicious URLs, CSV) and **ThreatFox**
(recent IOCs, JSON) -- both free, well-known, no API key required. This replaces the original
design's Cyble/MISP-only narrative: neither was ever actually wired up (Cyble specifically needs a
paid subscription nobody here has). Each feed is capped to its 100 most recent indicators per sync
(`MAX_INDICATORS_PER_FEED` in `feeds.ts`) since the raw feeds run into the thousands of rows --
far more than is sane to upsert in one Worker invocation's D1 write budget. `POST
/ingest/feeds/sync` triggers a sync on demand; the `[triggers]` cron in `wrangler.toml` runs it
automatically every 6 hours. Every sync attempt (success or failure, per feed) is recorded in the
`feed_sync_state` table, so `GET /integrations/misp/status` reports real `last_sync_completed_at` /
`last_error` / `next_scheduled_run_at` values instead of a static stub. `POST /indicators/custom`
(no API key -- same posture as the rest of this app, which has no auth on reads) lets an analyst
add one-off indicators from the dashboard's "Add Custom Indicator" form.

## Data model

Five D1 tables (`src/store.ts`): `dashboard_events`, `workflow_results`, `indicators`,
`feed_sync_state`, `council_reviews`. Indicator upserts merge by a canonical `(source, type, value)` key exactly like
the original `InMemoryStore` did -- best (highest) severity wins, confidence takes the max,
`first_seen` takes the earliest and `last_seen` the latest across merges.

## LLM Council integration

`POST /indicators/:id/council-review` proxies to `services/council-api`'s
`/council/deliberate` to request a multi-model triage opinion on any stored
indicator. The deliberation pipeline — independent model responses,
anonymized peer ranking, chairman synthesis, independent verification,
fail-closed governance gate — runs entirely inside council-api; this Worker
just builds the triage query, calls it, and persists the result in a new
`council_reviews` D1 table so the dashboard can show the outcome without a
live round-trip. `GET /indicators/:id/council-review` returns the history
for one indicator; `GET /council-reviews` returns all reviews across all
indicators (newest-first, capped at 200).

Configure the target URL via the `COUNCIL_API_URL` var in `wrangler.toml`
(default `https://basyrix-council-api.basyrix.workers.dev`). When
`COUNCIL_API_URL` is missing the endpoint returns `501`; when council-api
is unreachable it returns `502` — both are clearly reported in the
dashboard's "Council review" button state.

The dashboard's IOC Feed tab exposes a **Council review** button on every
indicator card. Clicking it calls `POST /indicators/:id/council-review`,
and the synthesis, consensus score, and verification score render inline
in the card when the deliberation completes (a Workers AI provider is
available by default; real Anthropic/OpenAI/OpenRouter keys can be
supplied via council-api's `wrangler secret`).

## API

`GET /health`, `GET /version`, `GET /dashboard/summary`, `GET /dashboard/threats`,
`GET /dashboard/vulnerabilities`, `GET /dashboard/incidents`, `GET /dashboard/workflows`,
`POST /ingest/torq/dashboard-event`, `POST /ingest/torq/workflow-result`, `POST /ingest/simulate`,
`POST /ingest/misp/indicator`, `POST /ingest/misp/simulate`, `POST /ingest/feeds/sync`,
`POST /indicators/custom`, `GET /indicators`, `GET /indicators/source-counts`,
`GET /indicators/:id`, `POST /indicators/:id/council-review`, `GET /indicators/:id/council-review`,
`GET /council-reviews`, `GET /integrations/misp/status`, `GET /integrations/sandbox/status`,
`GET /integrations/sandbox/jobs`, plus the placeholder routes listed above.

Live at `https://basyrix-soc-monitor.basyrix.workers.dev` (confirmed via `/health` and a round-trip
through `/ingest/simulate` -> `/dashboard/threats`, persisted in D1 -- not in-memory).

## Secrets

```bash
npx wrangler secret put TORQ_INGEST_API_KEY
# must match services/secops-api's SOC_MONITOR_INGEST_API_KEY exactly
npx wrangler secret put MISP_INGEST_API_KEY
# auth for the generic indicator-ingest endpoint -- any value, no MISP dependency
```

Then point `services/secops-api` at this deployment:

```bash
cd services/secops-api
npx wrangler deploy --var SOC_MONITOR_INGEST_URL:https://basyrix-soc-monitor.basyrix.workers.dev
npx wrangler secret put SOC_MONITOR_INGEST_API_KEY   # same value as TORQ_INGEST_API_KEY above
```

## Local development

```bash
cd secops/soc-monitor/worker
npm install
npm run dev
```

## Deploy

```bash
npm run deploy
```

No Docker, no Containers. Wired into CI: `.github/workflows/deploy-workers.yml`'s
`deploy-secops` job.

## Sandbox tab

`/integrations/sandbox/status`, `/jobs`, `/submit-url`, `/submit-file` and `/jobs/:id/cancel` are
served by `src/sandbox-bridge.ts`, which maps the dashboard's original FastAPI-era contract onto
`sandbox-api`'s submissions API and forwards the caller's own credential headers so the tenant
matches. Transport is the `SANDBOX_API` service binding when provisioned, else `SANDBOX_API_URL`
(see `wrangler.toml`).
