# services/secops-portal

A standalone, serverless Cloudflare Worker (Hono + D1 -- same pattern as every `services/*-api`
engine) that ports the **real, DB-backed** endpoints from the retired FastAPI backend's
app: dashboard events, ingested workflow results, and indicators. This is what's actually
deployed to Cloudflare; the FastAPI backend stays in git for local dev/testing via
`infrastructure/docker/fullstack.compose.yml`.

## Why this exists instead of the FastAPI backend directly

The FastAPI backend needs a real container (MISP client dependencies, a background sync
scheduler, pyodbc/SQLAlchemy) -- it was first ported to Cloudflare as a
[Container](https://developers.cloudflare.com/containers/), but at the time that required the
Workers Paid plan, which the account wasn't on yet (it has been since 2026-07-26). This Worker reimplements the parts
that are actually load-bearing for the rest of this repo (secops-api's workflow-result bridge)
without carrying along MISP or the sandbox integration -- neither of which this Worker needs to
run at all.

## Deliberately not ported

- **MISP client/scheduler.** MISP itself is a full PHP + MySQL + Redis platform (see
  `infrastructure/docker/misp.compose.yml`), not something a Worker could reimplement. The
  `indicators` table and its ingest endpoint (`POST /ingest/misp/indicator`) are kept -- they're
  generic, accepting an indicator from any source -- there's just no automatic MISP sync feeding
  them anymore. Point whatever feed you actually use at that endpoint instead.
- **Sandbox integration** (`/integrations/sandbox/*`). Explicitly out of scope per an earlier
  decision -- `secops/sandbox/` is parked as future work, not part of this. `GET
  /integrations/sandbox/status` and `/jobs` return an honest "not configured" / empty response so
  `../frontend`'s Sandbox tab shows a clean disabled state instead of a stale/broken one.
- **MISP sync scheduler.** There's no MISP client here (see above). `GET /integrations/misp/status`
  (path kept for continuity with the FastAPI backend this ports) now reports the real state of the
  URLhaus/ThreatFox cron sync described below, not MISP -- see "Real threat intel feeds."

## Ported as-is (including the placeholders)

`/findings`, `/findings/{id}`, `/assets`, `/cases` were unimplemented stubs in the FastAPI backend
too (empty lists / a `not-implemented` marker) -- not something lost in this port. `/customers`
returns the same one static row. The `/actions/*` endpoints were fire-and-forget stubs there as
well (`{"status": "queued"}`, no real logic) and stay that way here.

## Real threat intel feeds

`src/feeds.ts` refreshes ThreatFox, Feodo Tracker, SI-CERT, OpenPhish, URLhaus,
IPsum, Emerging Threats, Tor exits, and Spamhaus DROP every six hours. Rich feeds are capped
at 10,000 indicators each. Plain IP and CIDR lists use compact list storage.
SI-CERT supplies SHA-256 references without family names or sample timestamps. The timestamps
on these entries record when the list was observed. Existing MalwareBazaar records retain their
source and age out under the original 90-day policy. [SI-CERT feed information](https://www.cert.si/informacije-za-zascito-sistemov/)
`POST /ingest/feeds/sync` triggers a sync on demand with authenticated ingest access.

Workers Paid D1 uses usage-based writes. `FEED_DAILY_WRITE_BUDGET` is an application spending
guardrail, defaulting to 1,000,000 writes per UTC day, including index writes. Budget exhaustion
defers remaining rich indicators until the next UTC day; compact lists continue refreshing.
`GET /integrations/feeds/status` reports this as `sync_note`, separately from actual upstream
`last_error` failures. `last_sync_upserts` is the legacy field for indicators processed, including
unchanged entries, excluding deferred entries. These indicators provide enrichment; they do not
create customer alert events. Authenticated analysts can add tenant-scoped indicators with
`POST /indicators/custom`.

## Data model

Seven D1 tables (`src/store.ts`): `dashboard_events`, `workflow_results`, `indicators`,
`feed_sync_state`, `council_reviews`, `council_spend`, `situations`. Indicator upserts merge by a canonical `(source, type, value)` key exactly like
the original `InMemoryStore` did -- best (highest) severity wins, confidence takes the max,
`first_seen` takes the earliest and `last_seen` the latest across merges.

## Operational situations

`situations` holds the canonical MVP 1 `OperationalSituation` (`src/situations.ts`): the
evidence-backed record that many low-context alerts collapse into. Every alert that lands on
`POST /ingest/torq/dashboard-event` (or `/ingest/simulate`) is routed to a situation as it
arrives, by deterministic, explainable rules in `matchSituation()`:

1. **Duplicate** -- same normalised title, same source systems and the same entities as an alert
   already grouped, inside the window. Kept in `alert_ids` *and* recorded in `duplicate_alert_ids`.
2. **Related** -- shares at least one entity (user, host, IP, domain, URL, hash, incident,
   finding or case, pulled out of `linked_records` by a tolerant key map) with an open situation.
   Category alone never groups.
3. Otherwise the alert opens a new situation.

Each decision appends one line to `grouping_reasons`, so the analyst can always see why an alert
is in there. Severity and confidence only ratchet up as alerts fold in. The window is
`SITUATION_WINDOW_HOURS` (default 24) after the situation's last activity; closed situations never
absorb alerts. Correlation is tenant- and customer-scoped and cannot bridge tenants.

The situation's `id` (`sit-…`) is also its `correlation_id`, and that one value joins the
investigation across services:

- `POST /situations/:id/council-review` builds a **bounded context packet**
  (`src/situation-bridge.ts`: capped lists, clipped text, `source_ids` + `bounds` recorded on the
  review as AI provenance) and sends the Council a query built only from that packet. Same TTL
  cache and daily spend cap as the indicator route; a review older than the situation's last
  update is treated as stale.
- `POST /situations/:id/decide` `{ policy_ref, triage? }` evaluates a policy in
  `services/secops-api` (`/decisions`) with the situation as context and the situation id as
  `x-correlation-id`, then links the returned `audit_id` into `decision_audit_ids`. The `triage`
  block is the analyst's explicit call, or the latest Council review's -- never invented, so a
  policy that needs `triage.decision` fails closed when nobody has made one.
- `POST /situations/:id/run` `{ workflow_id, trigger? }` executes a governed workflow
  (`/runs`) with the situation as the trigger event. The workflow result secops-api pushes back to
  `/ingest/torq/workflow-result` carries the situation id as `correlation_id` and links itself.
- `GET /situations/:id/context-packet` shows exactly what any AI step for the situation is given.
- `GET /metrics/relief` reports the launch metrics from stored facts: raw alerts, situations,
  alerts grouped, duplicates suppressed, queue reduction, and how many situations have a Council
  review, a policy decision, or a workflow run.

Both bridge routes forward the caller's own credentials (cookie / authorization / x-api-key) --
the `SECOPS_API` service binding is transport, not trust -- and fall back to `SECOPS_API_URL`.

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
`GET /integrations/sandbox/jobs`,
`GET /situations`, `GET /situations/:id`, `GET /situations/:id/context-packet`,
`POST /situations/:id/status`, `POST /situations/:id/council-review`, `POST /situations/:id/decide`,
`POST /situations/:id/run`, `GET /metrics/relief`, plus the placeholder routes listed above.

Live at `https://basyrix-soc-monitor.basyrix.workers.dev` (confirmed via `/health` and a round-trip
through `/ingest/simulate` -> `/dashboard/threats`, persisted in D1 -- not in-memory).

## Secrets

```bash
npx wrangler secret put TORQ_INGEST_API_KEY   # normally set by scripts/rotate-secops-ingest-key.sh, see docs/secops-ingest-key.md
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
cd services/secops-portal
npm install
npm run dev
```

## Deploy

```bash
npm run deploy
```

No Docker, no Containers, works on the Free plan. Wired into CI:
`.github/workflows/deploy-workers.yml`'s `deploy-soc-monitor` job.

### Ask Bashir

The authenticated `POST /situations/:id/ask` route sends the analyst's question, bounded situation evidence and team history to the portal's Cloudflare Workers AI binding. It calls `@cf/meta/llama-3.3-70b-instruct-fp8-fast` directly. If the binding is unavailable, the request returns an error. The situation timeline records the model and evidence references. Proposed actions still require the existing policy gate. The separate Council review uses the configured Council panel.
