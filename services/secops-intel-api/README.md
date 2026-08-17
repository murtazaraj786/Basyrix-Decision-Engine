# secops-intel-api

The Basyrix SecOps data plane, native to Cloudflare. Threat intelligence feed
ingestion, SIEM/XDR connector pulls, and an audit trail — all as a Worker on
cron triggers. No container, no long-lived process.

## What runs where

| Concern | Cloudflare primitive |
| --- | --- |
| Feed fetching, parsing, ECS normalisation | Worker |
| Scheduling (feeds hourly, connectors every 30m) | Cron Triggers |
| Indicators and connector alerts | D1 |
| Audit trail (structured JSON) | Workers Logs |
| Elasticsearch mirror | **Optional** — external cluster over HTTP |

D1 is authoritative. Elastic is a second sink for estates that already run a
cluster and want the Security app's detection engine on top; leave
`ELASTIC_URL` unset to run entirely on Cloudflare primitives.

> **Elasticsearch itself cannot run on Cloudflare.** It is a stateful JVM
> cluster. "ELK on serverless" in practice means either shipping *to* Elastic
> from Workers or replacing it with platform primitives — this service does
> both, depending on configuration.

## Setup

```bash
npm install
npx wrangler d1 create secops-intel        # put the id in wrangler.toml
npm run db:apply                           # apply schema.sql
npx wrangler secret put SECOPS_INGEST_API_KEY
npx wrangler deploy
```

Optional secrets: `PHISHTANK_APP_KEY`, `ABUSECH_AUTH_KEY` (ThreatFox +
MalwareBazaar), `ELASTIC_API_KEY`, and the Azure set for connectors
(`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`,
`AZURE_SUBSCRIPTION_ID`, `SENTINEL_RESOURCE_GROUP`, `SENTINEL_WORKSPACE_NAME`).

Feeds behind a free API key stay disabled until the key exists, so a fresh
deploy still gets a useful intel set from the 20 keyless sources, file hashes
included.

## API

Everything except `/health` requires `x-api-key: $SECOPS_INGEST_API_KEY`. With
the secret unset the service **refuses all requests** rather than failing open —
it holds connector credentials.

| Route | Purpose |
| --- | --- |
| `GET /health` | Liveness, unauthenticated |
| `GET /feeds` | Catalogue with live/disabled state |
| `POST /sync/threat-intel` | Pull every enabled feed now |
| `POST /sync/connectors` | Pull Sentinel and Defender now |
| `POST /expire` | Delete indicators past their TTL |
| `GET /indicators` | Query indicators (`type`, `feed_source`, `limit`) |
| `GET /indicators/source-counts` | Indicator volume per feed |
| `GET /alerts` | Query connector alerts (`severity`, `limit`) |

## Design notes

- **Deterministic ids.** `sha256(type|value|feed)` for indicators,
  `sha256(source|alert_id)` for alerts, so a re-pulled feed and an incident
  whose status changes both upsert rather than duplicate.
- **Feed concurrency is capped at 4.** Workers limit outbound subrequests per
  invocation; pulling 23 feeds unbounded would exhaust the budget.
- **Feeds sync hourly, not every 15 minutes.** D1 bills per row written and an
  upsert counts even when nothing changed. At the 2000-row cap the catalogue is
  roughly 40k rows a cycle: hourly stays inside the 50M rows the Paid plan
  includes, quarter-hourly runs about 4x over it for no benefit, since none of
  these feeds publish faster than hourly anyway.
- **Unroutable IPs are dropped.** Several public lists carry entries like
  `0.0.0.2` or `10.0.0.0`; stored as indicators they fire on ordinary internal
  traffic.
- **Type mismatches are rejected.** A feed that changes format fails closed
  instead of quietly poisoning the store.
- **Audit events are constructed field by field**, never from raw request data,
  so credentials cannot leak into the log stream by accident.

## Audit trail

Every sync, expiry and connector run emits an ECS-shaped JSON line to Workers
Logs:

```bash
npx wrangler tail --format json
```

Workers Logs is included in the Paid plan (20M events/month, 7-day retention).
Logpush it to R2 or a SIEM if you need longer retention.

Analytics Engine was deliberately not used. It samples under load — data points
carry a `_sample_interval` that queries multiply back up — which is right for
metrics and wrong for a security audit trail that has to answer "who did what"
completely rather than representatively.

## Consumers

`secops/soc-monitor/worker` (deployed as `secops-portal`, the backend behind the
Indicators tab at `secops.basyrix.com`) pulls from here on its own 6-hourly
cron. Point it at this service with `SECOPS_INTEL_API_URL` and give it a
`SECOPS_INTEL_API_KEY` matching `SECOPS_INGEST_API_KEY`, and the analyst view
carries the whole catalogue instead of the two feeds that Worker fetches
itself. It reads `/feeds` and then `/indicators?feed_source=…` per feed, so
adding a source here shows up there with no change on that side.

## Relationship to `secops/elastic/`

`secops/elastic/` is the **self-hosted** path: a Python service plus a Docker
Compose Elasticsearch/Kibana stack, an OpenTelemetry syslog gateway, and
Elastic Security detection rules and dashboards as code. Use it when you want a
full Elastic SIEM you operate yourself.

This service is the **serverless** path. Same feeds, same ECS shape, same
connector model, no infrastructure.

The one capability that cannot move here is the **syslog gateway**: firewalls
send raw UDP/TCP, and Cloudflare routes all Worker traffic over HTTP, so
syslog ingestion stays with the self-hosted collector.

## Verified

40 tests (`npm test`) cover every feed parser, ECS normalisation, deterministic
ids, type rejection, and connector normalisation. `npx tsc --noEmit` is clean and
`wrangler deploy --dry-run` bundles at ~30 KiB gzipped.

Not yet exercised against live Cloudflare: D1 writes and cron firing have not
been run against a real account from this environment.

A parity test in `secops/elastic/backend/tests/test_catalogue_parity.py` fails
if this catalogue and the Python one disagree on which feeds exist, or on their
threat level, confidence or indicator type.
