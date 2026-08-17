# ADR-004: Elastic as the SecOps Core, Replacing MISP

## Status

Accepted

Supersedes [ADR-002](ADR-002-misp-dual-role.md).

## Context

MISP was carrying two jobs in the platform: a store for threat intelligence, and
the correlation engine that decided when an indicator mattered. In practice it
was expensive for both.

Operationally, the MISP deployment was four containers (core, modules, MariaDB,
Redis), took minutes to start, and needed an API key that had to be scraped out
of the running container before the backend could sync. Indicators made two
network hops - feed → MISP → Basyrix SecOps - and the platform still had nowhere to
run detection logic against real telemetry, because MISP correlates indicators
against other indicators, not against logs.

At the same time the platform needed a SIEM regardless: somewhere to hold
firewall syslog, Cloudflare events, connector alerts from Sentinel and Defender,
and the platform's own audit trail. Standing up Elastic for that while keeping
MISP for intelligence would have meant two correlation stores with overlapping
responsibility.

## Decision

Remove MISP. Use Elastic as the single SecOps core.

1. **Threat intelligence** is pulled from open feeds by the backend, normalised
   to ECS `threat.indicator.*`, and written straight into `secops-threat-intel`.
   Feed → Elastic, one hop, no intermediate platform and no API key to rotate.
2. **Correlation** is done by Elastic Security indicator match rules, which
   match indicators against actual telemetry (`logs-*`) rather than against
   other indicators.
3. **Everything else security-relevant** lands in the same cluster: connector
   alerts in `secops-alerts`, firewall syslog in `logs-syslog.*`, Cloudflare in
   `logs-cloudflare.*`, the platform's own audit trail in
   `logs-app.secops-*`.
4. **Elastic configuration is code** under `infrastructure/elastic/` - mappings,
   templates, ILM policies, detection rules and dashboards, applied by
   `provision.py`.

## Alternatives considered

**Keep MISP alongside Elastic.** Rejected: two stores of indicator truth, and
the platform would still need to decide which one an analyst should believe.
The MISP-specific value - community sharing, sightings, event relationships -
was not being used by any workflow in the repo.

**OpenCTI instead of MISP.** A better modelled intelligence platform, but it
solves the intelligence-store problem we were already solving in Elastic, and
adds another heavy deployment. Worth revisiting if structured actor/campaign
modelling becomes a requirement.

**Elastic's own threat intel integrations** (`ti_abusech`, `ti_misp`) via Fleet.
These are used where they fit - the packages are pre-installed in the Kibana
config - but they require Fleet and Elastic Agent to be running, and they do not
cover PhishTank or the aggregate IP lists. The backend pipeline works with no
agent deployed at all, which matters for a lab and for a small estate.

## Consequences

**Better**

- One correlation engine, one query language, one place an analyst looks.
- Indicators now match against real telemetry, which MISP could never do.
- Four containers removed; the stack starts in a fraction of the time.
- No API key scraping; the backend uses a scoped Elastic API key.
- Feeds are versioned code with unit tests over each parser, so a feed changing
  format fails a test rather than silently poisoning the index.

**Worse or riskier**

- **Indicator match rules need a Platinum licence.** The lab defaults to a
  30-day trial. On Basic, the four indicator match rules stop and only the query
  and threshold rules keep running. This is the real cost of the decision and it
  needs a commercial answer before production.
- **No community sharing.** MISP's sharing groups and sightings are gone. If
  intelligence needs to be pushed back out to partners, that capability has to
  be rebuilt or MISP reintroduced as a pure publishing endpoint.
- **Elastic becomes a single point of failure** for intelligence, alerts, and
  audit. Snapshots and retention policy matter more than they did.
- **Deduplication is our responsibility.** Documents use a deterministic id of
  `sha256(type|value|feed)` so re-pulls upsert. This is why `secops-threat-intel`
  is a plain index rather than a data stream, and why expiry is a delete-by-query
  against `secops.expires_at` rather than ILM - ILM operates per index and would
  break the dedupe guarantee.

## Implementation notes

- Removed: `misp_client.py`, `threat_feeds.py`, `misp.compose.yml`,
  `dev-misp.ps1`, and the `/integrations/misp/*` and `/ingest/misp/*` endpoints.
- Added: `elastic_client.py`, `threat_intel.py`, `security_log.py`,
  `ti_scheduler.py`, the `app/connectors/` package, `infrastructure/elastic/`,
  and `infrastructure/otel/`.
- The frontend IOC feed reads the same `/indicators` endpoint, which now
  projects ECS documents back into the flat shape the workbench expects. The UI
  did not need to be rewritten alongside the storage layer.
