# Basyrix SecOps — Elastic

The security data plane for Basyrix SecOps. Elastic holds threat intelligence,
normalised alerts from upstream SIEM/XDR platforms, firewall telemetry, and the
service's own audit trail, and runs detection rules across all of it.

## Where this sits

```
services/secops-api/     Cloudflare Worker — DSL compilation, policy gates, D1 audit ledger
secops/elastic/          THIS — the security data plane (Elasticsearch, feeds, connectors)
secops/sandbox/          SecOps Triage Workbench — detonation and evidence
secops/soc-monitor/      Analyst workbench + threat-intel Worker
frontends/secops/        SecOps UI
```

`services/secops-api` decides and authorizes; this service supplies the live
security data those decisions run against. It is a long-lived Python process
rather than a Worker because it does things a Worker cannot: scheduled feed
pulls, bulk indexing, and a syslog listener.

Analyst-facing workflow lives in `secops/soc-monitor/`; this service has no
dependency on it and does not duplicate its surface. Write-back actions route
through Hyper-Automation and Council, not an external SOAR — Basyrix is its own
control plane.

## Quick start

```bash
cd secops/elastic

./scripts/dev-elastic.sh up            # Elasticsearch + Kibana
./scripts/dev-elastic.sh up --fleet    # plus Fleet Server + Elastic Agent
./scripts/dev-elastic.sh up --otel     # plus the syslog gateway
./scripts/dev-elastic.sh provision     # templates, dashboards, detection rules

cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8010
python -m pytest tests/ -q
```

- Elasticsearch: `http://localhost:9200`
- Kibana: `http://localhost:5601` (`elastic` / `changeme-local-dev`)
- API docs: `http://localhost:8010/docs`

## Layout

```
infrastructure/
  docker/         Elastic + Kibana + Fleet compose, bootstrap, OTel gateway
  elastic/        Config as code — templates, ILM, dashboards, detection rules
                  provision.py applies all of it, idempotently
  otel/           Collector config, Sentinel forwarder, firewall samples
backend/
  app/services/   Elastic client, threat intel pipeline, audit log, scheduler
  app/connectors/ Sentinel, Defender XDR, Cloudflare
  app/api/        HTTP routes
  tests/          190 unit tests
scripts/          Stack lifecycle and syslog replay
docs/             Data sources, connectors, runbook, ADR
```

## What lands in Elastic

| Data | Target | Source |
| --- | --- | --- |
| Threat intel indicators | `secops-threat-intel` | 23 open feeds incl. PhishTank |
| Normalised alerts | `secops-alerts` | Sentinel, Defender XDR, Cloudflare |
| Service audit trail | `logs-app.secops-default` | this service |
| Firewall syslog | `logs-syslog.*` | OTel gateway (PAN-OS, FortiGate) |
| Cloudflare security logs | `logs-cloudflare.*` | Cloudflare connector |

Full inventory: [docs/elastic-data-sources.md](docs/elastic-data-sources.md).

## Threat intelligence

Feeds are pulled straight into Elasticsearch as ECS `threat.indicator.*`
documents — no intermediate intelligence platform. Feeds needing a free API key
(PhishTank keyed endpoint, abuse.ch) stay disabled until the key is set, so a
fresh clone still gets a useful intel set with no signup — file hashes included,
via the keyless MalwareBazaar CSV export and the ThreatView hash list.

```bash
curl http://localhost:8010/integrations/threat-intel/feeds
curl -X POST http://localhost:8010/integrations/threat-intel/sync
curl -X POST http://localhost:8010/integrations/threat-intel/seed-curated   # offline demo set
```

Four Elastic Security indicator-match rules run this intelligence against
telemetry: IP, URL, domain, and file hash.

## Connectors

| Connector | Alerts | Hunting |
| --- | --- | --- |
| Microsoft Sentinel | Incidents via Azure Management API | KQL via Log Analytics |
| Microsoft Defender XDR | Incidents + `alerts_v2` via Graph | Advanced hunting |
| Cloudflare | WAF/firewall events | — |

```bash
curl http://localhost:8010/connectors
curl -X POST http://localhost:8010/connectors/sentinel/sync
curl "http://localhost:8010/alerts?severity=high&status=new"
```

Roadmap (Splunk, CrowdStrike, QRadar, Chronicle, XSOAR):
[docs/connectors.md](docs/connectors.md).

## Syslog gateway

Firewalls send syslog to the OTel collector, which parses vendor formats to ECS
once and delivers to Elastic **and** Microsoft Sentinel from one pipeline.

| Port | Source |
| --- | --- |
| 5514 udp/tcp | Palo Alto PAN-OS |
| 5515 udp/tcp | FortiGate FortiOS |
| 5516 udp | Generic RFC5424 |
| 4317 / 4318 | OTLP application logs |

```bash
docker compose -f infrastructure/docker/otel.compose.yml up -d
./scripts/send-test-syslog.sh
```

Setup and the Azure DCR configuration:
[infrastructure/otel/README.md](infrastructure/otel/README.md).

## Cloudflare (serverless) alternative

This directory is the **self-hosted** path: a Python service, a Docker Compose
Elasticsearch/Kibana stack, and an OpenTelemetry syslog gateway that you run.

For the serverless path, `services/secops-intel-api/` runs the same feeds, the
same ECS shape and the same connector model natively on Workers — D1 for
indicators and alerts, Workers Logs for the audit trail, Cron Triggers for
scheduling, and an optional Elastic mirror. No containers.

A parity test (`backend/tests/test_catalogue_parity.py`) fails if the two feed
catalogues disagree on which feeds exist or on their threat level, confidence
or indicator type.

Two things cannot move there, and they are the reason this directory still
exists:

- **Elasticsearch and Kibana.** A stateful JVM cluster is not a Workers
  workload. Run it here, or use Elastic Cloud.
- **The syslog gateway.** Firewalls send raw UDP/TCP syslog, and Cloudflare
  routes all Worker traffic over HTTP, so the collector belongs next to the
  firewalls.

## Verified state

Stood up end to end against Elasticsearch/Kibana 8.15.3:

- 5 index templates, 2 ILM policies, both managed indices apply cleanly
- 13 Kibana saved objects import with zero missing references
- All 9 detection rules import and enable, including the four Platinum
  indicator-match rules; one confirmed generating an alert via the preview API
- Every dashboard panel aggregation returns data
- Both firewall parsers produce correct ECS with zero statement failures

Known gaps, both tracked in [docs/runbooks/elastic-stack.md](docs/runbooks/elastic-stack.md):

- The PAN-OS THREAT severity offset (field 45) matches the synthetic sample, not
  real hardware. Confirm before relying on `secops-panos-critical-threat`.
- The Sentinel forwarder image has never been built in CI; only the Elastic
  export branch has been exercised.

## Licence note

Indicator-match rules are a Platinum feature. The stack defaults to
`ELASTIC_LICENSE=trial` (30 days). Set `basic` to stay free, at the cost of
those four rules. This needs a commercial decision before production — see
[docs/ADR-004-elastic-as-secops-core.md](docs/ADR-004-elastic-as-secops-core.md).

## Before production

The compose stack is a lab configuration. Enable TLS on the Elasticsearch HTTP
layer, replace every default password and Kibana encryption key, move off the
`elastic` superuser to the scoped API key minted at `/setup/backend-api-key`,
and set ILM retention to contractual retention rather than the 30/90-day lab
defaults.
