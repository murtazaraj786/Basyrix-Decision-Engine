# SIEM, SOAR and Security Platform Connectors

This service is the security data plane, not another detection engine. Its job
is to pull curated output from the platforms that already detect and normalise
it into one shape, so the Decision Engine and the analyst workbench both see a
single consistent alert model.

## The contract

Every connector implements `app/connectors/base.py::BaseConnector`:

```python
class BaseConnector(ABC):
    name: str

    def is_configured(self) -> bool: ...        # credentials present?
    def status(self) -> ConnectorStatusInfo: ...# can we actually reach it?
    def fetch_alerts(self, since, limit) -> list[NormalisedAlert]: ...
```

`sync_to_elastic()` is inherited: it fetches, converts each `NormalisedAlert`
to an ECS document, and upserts into `secops-alerts` with a deterministic
`_id` of `sha256(source_system|alert_id)`. Incident updates land on the same
document rather than duplicating.

Adding a platform means writing `fetch_alerts` and a normaliser. Everything
downstream - dashboards, detection rules, the alert API, multi-tenant scoping -
already works.

### Normalisation rules

- **Severity** collapses to `informational | low | medium | high | critical`.
- **Status** collapses to `new | active | resolved | closed | false_positive`.
- **Observables** (IPs, hashes, URLs, domains) are collected into
  `secops.linked_iocs` regardless of which upstream field carried them, so
  indicator match rules work uniformly.
- **`secops.customer_id`** is set on every record for multi-tenant separation.
- **Raw payload** is preserved in `secops.raw` for analyst drill-down.

## Implemented

### Microsoft Sentinel

| | |
| --- | --- |
| Alerts | Incidents via Azure Management API (`Microsoft.SecurityInsights/incidents`) |
| Hunting | KQL via the Log Analytics query API |
| Entities | `incidents/{id}/entities` expansion |
| Auth | Entra ID client credentials |
| Permissions | Microsoft Sentinel Reader, Log Analytics Reader |

```bash
curl -X POST "http://localhost:8000/connectors/sentinel/sync?lookback_hours=24"
curl -X POST http://localhost:8000/connectors/sentinel/query \
  -H 'Content-Type: application/json' \
  -d '{"query":"SigninLogs | where ResultType != 0 | take 20","timespan_hours":24}'
```

### Microsoft Defender XDR

| | |
| --- | --- |
| Alerts | `security/incidents` and `security/alerts_v2` via Microsoft Graph |
| Hunting | `security/runHuntingQuery` (advanced hunting KQL) |
| Entities | Graph evidence objects (device, IP, file, URL, user, process, mailbox) |
| Auth | Entra ID client credentials |
| Permissions | `SecurityIncident.Read.All`, `SecurityAlert.Read.All`, `ThreatHunting.Read.All` |

```bash
curl -X POST "http://localhost:8000/connectors/defender/sync?lookback_hours=24"
curl -X POST http://localhost:8000/connectors/defender/hunt \
  -H 'Content-Type: application/json' \
  -d '{"query":"DeviceProcessEvents | where FileName == \"powershell.exe\" | take 20"}'
```

Set `DEFENDER_EXPAND_ALERTS=true` to expand each incident's alerts, which gives
richer entity extraction at the cost of a slower, heavier pull.

### Cloudflare

| | |
| --- | --- |
| Alerts | Blocked/challenged WAF events (GraphQL `firewallEventsAdaptive`) |
| Logs | Full firewall event stream plus account audit logs |
| Auth | API token |
| Permissions | Analytics:Read, Audit Logs:Read |

```bash
curl -X POST "http://localhost:8000/connectors/cloudflare/sync"        # alerts
curl -X POST "http://localhost:8000/connectors/cloudflare/sync-logs"   # full logs
```

## Common API

| Endpoint | Purpose |
| --- | --- |
| `GET /connectors` | Every connector with configuration and health state |
| `GET /connectors/{name}/status` | One connector's health |
| `POST /connectors/{name}/sync` | Pull alerts into `secops-alerts` now |
| `GET /alerts` | Read normalised alerts back, filterable by source/severity/status |

Scheduled pulls are off by default. Enable with:

```bash
SECOPS_CONNECTOR_SCHEDULER_ENABLED=true
SECOPS_CONNECTOR_SCHEDULE=sentinel,defender,cloudflare
SECOPS_CONNECTOR_LOOKBACK_HOURS=24
```

## Roadmap

Ordered by how often they turn up in MSSP estates.

### Next

- **Splunk** - alerts via the REST search API (`/services/search/jobs`), SPL
  execution for hunting. Token auth. The main design question is whether to
  pull saved-search results or notable events from Enterprise Security.
- **CrowdStrike Falcon** - detections and incidents via the Falcon API, RTR for
  response actions later. OAuth2 client credentials.
- **ServiceNow / Halo** - case sync. Closer to ITSM than SIEM, but it shares
  the connector contract and is what most estates actually raise tickets in.

### After that

- **IBM QRadar** - offenses via the Ariel/REST API.
- **Google SecOps (Chronicle)** - UDM search and detections.
- **Palo Alto Cortex XSOAR** - incidents and war-room entries.
- **Elastic Security** - detection alerts from a *different* cluster than the
  platform's own, for customers who already run Elastic themselves.
- **Tines / Swimlane** - story and case records.

### Design notes for future connectors

- **Watermarking.** Connectors currently use a lookback window. Platforms with
  strict rate limits need a persisted watermark instead - store it in
  `secops-alerts` metadata or the SQL store rather than in memory, so a restart
  does not re-pull a day of incidents.
- **Write-back.** Everything today is read-only. Acknowledge, assign and close
  actions should route through Hyper-Automation (`services/automations-api`)
  and, where a decision needs deliberation, Council — not each connector
  writing directly to its own platform. That keeps one audit path through the
  Decision Engine for every analyst action, which is the whole point of Basyrix
  gating them. Basyrix does not use an external SOAR as its control plane.
- **Rate limits.** Graph and the Azure Management API both throttle with
  `Retry-After`. The shared HTTP layer should honour it before more connectors
  are added.
