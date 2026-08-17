# What Lands in Elastic

This is the inventory of everything Basyrix SecOps writes into Elasticsearch, why
it is there, and how it gets there. Elastic is now the SecOps backbone: threat
intelligence, upstream alerts, firewall telemetry, and the platform's own audit
trail all live in one cluster so detection rules and analyst pivots can cross
between them.

## Index and data stream map

| Data | Target | Type | Written by | Retention |
| --- | --- | --- | --- | --- |
| Threat intel indicators | `secops-threat-intel` | index | Backend TI pipeline | TTL via `secops.expires_at` (default 7 days) |
| Normalised SIEM/XDR alerts | `secops-alerts` | index | Connectors (Sentinel, Defender, Cloudflare) | Kept until deleted |
| Platform audit/security log | `logs-app.secops-default` | data stream | Backend `SecurityLogger` | 90 days (ILM) |
| App logs via OTLP | `logs-app.otel-default` | data stream | OTel Collector | 90 days (ILM) |
| Palo Alto PAN-OS syslog | `logs-syslog.panos-default` | data stream | OTel syslog gateway | 30 days (ILM) |
| FortiGate syslog | `logs-syslog.fortigate-default` | data stream | OTel syslog gateway | 30 days (ILM) |
| Other syslog | `logs-syslog.generic-default` | data stream | OTel syslog gateway | 30 days (ILM) |
| Cloudflare WAF/firewall events | `logs-cloudflare.firewall-default` | data stream | Cloudflare connector | 30 days (ILM) |
| Cloudflare control-plane audit | `logs-cloudflare.audit-default` | data stream | Cloudflare connector | 30 days (ILM) |
| Host/endpoint telemetry | `logs-*`, `metrics-*` | data streams | Elastic Agent via Fleet | Integration defaults |
| Detection alerts | `.alerts-security.alerts-*` | system | Elastic Security detection engine | Elastic default |

Indices vs data streams is a deliberate split. `secops-threat-intel` and
`secops-alerts` use plain indices with deterministic document ids so a re-pulled
indicator or an updated incident overwrites in place. Everything else is
append-only telemetry, which is what data streams and ILM rollover are for.

## 1. Threat intelligence (replaces MISP)

The backend pulls open feeds on a schedule, normalises each entry to ECS
`threat.indicator.*`, and bulk-writes it into `secops-threat-intel`.

Feeds shipped in the catalogue:

| Feed | Indicator type | Key required |
| --- | --- | --- |
| PhishTank | URL | `PHISHTANK_APP_KEY` (falls back to the anonymous endpoint) |
| OpenPhish | URL | no |
| Phishing.Database Active | URL | no |
| URLhaus Recent | URL | no |
| DigitalSide URLs / Domains / IPs | URL, domain, IP | no |
| Feodo Tracker C2 | IP | no |
| SSL Blacklist C2 | IP | no |
| Emerging Threats Compromised | IP | no |
| Blocklist.de All | IP | no |
| CINS Army List | IP | no |
| Stamparm Ipsum | IP | no |
| Tor Exit Nodes | IP | no |
| Botvrij Domains | domain | no |
| ThreatView URLs | URL | no |
| Binary Defense Banlist | IP | no |
| GreenSnow | IP | no |
| MalwareBazaar Recent CSV | file hash | no |
| ThreatView MD5 Hashes | file hash | no |
| ThreatFox | auto-detected | `ABUSECH_AUTH_KEY` |
| MalwareBazaar Recent | file hash | `ABUSECH_AUTH_KEY` |

Feeds needing a key stay disabled until the key is present, so a fresh clone
still gets a useful intel set with no signup. Disable individual feeds with
`SECOPS_TI_DISABLED_FEEDS="Tor Exit Nodes,CINS Army List"`.

File hashes come from two keyless sources as well as the abuse.ch API. That is
deliberate: `secops-file-hash-indicator-match` used to have nothing to match on
until someone registered for an `ABUSECH_AUTH_KEY`, which made the rule look
healthy while being blind.

IP feeds drop unroutable addresses (RFC1918, loopback, link-local, CGNAT,
multicast, `0.0.0.0/8`). Several public lists carry them, and as indicators they
fire on ordinary internal traffic.

Two caveats on the catalogue as it stands:

- **DigitalSide** (`osint.digitalside.it`) refuses connections from this
  environment and its GitHub mirror was last generated in October 2024. Treat
  those three feeds as dormant.
- **Botvrij** still responds but currently returns an almost empty list.

Document shape (abbreviated):

```json
{
  "@timestamp": "2026-08-16T09:00:00Z",
  "event": { "kind": "enrichment", "category": ["threat"], "type": ["indicator"] },
  "threat": {
    "feed": { "name": "PhishTank" },
    "indicator": {
      "type": "url",
      "url": { "full": "https://phish.example/login", "domain": "phish.example" },
      "domain": "phish.example",
      "confidence": "High",
      "provider": "PhishTank",
      "first_seen": "2026-08-15T09:00:00Z",
      "last_seen": "2026-08-16T09:00:00Z"
    }
  },
  "secops": { "threat_level": "high", "feed_source": "PhishTank", "expires_at": "2026-08-23T09:00:00Z" }
}
```

Four indicator match rules run against this index (IP, URL, domain, file hash),
matching it against every `logs-*` telemetry source below.

## 2. Upstream SIEM and XDR alerts

Connectors pull from platforms that already do detection, normalise to one
shape, and write to `secops-alerts`:

- **Microsoft Sentinel** - incidents via the Azure Management API, plus KQL
  execution against Log Analytics for hunting.
- **Microsoft Defender XDR** - incidents and `alerts_v2` via the Graph security
  API, with evidence objects unpacked into hosts, users, IPs, hashes and URLs.
- **Cloudflare** - blocked and challenged WAF events promoted to alerts.

Every alert carries `secops.source_system`, `secops.severity`, `secops.status`,
`secops.linked_iocs` and the raw upstream payload, so one dashboard and one
detection rule work across all of them.

## 3. Application security logging

Every Basyrix SecOps service emits an ECS audit event for anything security
relevant:

- authentication outcomes on ingest endpoints (including rejected API keys)
- analyst actions - acknowledge, escalate, sandbox submission, report generation
- threat intel syncs and indicator expiry
- connector runs and query execution
- configuration changes such as index bootstrap

Events go to stdout as ECS JSON *and* to `logs-app.secops-default` via a
background shipper. Shipping is fire-and-forget with a bounded queue: if Elastic
is down, requests are unaffected and the stdout copy remains the record.
Anything resembling a credential is redacted before it is written.

Check the shipper with `GET /security-log/status`.

Other applications ship the same way by pointing their OTLP exporter at the
collector on 4317/4318, which lands them in `logs-app.otel-default`.

## 4. Network and firewall telemetry

The OpenTelemetry syslog gateway replaces a traditional syslog server. Firewalls
send syslog to it, it parses vendor formats to ECS once, then fans out to Elastic
*and* Microsoft Sentinel from the same pipeline. See
[`infrastructure/otel/README.md`](../infrastructure/otel/README.md).

Parsed today: Palo Alto PAN-OS (comma-separated), FortiGate FortiOS
(key=value), and generic RFC5424.

## 5. Cloudflare

Two paths, chosen by volume:

- **Pull (default)** - the connector polls the GraphQL Analytics API for
  firewall events and the REST API for account audit logs. No inbound network
  exposure required.
- **Push (high volume)** - Cloudflare Logpush to the OTel gateway's HTTP
  receiver, for estates where polling cannot keep up.

## 6. Endpoint and host telemetry

Fleet Server and Elastic Agent are included under the `fleet` compose profile.
The Kibana config pre-installs the `system`, `endpoint`, `panw`, `fortinet` and
`ti_abusech` integration packages so agents can be enrolled without manual
package setup.

## Storage planning

Rough per-day figures for a small estate, to size the lab before pointing real
traffic at it:

| Source | Typical volume | Notes |
| --- | --- | --- |
| Threat intel | 50-500 MB total | Bounded by TTL, not by time |
| Connector alerts | < 50 MB/day | Alerts only, not raw telemetry |
| App audit log | < 100 MB/day | Scales with request volume |
| Firewall syslog | 1-50 GB/day | Dominates everything else |
| Cloudflare | 0.1-5 GB/day | Depends on WAF event rate |

Firewall syslog is where retention decisions actually matter. The 30-day ILM
default is a lab number - set it against the customer's contractual retention
before production use.
