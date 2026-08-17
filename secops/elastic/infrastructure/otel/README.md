# OpenTelemetry Syslog Gateway

A syslog server that parses once and delivers everywhere.

Traditional setups run rsyslog or syslog-ng per destination, then a separate
forwarder per SIEM, each with its own parsing rules. This gateway receives
vendor syslog, normalises it to ECS with OTTL transforms, and fans the result
out to every destination from one pipeline. Adding a SIEM is an exporter entry,
not another forwarder to build and maintain.

```
  Palo Alto PAN-OS ──udp/tcp 5514──┐
  FortiGate FortiOS ─udp/tcp 5515──┤
  Other syslog ──────udp    5516───┼──▶ OTel Collector ──┬──▶ Elasticsearch
  Applications ──────OTLP 4317/18──┘   (parse to ECS)    └──▶ Microsoft Sentinel
```

## Quick start

```bash
# 1. Elastic must be running first - the collector joins its network
docker compose -f infrastructure/docker/elastic.compose.yml up -d

# 2. Start the gateway
docker compose -f infrastructure/docker/otel.compose.yml up -d

# 3. Replay the sample firewall logs
./scripts/send-test-syslog.sh

# 4. Confirm they arrived
curl -u "elastic:$ELASTIC_PASSWORD" \
  "http://localhost:9200/logs-syslog.*/_search?size=5&pretty"
```

## Ports

| Port | Protocol | Source |
| --- | --- | --- |
| 5514 | UDP + TCP | Palo Alto PAN-OS (RFC3164) |
| 5515 | UDP + TCP | FortiGate FortiOS (RFC3164) |
| 5516 | UDP | Generic RFC5424 syslog |
| 4317 | gRPC | OTLP application logs |
| 4318 | HTTP | OTLP application logs |
| 13133 | HTTP | Collector health check |

Ports above 1024 avoid needing root. Firewalls that insist on sending to 514
should be NATed, or the container run with `NET_BIND_SERVICE`.

## Firewall configuration

**Palo Alto (PAN-OS 11.x)**
Device → Server Profiles → Syslog → Add: server = gateway IP, transport = UDP,
port = 5514, format = BSD. Attach the profile to a Log Forwarding Profile and
apply it to the security rules whose traffic you want.

**FortiGate (FortiOS 7.4)**

```
config log syslogd setting
    set status enable
    set server "<gateway-ip>"
    set port 5515
    set format default
    set facility local7
end
```

## What gets parsed

**PAN-OS** — comma-separated fields, validated against PAN-OS 11.1. The
transform maps the 5-tuple, zones, interfaces, rule name, application, users,
byte/packet counts and action, then derives `event.outcome` (PAN-OS spells
denial six different ways: `deny`, `drop`, `reset-both`, `reset-client`,
`reset-server`). THREAT logs also map severity and category.

**FortiOS** — `key=value` pairs parsed with OTTL `ParseKeyValue`, validated
against FortiOS 7.4. Maps `srcip`/`dstip`/ports/`policyid`/`action`/`level` and
device identity.

### Verified against the shipped samples

Both parsers were run end to end through a live collector into Elasticsearch.
Confirmed correct: source/destination IP and port, transport, application,
rule name, zones and interfaces, user, action, ECS `event.outcome`, and
per-event severity.

Three things that run taught us, kept here because they are easy to
reintroduce:

1. **The syslog receiver leaves the RFC3164 header on the body.** Both
   transforms strip it with `replace_pattern` before parsing. PAN-OS *appears*
   to work without stripping because the header merges into field 0
   (`FUTURE_USE`) - that is luck, not correctness. FortiGate fails outright,
   because `ParseKeyValue` aborts on header tokens that contain no `=`.
2. **Severity must be written to `severity_text`, not to an attribute named
   `log.level`.** The Elasticsearch exporter derives `log.level` from the
   record severity and overwrites the attribute, so device severity silently
   reverted to the syslog priority (`info`) and the critical-threat rules never
   fired.
3. **OTTL string literals reject `\d` / `\s` escapes**, and a statement
   containing `: ` must be single-quoted in YAML or the following `*` is read
   as a YAML alias.

> **The PAN-OS THREAT severity offset (field 45) is UNVERIFIED.** It matches the
> synthetic sample in `samples/`, not a real device. THREAT column layout varies
> by PAN-OS version and by which fields the log forwarding profile emits.
> Confirm it against a real THREAT log before relying on
> `secops-panos-critical-threat`. Everything else above was validated against
> traffic-log structure that is stable across versions.
>
> To debug offsets, comment out the `attributes/strip_raw` processor so the
> original line is retained alongside the parsed fields.

## Sending to Microsoft Sentinel

The OTel Collector has no native Sentinel exporter. Two supported paths:

### Path A — the bundled forwarder (default)

`sentinel-forwarder/` accepts OTLP/JSON from the collector and posts to the
Azure Monitor Logs Ingestion API against a Data Collection Rule.

Azure setup:

1. Create a **Data Collection Endpoint** (DCE) in the workspace region.
2. Create a **custom table** in the Log Analytics workspace, e.g. `SocSyslog_CL`,
   with columns matching the forwarder's row shape (`TimeGenerated`, `Message`,
   `SeverityText`, `EventDataset`, `ObserverVendor`, `ObserverProduct`,
   `ObserverHostname`, `SourceIP`, `SourcePort`, `DestinationIP`,
   `DestinationPort`, `NetworkTransport`, `NetworkApplication`, `EventAction`,
   `EventOutcome`, `RuleName`, `SourceUser`, `Attributes`).
3. Create a **Data Collection Rule** with a stream named `Custom-SocSyslog_CL`
   pointing at that table.
4. Grant the app registration **Monitoring Metrics Publisher** on the DCR.

Then set:

```bash
AZURE_TENANT_ID=...
AZURE_CLIENT_ID=...
AZURE_CLIENT_SECRET=...
SENTINEL_DCE_ENDPOINT=https://<name>-<hash>.<region>.ingest.monitor.azure.com
SENTINEL_DCR_IMMUTABLE_ID=dcr-xxxxxxxxxxxxxxxxxxxx
SENTINEL_DCR_STREAM=Custom-SocSyslog_CL
```

Until those are filled in the forwarder runs in log-only mode: it accepts and
counts rows without forwarding, so the collector pipeline stays healthy while
the Azure side is being built. Check `GET http://localhost:8081/health`.

### Path B — Azure Monitor Agent

Estates standardised on AMA can point the collector's `syslog` exporter at an
AMA-instrumented host instead, and let the existing Sentinel Syslog/CEF data
connector do the ingestion. This trades the ECS normalisation done here for
Sentinel's own parsers.

## Operations

```bash
# Health
curl http://localhost:13133/
curl http://localhost:8081/health

# Logs
docker compose -f infrastructure/docker/otel.compose.yml logs -f otel-collector

# Confirm parsing worked
curl -u "elastic:$ELASTIC_PASSWORD" \
  "http://localhost:9200/logs-syslog.panos-default/_search?size=1&pretty"
```

**Nothing arriving?** Check the firewall is sending to the right port, that UDP
is not being dropped upstream, and that the collector logs show no receiver
errors. `on_error: send` means unparseable messages are still delivered rather
than dropped - look for documents with a body but no parsed attributes.

**Back-pressure.** Both exporters use sending queues (5000 items). If Elastic
is slow the queue absorbs it; if the queue fills, the collector drops and logs.
Raise `queue_size` or add collector replicas behind a load balancer for high
volume estates.

## Adding a vendor

1. Add a `syslog/<vendor>` receiver on a new port.
2. Add a `transform/<vendor>` processor mapping the vendor's fields to ECS.
3. Add an `elasticsearch/<vendor>` exporter with `logs_index: logs-syslog.<vendor>-default`.
4. Wire a `logs/<vendor>` pipeline joining them.
5. Add a sample under `samples/` and extend `scripts/send-test-syslog.sh`.

The `logs-syslog.*` index template already covers any new dataset, so no Elastic
change is needed for a vendor that maps onto the standard ECS network fields.
