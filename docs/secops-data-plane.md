# SecOps log data plane

This adds searchable logs beside the existing situation queue, Council reviews, SOAR and Decision
Engine. It is a bounded D1-backed pilot, not a full Microsoft Kusto engine or a benchmarked
enterprise SIEM. No live vendor pull connection is established by JSON field adapters.

## Use it

Open SecOps > Log search (/search). Push logs or import an authorized JSON batch, search normalized
events, inspect evidence, and send a selected event to triage. Existing situation correlation,
Council reviews and governed workflows remain the response path. Search/import/promotion never
execute a response action.

POST /siem/v1/ingest/{generic|sentinel|defender|splunk|elastic|shield} accepts {"events":[...]}.
Up to 100 JSON objects, 16 KiB/event and 1 MiB/request. The Worker enforces the limit while reading chunked uploads, before waiting for the sender to finish, and requires UTF-8 JSON. API keys require secops:write clamped to
their active owner's current grants. The signed-in page also supports a session-based batch import.

Machine URL: https://secops-data-rs.basyrix.workers.dev/siem/v1/ingest/generic.
Only ingestion and health are exposed there. Query/source/account routes return 404. Keep keys in
collector secret stores. Never disable zone protection to make a collector work.

Provide stable source event ids in id, SystemAlertId, AlertId, _id, _ItemId or event.id. EventId event-type numbers are not unique record identifiers. The backend hashes tenant, source and external id, keeping the
first received evidence. Without an id, content hashing offers best-effort retry deduplication;
property ordering can change that fallback. Accepted counts include duplicate submissions.
Tenant/customer fields in payloads cannot override authenticated tenant ownership.

Adapters understand supported Sentinel SystemAlertId/AlertName, Defender title/deviceDnsName,
Splunk event objects, Elastic _source and generic fields. Set alert:true to route to triage.
Sentinel alert ids and Elastic event.kind=alert are recognized. Unsupported severities/timestamps
fail visibly. This is not Splunk HEC, Elastic Bulk, CEF, a syslog listener, or a live vendor pull API.

Known secret/prompt field names are redacted recursively. Free-text messages can still contain
secrets/personal data: minimize at the source. RawData is sanitized bounded JSON, not original
forensic bytes. Preserve original evidence separately when required. UI values use textContent.

Company Windows detections forwarded by Shield are indexed as `shield-endpoint` when the portal
receives them. Each row carries its existing situation ID, enrollment device ID, rule, process ID
and image name. The event time is the Shield server receipt time. Previously delivered alerts are
not backfilled. The original Shield device timeline remains available for personal devices.
A company enrollment label in DNS name format supplies `Computer`. Use the device's full DNS
name at enrollment for a host pivot. Defender imports and the existing Graph connector also populate
`Computer` from a single unambiguous device DNS name in alerts_v2 evidence. A multi-device alert
with no top-level host retains its evidence in RawData.

## Query API and dialect

POST /siem/v1/query: query, start_ms, end_ms (UTC milliseconds). Default: past hour.
GET /siem/v1/schema describes columns, supported operators and limits.
POST /siem/v1/validate checks the supported syntax without running a query.
GET/POST /siem/v1/saved manages tenant-visible named hunts; DELETE /saved/:id is creator-only.
GET /siem/v1/audit returns tenant query/promotion audit metadata, without search text/results.
Saved hunts explicitly persist query text, so do not put secrets in them.
GET /siem/v1/sources reports counts/receive timestamps/pending deliveries.
POST /siem/v1/promote with event_id queues the evidence as an alert; aggregates cannot be promoted.

Tables: SecurityEvent or Logs.
Columns: TimeGenerated (UTC epoch milliseconds), EventId, Source, RecordType, Computer, Account,
SourceIP, DestinationIP, Title, Severity, Message, RawData.

Supported: search "text" for a literal substring in normalized text fields, where/filter, and/or/parentheses, comparisons == != < <= > >=, case-insensitive text equality =~ and !~, contains, contains_cs,
startswith, endswith, ago(1h), project, sort/order by one result column, final take/limit,
summarize count() optionally grouped by columns or bin(TimeGenerated, duration).
Case-insensitive string operations use SQLite ASCII lower-case behavior.
Use `Logs | search "setup.exe"` to find that text across the normalized fields. Select **Inspect**
and **Search this host** to prepare an exact host query across local sources. RawData is available
through an explicit `where RawData contains "text"` filter.
Unsupported: SQL, arbitrary functions/identifiers, joins, has, regex, let, dynamic-field KQL.
Unsupported pipeline reordering is rejected instead of silently changing semantics.

Every query intersects tenant scope and the API time window. A one-minute input tolerance accommodates transport delay and small clock differences; execution is clamped to the server's past-seven-day/present bounds and the actual bounds are returned. Search: last seven days; at most
1,000 rows and a 2 MiB row-data budget, with truncation clearly marked. Queries accept at most 64 bound values. Narrow filters/range for more useful results.
This is not a historical export API. Query budget: 60/minute/tenant. Ingestion budget:
10,000 events/day/tenant including duplicate attempts. Validation precedes D1's atomic batch.
Quota reservation is separate and may stay charged after a storage failure.

## Reliability, retention and operations

The additive siem_* tables share the existing SecOps D1. Existing situations/indicators/workflows
are unchanged. Old dashboard alerts are not automatically copied into the new log table.

Logs expire 30 days after ingestion, query/promotion audit after 90 days. Cleanup is bounded.
Undelivered alerts survive retention until delivery. Saved hunts remain until explicitly deleted.
Monitor pending alerts to avoid accumulating an unbounded backlog during an outage.

Alert delivery runs after ingest/promotion and every five minutes independently of collectors.
An atomic lease claims at most 20 alerts/pass. Stable downstream ids make retries idempotent;
network delivery is not exactly-once. Exponential retry tops out at roughly 17 hours. A received
situation id is stored with the delivered event. No automatic containment based on payload claims.

Before enterprise rollout: representative load/cost/retention benchmarks, queues/backpressure,
partitioned object storage and an analytics engine, dead-letter operations, scheduled detections,
checkpointed connectors, independent isolation review and customer retention/deletion policies.
D1 is a bounded pilot storage choice, not a scalable security data lake.

## Deployment and rollback

The platform orchestrator selects the reusable SecOps owner independently for backend and
frontend changes. A backend release builds/tests Rust, deploys the Worker, provisions the current public
ML-DSA verifier, includes it in coordinated ingest-key rotation, checks invalid machine credentials,
then deploys the tracked frontend binding when selected. UI-only changes skip backend builds,
secret provisioning and key rotation. SecOps no longer races the general frontend matrix.
The platform serializes Shield and SecOps provisioning before either can compete for the
ingest-key lock. See `docs/ci-and-deployments.md`.

Shield deploy provisions the endpoint Worker before its persistent frontend binding. Its minute
cron retries endpoint delivery and retention only; daily feed jobs remain on the TypeScript Worker.
New consumers must join future issuer rotations: secops-data-rs and spyshield-api-rs. The old
one-time staging script intentionally rejects unexpected inventory and is not a rotation tool.
Never distribute the issuer private key to these consumers.

Rollback removes the new frontend binding/routes and redeploys the prior frontend. Stop collectors
and disable the retired Worker's cron. Preserve additive evidence until the authorized retention
decision. Existing situations and workflows do not depend on the new tables.

## Requested next delivery

After core verification: integration marketplace, versioned connector manifests/SDK, setup wizards,
encrypted per-tenant secret references, minimum-permission guidance, connection tests, checkpointed
collection, health, rotation and revocation. Initial requested packs: Entra/Microsoft 365, Defender,
AWS CloudTrail, GCP, Mimecast and Okta. Customers can build/publish adapters. These remain requested
work, not completed live connectors.

Hero/product pages and marketing documents follow verified shipping coverage. Distinguish shipped,
preview, external setup and planned features. This PR does not establish a complete EDR, full Kusto,
signed agent distribution, MCP security, malware prevention or live vendor connections.

Reference: https://learn.microsoft.com/en-us/kusto/query/where-operator

