# Runbook: Elastic Stack

Operating the SecOps core that replaced MISP.

## Start and stop

```bash
# Core stack (Elasticsearch + Kibana)
./scripts/dev-elastic.sh up

# With Fleet Server and Elastic Agent
./scripts/dev-elastic.sh up --fleet

# With the OpenTelemetry syslog gateway
./scripts/dev-elastic.sh up --otel

# Apply templates, dashboards and detection rules (once Kibana is available)
./scripts/dev-elastic.sh provision

./scripts/dev-elastic.sh status
./scripts/dev-elastic.sh logs
./scripts/dev-elastic.sh down
```

Windows: `powershell -ExecutionPolicy Bypass -File .\scripts\dev-elastic.ps1 -Action up -WithFleet -WithOtel`

Default endpoints: Elasticsearch `http://localhost:9200`, Kibana
`http://localhost:5601`, credentials `elastic` / `$ELASTIC_PASSWORD`.

## First-run checks

```bash
# Cluster is up
curl -u "elastic:$ELASTIC_PASSWORD" http://localhost:9200/_cluster/health?pretty

# Templates applied
curl -u "elastic:$ELASTIC_PASSWORD" "http://localhost:9200/_index_template/secops-*?pretty"

# Threat intel arrived
curl -u "elastic:$ELASTIC_PASSWORD" http://localhost:9200/secops-threat-intel/_count

# Backend agrees
curl http://localhost:8000/integrations/elastic/status
```

## Common problems

### Kibana will not start

Almost always the `kibana_system` password. The `elastic-setup` container sets
it on first run; if `ELASTIC_PASSWORD` or `KIBANA_SYSTEM_PASSWORD` changed after
the volumes were created, the two no longer agree.

```bash
docker compose -f infrastructure/docker/elastic.compose.yml logs elastic-setup
docker compose -f infrastructure/docker/elastic.compose.yml up elastic-setup
docker compose -f infrastructure/docker/elastic.compose.yml restart kibana
```

Kibana also refuses to start if the three encryption keys are shorter than 32
characters.

### Elasticsearch exits immediately

Usually memory. It needs ~2 GB; Docker Desktop defaults are often lower. Either
raise the Docker memory limit or lower the heap:

```bash
ELASTIC_JAVA_OPTS="-Xms512m -Xmx512m" ./scripts/dev-elastic.sh up
```

`max virtual memory areas vm.max_map_count [65530] is too low` on Linux:

```bash
sudo sysctl -w vm.max_map_count=262144
```

### Indicator match rules will not import

They are a Platinum feature. The stack defaults to
`xpack.license.self_generated.type=trial`, which grants 30 days. When the trial
expires those four rules stop running - the query and threshold rules keep
working on Basic. `provision.py` calls this out explicitly in its output when a
rule import fails on licence grounds.

### Detection rules import but never fire

1. Confirm the rule is enabled in Kibana → Security → Rules.
2. Confirm the index it points at actually has data - most rules target
   `logs-*`, which is empty until Elastic Agent or the syslog gateway is
   running.
3. For indicator match rules, confirm `secops-threat-intel` is populated:
   `curl -u elastic:$ELASTIC_PASSWORD http://localhost:9200/secops-threat-intel/_count`

### Threat intel index is empty

```bash
curl http://localhost:8000/integrations/threat-intel/feeds   # which feeds are live
curl -X POST http://localhost:8000/integrations/threat-intel/sync
curl http://localhost:8000/integrations/threat-intel/status  # scheduler state and last error
```

Feeds are fetched over the internet. In an air-gapped lab, seed the demo set
instead:

```bash
curl -X POST http://localhost:8000/integrations/threat-intel/seed-curated
```

### Audit log not reaching Elastic

```bash
curl http://localhost:8000/security-log/status
```

`dropped` climbing with a `last_error` means the shipper cannot reach Elastic.
The stdout copy is still being written, so nothing is lost - fix the connection
and new events resume shipping. Shipping is deliberately fire-and-forget; it
will never block a request.

## Maintenance

### Rotate the backend API key

```bash
docker compose -f infrastructure/docker/elastic.compose.yml up elastic-setup
docker run --rm -v secops-elastic_elastic_setup_state:/setup alpine cat /setup/backend-api-key
```

Set the result as `ELASTIC_API_KEY` and restart the backend. The key is scoped
to the SOC indices only, unlike the `elastic` superuser.

### Re-apply configuration after editing it

```bash
python infrastructure/elastic/provision.py            # everything
python infrastructure/elastic/provision.py --skip-rules
python infrastructure/elastic/provision.py --skip-kibana
```

Idempotent: managed objects are overwritten, analyst-created content is left
alone.

### Force indicator expiry

```bash
curl -X POST http://localhost:8000/integrations/threat-intel/expire
```

Expiry is a delete-by-query against `secops.expires_at`, not ILM. ILM works at
index granularity and would break the deterministic-id dedupe that keeps feed
re-pulls from duplicating.

### Wipe and rebuild

```bash
./scripts/dev-elastic.sh reset   # prompts for confirmation, deletes volumes
./scripts/dev-elastic.sh up
./scripts/dev-elastic.sh provision
```

## Before production

The compose stack is a lab. At minimum:

- Enable TLS on the HTTP layer (`xpack.security.http.ssl.enabled=true`) and
  remove `ELASTIC_VERIFY_TLS=false`.
- Replace every default password and encryption key.
- Move the backend to `ELASTIC_API_KEY`, not the `elastic` superuser.
- Decide on a licence: Basic (no indicator match rules) or Platinum.
- Set ILM retention to the contractual retention, not the 30/90-day lab default.
- Add replicas (`number_of_replicas: 0` is single-node only) and real snapshots.
