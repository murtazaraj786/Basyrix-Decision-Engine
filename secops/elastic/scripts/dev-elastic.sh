#!/usr/bin/env bash
# Manage the SOC Monitor Elastic stack (Linux/macOS equivalent of dev-elastic.ps1).
#
#   ./scripts/dev-elastic.sh up            start Elasticsearch + Kibana
#   ./scripts/dev-elastic.sh up --fleet    also start Fleet Server + Elastic Agent
#   ./scripts/dev-elastic.sh up --otel     also start the OTel syslog gateway
#   ./scripts/dev-elastic.sh provision     apply templates, dashboards, rules
#   ./scripts/dev-elastic.sh status | logs | down | reset

set -euo pipefail

ACTION="${1:-up}"
shift || true

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ELASTIC_COMPOSE="${REPO_ROOT}/infrastructure/docker/elastic.compose.yml"
OTEL_COMPOSE="${REPO_ROOT}/infrastructure/docker/otel.compose.yml"
PROVISION="${REPO_ROOT}/infrastructure/elastic/provision.py"

export ELASTIC_PASSWORD="${ELASTIC_PASSWORD:-changeme-local-dev}"
export ELASTIC_URL="${ELASTIC_URL:-http://localhost:9200}"
export KIBANA_URL="${KIBANA_URL:-http://localhost:5601}"

WITH_FLEET=0
WITH_OTEL=0
for arg in "$@"; do
  case "${arg}" in
    --fleet) WITH_FLEET=1 ;;
    --otel) WITH_OTEL=1 ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker CLI not found. Install Docker and retry." >&2
  exit 1
fi

compose_args=(-f "${ELASTIC_COMPOSE}")
if [ "${WITH_FLEET}" -eq 1 ]; then
  compose_args+=(--profile fleet)
fi

provision() {
  echo "Applying Elastic configuration (templates, dashboards, detection rules)"
  python3 "${PROVISION}"
}

case "${ACTION}" in
  up)
    docker compose "${compose_args[@]}" up -d
    echo "Elasticsearch : ${ELASTIC_URL}"
    echo "Kibana        : ${KIBANA_URL}  (elastic / ${ELASTIC_PASSWORD})"
    if [ "${WITH_OTEL}" -eq 1 ]; then
      docker compose -f "${OTEL_COMPOSE}" up -d
      echo "Syslog gateway: PAN-OS 5514, FortiGate 5515, generic 5516, OTLP 4317/4318"
    fi
    echo "Once Kibana reports available, run: ./scripts/dev-elastic.sh provision"
    ;;
  provision)
    provision
    ;;
  down)
    if [ "${WITH_OTEL}" -eq 1 ]; then
      docker compose -f "${OTEL_COMPOSE}" down
    fi
    docker compose "${compose_args[@]}" down
    ;;
  restart)
    docker compose "${compose_args[@]}" down
    docker compose "${compose_args[@]}" up -d
    ;;
  status)
    docker compose "${compose_args[@]}" ps
    ;;
  logs)
    docker compose "${compose_args[@]}" logs -f --tail 200
    ;;
  reset)
    echo "This deletes all Elastic data volumes for the SOC lab."
    read -r -p "Type 'reset' to confirm: " confirm
    if [ "${confirm}" != "reset" ]; then
      echo "Aborted."
      exit 0
    fi
    docker compose "${compose_args[@]}" down -v
    echo "Volumes removed. Run 'up' to rebuild."
    ;;
  *)
    echo "Unknown action '${ACTION}'. Use: up | provision | down | restart | status | logs | reset" >&2
    exit 1
    ;;
esac
