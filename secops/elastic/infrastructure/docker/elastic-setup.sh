#!/usr/bin/env bash
# One-shot bootstrap for the SOC Monitor Elastic stack.
#
# Runs after Elasticsearch reports healthy and before Kibana starts:
#   1. sets the kibana_system password Kibana authenticates with
#   2. mints a Fleet Server service token (shared via the /setup volume)
#   3. creates a least-privilege role + API key for the SOC Monitor backend
#
# The script is idempotent: re-running it rotates the service token and API key
# rather than failing on "already exists".

set -euo pipefail

ES_URL="${ES_URL:-http://elasticsearch:9200}"
ELASTIC_PASSWORD="${ELASTIC_PASSWORD:-changeme-local-dev}"
KIBANA_SYSTEM_PASSWORD="${KIBANA_SYSTEM_PASSWORD:-changeme-kibana-dev}"
SETUP_DIR="${SETUP_DIR:-/setup}"
AUTH=(-u "elastic:${ELASTIC_PASSWORD}")

mkdir -p "${SETUP_DIR}"

log() { echo "[elastic-setup] $*"; }

wait_for_elasticsearch() {
  log "waiting for Elasticsearch at ${ES_URL}"
  for _ in $(seq 1 60); do
    if curl -fsS "${AUTH[@]}" "${ES_URL}/_cluster/health?wait_for_status=yellow&timeout=5s" >/dev/null 2>&1; then
      log "Elasticsearch is up"
      return 0
    fi
    sleep 5
  done
  log "ERROR: Elasticsearch did not become available in time"
  return 1
}

set_kibana_system_password() {
  log "setting kibana_system password"
  curl -fsS "${AUTH[@]}" \
    -X POST "${ES_URL}/_security/user/kibana_system/_password" \
    -H 'Content-Type: application/json' \
    -d "{\"password\":\"${KIBANA_SYSTEM_PASSWORD}\"}" >/dev/null
}

create_fleet_service_token() {
  local token_name="soc-fleet-server"
  local token_file="${SETUP_DIR}/fleet-server-service-token"

  log "minting Fleet Server service token"
  # Delete any previous token of the same name so re-runs stay idempotent.
  curl -fsS "${AUTH[@]}" -X DELETE \
    "${ES_URL}/_security/service/elastic/fleet-server/credential/token/${token_name}" >/dev/null 2>&1 || true

  local response
  response="$(curl -fsS "${AUTH[@]}" -X POST \
    "${ES_URL}/_security/service/elastic/fleet-server/credential/token/${token_name}")"

  local token
  token="$(echo "${response}" | grep -o '"value"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"value"[[:space:]]*:[[:space:]]*"//; s/"$//')"

  if [ -z "${token}" ]; then
    log "ERROR: could not parse service token from response"
    return 1
  fi

  printf '%s' "${token}" > "${token_file}"
  chmod 0644 "${token_file}"
  log "service token written to ${token_file}"
}

create_backend_api_key() {
  local key_file="${SETUP_DIR}/backend-api-key"

  log "creating soc_monitor_backend role"
  curl -fsS "${AUTH[@]}" -X PUT "${ES_URL}/_security/role/soc_monitor_backend" \
    -H 'Content-Type: application/json' \
    -d '{
      "cluster": ["monitor", "manage_index_templates", "manage_ilm"],
      "indices": [
        {
          "names": ["soc-threat-intel*", "soc-alerts*", "logs-*", ".alerts-security.alerts-*"],
          "privileges": ["read", "write", "create_index", "view_index_metadata", "manage"]
        }
      ]
    }' >/dev/null

  log "creating backend API key"
  local response
  response="$(curl -fsS "${AUTH[@]}" -X POST "${ES_URL}/_security/api_key" \
    -H 'Content-Type: application/json' \
    -d '{
      "name": "soc-monitor-backend",
      "role_descriptors": {
        "soc_monitor_backend": {
          "cluster": ["monitor", "manage_index_templates", "manage_ilm"],
          "indices": [
            {
              "names": ["soc-threat-intel*", "soc-alerts*", "logs-*", ".alerts-security.alerts-*"],
              "privileges": ["read", "write", "create_index", "view_index_metadata", "manage"]
            }
          ]
        }
      }
    }')"

  local encoded
  encoded="$(echo "${response}" | grep -o '"encoded"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"encoded"[[:space:]]*:[[:space:]]*"//; s/"$//')"

  if [ -z "${encoded}" ]; then
    log "WARNING: could not parse API key; backend can still use basic auth"
    return 0
  fi

  printf '%s' "${encoded}" > "${key_file}"
  chmod 0644 "${key_file}"
  log "backend API key written to ${key_file}"
  log "set ELASTIC_API_KEY to this value to move the backend off basic auth"
}

main() {
  wait_for_elasticsearch
  set_kibana_system_password
  create_fleet_service_token
  create_backend_api_key
  log "bootstrap complete"
}

main "$@"
