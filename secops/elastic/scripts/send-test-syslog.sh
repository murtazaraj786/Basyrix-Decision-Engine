#!/usr/bin/env bash
# Replay the sample firewall logs into the OpenTelemetry syslog gateway.
#
# Usage:
#   ./scripts/send-test-syslog.sh            # send both vendors to localhost
#   ./scripts/send-test-syslog.sh panos      # send Palo Alto samples only
#   ./scripts/send-test-syslog.sh fortigate 10.0.0.5
#
# Verify afterwards:
#   curl -u elastic:$ELASTIC_PASSWORD "http://localhost:9200/logs-syslog.*/_search?size=5&pretty"

set -euo pipefail

VENDOR="${1:-all}"
TARGET_HOST="${2:-127.0.0.1}"
PANOS_PORT="${SYSLOG_PANOS_PORT:-5514}"
FORTIGATE_PORT="${SYSLOG_FORTIGATE_PORT:-5515}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SAMPLES_DIR="${REPO_ROOT}/infrastructure/otel/samples"

if ! command -v nc >/dev/null 2>&1; then
  echo "netcat (nc) is required to send test syslog messages" >&2
  exit 1
fi

send_file() {
  local file="$1"
  local port="$2"
  local tag="$3"
  local count=0

  if [ ! -f "${file}" ]; then
    echo "sample file not found: ${file}" >&2
    return 1
  fi

  while IFS= read -r line; do
    [ -z "${line}" ] && continue
    # Wrap the vendor payload in an RFC3164 header, which is what a firewall
    # actually puts on the wire.
    local priority="<14>"
    local timestamp
    timestamp="$(date '+%b %e %H:%M:%S')"
    printf '%s%s %s %s: %s\n' "${priority}" "${timestamp}" "$(hostname)" "${tag}" "${line}" \
      | nc -u -w1 "${TARGET_HOST}" "${port}"
    count=$((count + 1))
  done < "${file}"

  echo "sent ${count} ${tag} lines to ${TARGET_HOST}:${port}/udp"
}

case "${VENDOR}" in
  panos)
    send_file "${SAMPLES_DIR}/panos-traffic.log" "${PANOS_PORT}" "panos"
    ;;
  fortigate)
    send_file "${SAMPLES_DIR}/fortigate.log" "${FORTIGATE_PORT}" "fortigate"
    ;;
  all)
    send_file "${SAMPLES_DIR}/panos-traffic.log" "${PANOS_PORT}" "panos"
    send_file "${SAMPLES_DIR}/fortigate.log" "${FORTIGATE_PORT}" "fortigate"
    ;;
  *)
    echo "unknown vendor '${VENDOR}'. Use: panos | fortigate | all" >&2
    exit 1
    ;;
esac

echo "Give the collector ~10s to batch, then check Elastic:"
echo "  curl -u elastic:\$ELASTIC_PASSWORD 'http://localhost:9200/logs-syslog.*/_search?size=5&pretty'"
