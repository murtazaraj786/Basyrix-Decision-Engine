#!/usr/bin/env bash
# Test the exact production wrapper images, including native SDK-backed consoles.
set -euo pipefail
cd "$(dirname "$0")/.."
console_test_names=()
cleanup() { for console_name in "${console_test_names[@]}"; do docker rm -f "$console_name" >/dev/null 2>&1 || true; done; }
trap cleanup EXIT
for provider in aws gcp azure oci; do
  case "$provider" in aws) port=4566;; gcp) port=4588;; azure) port=4577;; oci) port=4599;; esac
  docker build -q -f "container/$provider.Dockerfile" -t "basyrix-console-test-$provider" container >/dev/null
  console_name="basyrix-console-test-$$-$provider"; console_test_names+=("$console_name")
  docker run --rm -d --name "$console_name" -p "127.0.0.1::$port" -p '127.0.0.1::4500' \
    -e PORT=4500 -e AWS_ACCESS_KEY_ID=lab -e AWS_SECRET_ACCESS_KEY=lab \
    -e FLOCI_ENDPOINT=http://localhost:4566 -e FLOCI_AZURE_ENDPOINT=http://localhost:4577 \
    -e FLOCI_AZURE_SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000001 -e FLOCI_AZURE_RESOURCE_GROUP=basyrix-lab \
    -e FLOCI_GCP_ENDPOINT=http://localhost:4588 -e FLOCI_OCI_ENDPOINT=http://localhost:4599 \
    -e FLOCI_SERVICES_EC2_MOCK=true -e FLOCI_SERVICES_EC2_VPC_NETWORKS_ENABLED=false \
    -e FLOCI_SERVICES_EC2_PUBLISH_SECURITY_GROUP_PORTS=false -e FLOCI_SERVICES_EC2_VOLUME_BLOCK_DEVICES=false \
    -e FLOCI_SERVICES_EC2_RECONCILE_CONTAINERS_ON_STARTUP=false \
    -e FLOCI_GCP_SERVICES_CLOUDRUN_MOCK=true -e FLOCI_GCP_SERVICES_CLOUDSQL_MOCK=true \
    -e FLOCI_GCP_SERVICES_GKE_MOCK=true -e FLOCI_GCP_SERVICES_KAFKA_MOCK=true \
    -e FLOCI_AZ_SERVICES_POSTGRES_MOCKED=true -e FLOCI_AZ_SERVICES_MYSQL_MOCKED=true \
    -e FLOCI_OCI_SERVICES_FUNCTIONS_MOCK=true -e FLOCI_OCI_SERVICES_OKE_MOCK=true \
    "basyrix-console-test-$provider" >/dev/null
  endpoint="http://$(docker port "$console_name" "$port/tcp")"
  console_endpoint="http://$(docker port "$console_name" 4500/tcp)"
  export "FLOCI_LAB_${provider^^}_URL=$endpoint" "FLOCI_CONSOLE_${provider^^}_URL=$console_endpoint"
  ready=false
  for attempt in $(seq 1 60); do
    if curl --silent --fail --max-time 1 --output /dev/null "$endpoint/health" && curl --silent --fail --max-time 1 --output /dev/null "$console_endpoint/api/clouds"; then ready=true; break; fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$console_name" 2>/dev/null || true)" != true ]; then break; fi
    sleep 1
  done
  if [ "$ready" != true ]; then
    echo "$provider wrapper did not become healthy ($endpoint, $console_endpoint)" >&2
    docker logs "$console_name" >&2 || true
    exit 1
  fi
done
FLOCI_LABS=1 FLOCI_CONSOLES=1 npx vitest run test/engine.integration.test.ts

(cd ../../app && npx playwright test test/labs-console.spec.ts)
