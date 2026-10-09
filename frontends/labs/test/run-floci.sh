#!/usr/bin/env bash
# Run the training contract on fresh, disposable emulators with random local ports.
set -euo pipefail
cd "$(dirname "$0")/.."
lab_test_names=()
cleanup() { for lab_test_name in "${lab_test_names[@]}"; do docker rm -f "$lab_test_name" >/dev/null 2>&1 || true; done; }
trap cleanup EXIT

for lab_provider in aws gcp azure oci; do
  case "$lab_provider" in
    aws) lab_image=floci/floci:latest; lab_port=4566 ;;
    gcp) lab_image=floci/floci-gcp:latest; lab_port=4588 ;;
    azure) lab_image=floci/floci-az:latest; lab_port=4577 ;;
    oci) lab_image=floci/floci-oci:latest; lab_port=4599 ;;
  esac
  lab_test_name="basyrix-labs-test-$$-$lab_provider"
  lab_test_names+=("$lab_test_name")
  docker run --rm -d --name "$lab_test_name" -p "127.0.0.1::$lab_port" \
    -e FLOCI_SERVICES_EC2_MOCK=true -e FLOCI_SERVICES_EC2_VPC_NETWORKS_ENABLED=false \
    -e FLOCI_SERVICES_EC2_PUBLISH_SECURITY_GROUP_PORTS=false -e FLOCI_SERVICES_EC2_VOLUME_BLOCK_DEVICES=false \
    -e FLOCI_SERVICES_EC2_RECONCILE_CONTAINERS_ON_STARTUP=false \
    -e FLOCI_GCP_SERVICES_CLOUDRUN_MOCK=true -e FLOCI_GCP_SERVICES_CLOUDSQL_MOCK=true \
    -e FLOCI_GCP_SERVICES_GKE_MOCK=true -e FLOCI_GCP_SERVICES_KAFKA_MOCK=true \
    -e FLOCI_AZ_SERVICES_POSTGRES_MOCKED=true -e FLOCI_AZ_SERVICES_MYSQL_MOCKED=true \
    -e FLOCI_OCI_SERVICES_FUNCTIONS_MOCK=true -e FLOCI_OCI_SERVICES_OKE_MOCK=true \
    "$lab_image" >/dev/null
  lab_endpoint="http://$(docker port "$lab_test_name" "$lab_port/tcp")"
  export "FLOCI_LAB_${lab_provider^^}_URL=$lab_endpoint"
  lab_is_ready=false
  for lab_attempt in $(seq 1 60); do
    if curl --max-time 1 --silent --output /dev/null "$lab_endpoint/health"; then lab_is_ready=true; break; fi
    sleep 1
  done
  if [ "$lab_is_ready" != true ]; then docker logs --tail 40 "$lab_test_name"; exit 1; fi
  printf '%s emulator ready\n' "$lab_provider"
done
FLOCI_LABS=1 npx vitest run test/engine.integration.test.ts
