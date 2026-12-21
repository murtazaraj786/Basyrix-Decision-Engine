#!/usr/bin/env bash
# Seed in-process configuration controls for the GCP, Azure, and OCI Floci service containers.
set -euo pipefail
: "${FLOCI_URL:?Set FLOCI_URL to the selected emulator endpoint}"
provider="${1:?Use gcp, azure, or oci}"
json() { curl -fsS -o /dev/null -X "$1" -H 'content-type: application/json' -d "$3" "$FLOCI_URL$2"; }

case "$provider" in
  gcp)
    json POST '/storage/v1/b?project=floci-local' '{"name":"basyrix-gcp-public","iamConfiguration":{"uniformBucketLevelAccess":{"enabled":false}}}'
    json PUT '/storage/v1/b/basyrix-gcp-public/iam' '{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}'
    json POST '/storage/v1/b?project=floci-local' '{"name":"basyrix-gcp-clean","iamConfiguration":{"uniformBucketLevelAccess":{"enabled":true}}}'
    json POST '/compute/v1/projects/floci-local/global/networks' '{"name":"basyrix-network","autoCreateSubnetworks":false}'
    json POST '/compute/v1/projects/floci-local/global/firewalls' '{"name":"basyrix-open-ssh","network":"global/networks/basyrix-network","direction":"INGRESS","sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}'
    json POST '/v1/projects/floci-local/locations/us-central1/keyRings?keyRingId=basyrix-ring' '{}'
    json POST '/v1/projects/floci-local/locations/us-central1/keyRings/basyrix-ring/cryptoKeys?cryptoKeyId=basyrix-key' '{"purpose":"ENCRYPT_DECRYPT"}'
    json POST '/v1/projects/floci-local:setIamPolicy' '{"policy":{"bindings":[{"role":"roles/owner","members":["user:admin@example.test"]}]}}'
    ;;
  azure)
    sub=00000000-0000-0000-0000-000000000001
    root="/subscriptions/$sub/resourceGroups/basyrix-lab"
    json PUT "/subscriptions/$sub/resourcegroups/basyrix-lab?api-version=2021-04-01" '{"location":"eastus"}'
    json PUT "$root/providers/Microsoft.Network/networkSecurityGroups/basyrix-open?api-version=2023-09-01" '{"location":"eastus","properties":{"securityRules":[{"name":"ssh-open","properties":{"priority":100,"direction":"Inbound","access":"Allow","protocol":"Tcp","sourcePortRange":"*","destinationPortRange":"22","sourceAddressPrefix":"*","destinationAddressPrefix":"*"}}]}}'
    json PUT "$root/providers/Microsoft.Network/networkSecurityGroups/basyrix-clean?api-version=2023-09-01" '{"location":"eastus","properties":{"securityRules":[]}}'
    json PUT "$root/providers/Microsoft.KeyVault/vaults/basyrix-vault?api-version=2023-07-01" '{"location":"eastus","properties":{"tenantId":"00000000-0000-0000-0000-000000000001","sku":{"family":"A","name":"standard"},"accessPolicies":[],"enableSoftDelete":false,"enablePurgeProtection":false}}'
    json PUT "$root/providers/Microsoft.Sql/servers/basyrix-sql?api-version=2021-11-01" '{"location":"eastus","properties":{"administratorLogin":"sa","administratorLoginPassword":"TestPassword123!"}}'
    json PUT "$root/providers/Microsoft.Sql/servers/basyrix-sql/firewallRules/open?api-version=2021-11-01" '{"properties":{"startIpAddress":"0.0.0.0","endIpAddress":"255.255.255.255"}}'
    json PUT "$root/providers/Microsoft.DBforPostgreSQL/flexibleServers/basyrix-pg?api-version=2025-08-01" '{"location":"eastus","sku":{"name":"Standard_B1ms","tier":"Burstable"},"properties":{"administratorLogin":"pgadmin","administratorLoginPassword":"TestPassword123!","version":"16","storage":{"storageSizeGB":32}}}'
    json PUT "$root/providers/Microsoft.DBforPostgreSQL/flexibleServers/basyrix-pg/firewallRules/open?api-version=2025-08-01" '{"properties":{"startIpAddress":"0.0.0.0","endIpAddress":"255.255.255.255"}}'
    json PUT "$root/providers/Microsoft.DBforMySQL/flexibleServers/basyrix-mysql?api-version=2023-06-30" '{"location":"eastus","sku":{"name":"Standard_B1ms","tier":"Burstable"},"properties":{"administratorLogin":"mysqladmin","administratorLoginPassword":"TestPassword123!","version":"8.0"}}'
    json PUT "$root/providers/Microsoft.DBforMySQL/flexibleServers/basyrix-mysql/firewallRules/open?api-version=2023-06-30" '{"properties":{"startIpAddress":"0.0.0.0","endIpAddress":"255.255.255.255"}}'
    storage="$root/providers/Microsoft.Storage/storageAccounts/basyrixstore"
    json PUT "$storage?api-version=2023-01-01" '{"location":"eastus","kind":"StorageV2","sku":{"name":"Standard_LRS"},"properties":{"allowBlobPublicAccess":true,"supportsHttpsTrafficOnly":false}}'
    json PUT "$storage/blobServices/default/containers/basyrix-blob-public?api-version=2023-01-01" '{"properties":{"publicAccess":"Blob"}}'
    json PUT "$storage/blobServices/default/containers/basyrix-blob-private?api-version=2023-01-01" '{"properties":{"publicAccess":"None"}}'
    ;;
  oci)
    tenancy=ocid1.tenancy.oc1..flocilocaltenancy0000000000000000000000000000000000000000
    json POST '/n/floci-local/b' "{\"compartmentId\":\"$tenancy\",\"name\":\"basyrix-public\",\"publicAccessType\":\"ObjectRead\"}"
    json POST '/n/floci-local/b' "{\"compartmentId\":\"$tenancy\",\"name\":\"basyrix-private\",\"publicAccessType\":\"NoPublicAccess\"}"
    json POST '/20160918/policies' "{\"compartmentId\":\"$tenancy\",\"name\":\"basyrix-broad\",\"description\":\"Training policy\",\"statements\":[\"Allow group Developers to manage all-resources in tenancy\"]}"
    ;;
  *) echo 'Use gcp, azure, or oci' >&2; exit 2 ;;
esac
