#!/usr/bin/env bash
# restore-worker-snapshot.sh
#
# Restores the CAPE Windows worker VM (capepoc001-cape-worker-01) to a clean
# state by swapping its OS disk with a new managed disk created from a
# known-good snapshot.
#
# Prerequisites (run once from a machine with Owner/Contributor on the RG):
#   1. Assign system-assigned managed identity to the CAPE host VM:
#        az vm identity assign -g RG-CAPE-POC-WEU-001 -n capepoc001-cape-host
#   2. Grant the managed identity VM Contributor + Disk Snapshot Contributor:
#        PRINCIPAL=$(az vm show -g RG-CAPE-POC-WEU-001 -n capepoc001-cape-host --query identity.principalId -o tsv)
#        SCOPE=/subscriptions/012b9202-c654-4a3d-9a2b-98d2b1bd64cd/resourceGroups/RG-CAPE-POC-WEU-001
#        az role assignment create --assignee $PRINCIPAL --role "Virtual Machine Contributor" --scope $SCOPE
#        az role assignment create --assignee $PRINCIPAL --role "Disk Snapshot Contributor" --scope $SCOPE
#   3. Install Azure CLI on the CAPE host and verify managed identity login:
#        curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash
#        az login --identity
#        az account show
#
# Usage (called by CAPE physical.py stop(); no arguments needed):
#   /opt/CAPEv2/restore-worker-snapshot.sh
#
# Exit codes:
#   0  Clean snapshot successfully restored; agent is back online.
#   1  Restore failed (see stderr / CAPE logs for details).

set -euo pipefail

RG="RG-CAPE-POC-WEU-001"
WORKER_VM="capepoc001-cape-worker-01"
WORKER_IP="10.80.10.4"
WORKER_AGENT_PORT="8000"
SNAPSHOT_ID="/subscriptions/012b9202-c654-4a3d-9a2b-98d2b1bd64cd/resourceGroups/RG-CAPE-POC-WEU-001/providers/Microsoft.Compute/snapshots/capepoc001-cape-worker-01-clean-20260630-1223"
DISK_SKU="StandardSSD_LRS"
LOCATION="westeurope"
AGENT_POLL_TIMEOUT=180  # seconds to wait for agent after VM start
LOG_PREFIX="[restore-worker-snapshot]"

log()  { echo "$(date -u +%H:%M:%SZ) $LOG_PREFIX $*" >&2; }
die()  { log "ERROR: $*"; exit 1; }

# 1. Verify az CLI and managed identity login.
az account show --query id -o tsv >/dev/null 2>&1 || {
    log "az not logged in; attempting managed identity login..."
    az login --identity --output none || die "Managed identity login failed. Has the identity been assigned and given roles?"
}

# 2. Deallocate the worker VM.
log "Deallocating $WORKER_VM..."
az vm deallocate --resource-group "$RG" --name "$WORKER_VM" --output none
log "$WORKER_VM deallocated."

# 3. Create a new managed disk from the clean snapshot.
# Use a timestamp in the name so stale disks are identifiable and can be GC'd.
DISK_NAME="worker-restore-$(date -u +%Y%m%d%H%M%S)"
log "Creating restore disk $DISK_NAME from snapshot..."
DISK_ID=$(az disk create \
    --resource-group "$RG" \
    --name "$DISK_NAME" \
    --source "$SNAPSHOT_ID" \
    --sku "$DISK_SKU" \
    --location "$LOCATION" \
    --query "id" -o tsv)
log "Disk created: $DISK_ID"

# 4. Swap the worker VM OS disk.
# Use az rest PATCH instead of 'az vm update --os-disk' because the latter
# triggers an internal "zone movement" check that fails even when no zones
# are configured (subscription-level restriction in westeurope).
log "Swapping OS disk on $WORKER_VM..."
SWAP_BODY_FILE=$(mktemp /tmp/disk-swap-XXXXXX.json)
printf '{"properties":{"storageProfile":{"osDisk":{"managedDisk":{"id":"%s"}}}}}' "$DISK_ID" > "$SWAP_BODY_FILE"
az rest \
    --method PATCH \
    --url "https://management.azure.com/subscriptions/012b9202-c654-4a3d-9a2b-98d2b1bd64cd/resourceGroups/${RG}/providers/Microsoft.Compute/virtualMachines/${WORKER_VM}?api-version=2024-07-01" \
    --body "@${SWAP_BODY_FILE}" \
    --output none
rm -f "$SWAP_BODY_FILE"
log "OS disk swapped to $DISK_NAME."

# 5. Delete old restore disks; keep the canonical snapshot and prune restore disks.
# Delete any worker-restore-* disks that are NOT the one we just created.
log "Cleaning up old restore disks..."
OLD_DISKS=$(az disk list --resource-group "$RG" \
    --query "[?starts_with(name,'worker-restore-') && name!='$DISK_NAME'].name" -o tsv 2>/dev/null || true)
for d in $OLD_DISKS; do
    log "Deleting old restore disk: $d"
    az disk delete --resource-group "$RG" --name "$d" --yes --output none 2>/dev/null || log "Warning: could not delete $d"
done

# 6. Start the worker VM.
log "Starting $WORKER_VM..."
az vm start --resource-group "$RG" --name "$WORKER_VM" --output none
log "$WORKER_VM started."

# 7. Poll the CAPE agent until it responds.
log "Waiting for CAPE agent on http://$WORKER_IP:$WORKER_AGENT_PORT/status (timeout ${AGENT_POLL_TIMEOUT}s)..."
DEADLINE=$(( $(date +%s) + AGENT_POLL_TIMEOUT ))
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    STATUS=$(curl -s --max-time 5 "http://$WORKER_IP:$WORKER_AGENT_PORT/status" 2>/dev/null || true)
    if echo "$STATUS" | grep -q '"status"'; then
        log "Agent online: $STATUS"
        log "Restore complete. Worker is clean and ready."
        exit 0
    fi
    sleep 5
done

die "Agent on $WORKER_IP:$WORKER_AGENT_PORT did not respond within ${AGENT_POLL_TIMEOUT}s after restore."
