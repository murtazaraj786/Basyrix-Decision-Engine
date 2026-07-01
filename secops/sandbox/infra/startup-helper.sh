#!/bin/bash
# CAPE Sandbox PoC - Startup Orchestrator (Azure CLI)
#
# Startup order:
#   1. CAPE host VM  → wait for boot
#   2. CAPE API on host → poll :8000
#   3. CAPE worker VM → wait for boot
#   4. CAPE agent on worker → poll :8000
#   5. Web App (App Service) → start + verify
#   6. Health checks

set -euo pipefail

CAPE_RG="rg-cape-poc-weu-001"
WEB_RG="rg-cyber-sandbox-westeurope-001"
CAPE_HOST_NAME="capepoc001-cape-host"
CAPE_WORKER_NAME="capepoc001-cape-worker-01"
WEBAPP_NAME="soc-westeurope-001-soc-web"

CAPE_API_URL="http://10.80.20.4:8000"
WORKER_AGENT_URL="http://10.80.10.4:8000"

SKIP_WEBAPP="${SKIP_WEBAPP:-false}"
SKIP_HEALTH="${SKIP_HEALTH:-false}"

START_TIME=$(date +%s)

# ── helpers ────────────────────────────────────────────────────────────────────

step=0
total_steps=7

log()     { echo "[*] [$(date +%H:%M:%S)] $*"; }
success() { echo "[+] [$(date +%H:%M:%S)] $*"; }
warn()    { echo "[!] [$(date +%H:%M:%S)] $*"; }
error()   { echo "[-] [$(date +%H:%M:%S)] $*" >&2; }

header() {
  step=$((step+1))
  echo ""
  echo "── Step $step/$total_steps : $* ──────────────────────────────────────────"
  echo ""
}

script_elapsed() {
  local now=$(date +%s)
  local secs=$(( now - START_TIME ))
  echo "$((secs/60))m $((secs%60))s"
}

vm_state() {
  az vm get-instance-view \
    --resource-group "$1" \
    --name "$2" \
    --query "instanceView.statuses[?contains(code,'PowerState')].displayStatus" \
    -o tsv 2>/dev/null
}

wait_vm_running() {
  local rg=$1 name=$2 timeout=${3:-300}
  local interval=10 waited=0 state

  while true; do
    state=$(vm_state "$rg" "$name")
    if [ "$state" = "VM running" ]; then
      success "$name is running"
      return 0
    fi
    log "  $name: $state (elapsed: $(script_elapsed))"
    sleep $interval
    waited=$((waited+interval))
    if [ $waited -ge $timeout ]; then
      error "$name did not reach 'VM running' within ${timeout}s"
      return 1
    fi
  done
}

# Note: private IPs (10.80.x.x) are only reachable from within the Azure VNet.
# These checks work when run from the CAPE host itself; from local they time out.
poll_http() {
  local url=$1 label=$2 timeout=${3:-180}
  local curl_timeout=3 interval=5 waited=0

  while true; do
    if curl -sf --connect-timeout $curl_timeout "$url" > /dev/null 2>&1; then
      success "$label is responding"
      return 0
    fi
    log "  Waiting for $label... (elapsed: $(script_elapsed))"
    sleep $interval
    waited=$((waited + interval + curl_timeout))
    if [ $waited -ge $timeout ]; then
      warn "$label did not respond within ${timeout}s - continuing anyway"
      return 0
    fi
  done
}

# ── Step 0: Validate Azure context ─────────────────────────────────────────────

header "Validating Azure context"

if ! az account show &>/dev/null; then
  error "Not authenticated to Azure. Run: az login"
  exit 1
fi

ACCOUNT=$(az account show --query "user.name" -o tsv)
SUB_NAME=$(az account show --query "name" -o tsv)
success "Authenticated as: $ACCOUNT"
success "Subscription: $SUB_NAME"
log "CAPE RG: $CAPE_RG"
if [ "$SKIP_WEBAPP" != "true" ]; then
  log "Webapp RG: $WEB_RG"
fi

# ── Step 1: Start CAPE host VM ─────────────────────────────────────────────────

header "Starting CAPE host VM ($CAPE_HOST_NAME)"

HOST_STATE=$(vm_state "$CAPE_RG" "$CAPE_HOST_NAME")
log "Current state: $HOST_STATE"

if [ "$HOST_STATE" = "VM running" ]; then
  success "CAPE host is already running"
else
  log "Starting CAPE host VM..."
  az vm start --resource-group "$CAPE_RG" --name "$CAPE_HOST_NAME" --no-wait
  success "Start command sent"
  wait_vm_running "$CAPE_RG" "$CAPE_HOST_NAME" 300
fi

# ── Step 2: Wait for CAPE services ────────────────────────────────────────────

header "Waiting for CAPE services on host"

log "CAPE API endpoint: $CAPE_API_URL"
log "Polling /status for up to 3 minutes..."
poll_http "$CAPE_API_URL/status" "CAPE API" 180

# ── Step 3: Start CAPE worker VM ──────────────────────────────────────────────

header "Starting CAPE worker VM ($CAPE_WORKER_NAME)"

WORKER_STATE=$(vm_state "$CAPE_RG" "$CAPE_WORKER_NAME")
log "Current state: $WORKER_STATE"

if [ "$WORKER_STATE" = "VM running" ]; then
  success "CAPE worker is already running"
else
  log "Starting CAPE worker VM..."
  az vm start --resource-group "$CAPE_RG" --name "$CAPE_WORKER_NAME" --no-wait
  success "Start command sent"
  wait_vm_running "$CAPE_RG" "$CAPE_WORKER_NAME" 300
fi

# ── Step 4: Wait for CAPE agent on worker ─────────────────────────────────────

header "Waiting for CAPE agent on worker"

log "Worker agent endpoint: $WORKER_AGENT_URL"
log "Polling /status for up to 3 minutes..."
poll_http "$WORKER_AGENT_URL/status" "CAPE agent" 180

# ── Step 5: Start web app ─────────────────────────────────────────────────────

if [ "$SKIP_WEBAPP" != "true" ]; then
  header "Starting web app ($WEBAPP_NAME)"

  WEB_STATE=$(az webapp show --resource-group "$WEB_RG" --name "$WEBAPP_NAME" --query "state" -o tsv 2>/dev/null)
  WEB_URL=$(az webapp show --resource-group "$WEB_RG" --name "$WEBAPP_NAME" --query "defaultHostName" -o tsv 2>/dev/null)

  log "Current state: $WEB_STATE"
  log "URL: https://$WEB_URL"

  if [ "$WEB_STATE" = "Running" ]; then
    success "Web app is already running"
  else
    log "Starting web app..."
    az webapp start --resource-group "$WEB_RG" --name "$WEBAPP_NAME"
    sleep 5
    WEB_STATE=$(az webapp show --resource-group "$WEB_RG" --name "$WEBAPP_NAME" --query "state" -o tsv 2>/dev/null)
    if [ "$WEB_STATE" = "Running" ]; then
      success "Web app is running"
    else
      warn "Web app state: $WEB_STATE (may still be starting)"
    fi
  fi
else
  total_steps=$((total_steps-1))
fi

# ── Step 6: Health checks ─────────────────────────────────────────────────────

if [ "$SKIP_HEALTH" != "true" ]; then
  header "Health checks"

  all_healthy=true

  log "Checking CAPE API..."
  if curl -sf --connect-timeout 5 "$CAPE_API_URL/status" > /dev/null 2>&1; then
    success "  CAPE API: Healthy"
  else
    error "  CAPE API: Unreachable"
    all_healthy=false
  fi

  log "Checking CAPE agent..."
  if curl -sf --connect-timeout 5 "$WORKER_AGENT_URL/status" > /dev/null 2>&1; then
    success "  CAPE agent: Healthy"
  else
    warn "  CAPE agent: Unreachable (agent may still be booting)"
  fi

  if [ "$SKIP_WEBAPP" != "true" ]; then
    log "Checking web app..."
    FINAL_WEB_STATE=$(az webapp show --resource-group "$WEB_RG" --name "$WEBAPP_NAME" --query "state" -o tsv 2>/dev/null)
    if [ "$FINAL_WEB_STATE" = "Running" ]; then
      success "  Web app: Running"
    else
      warn "  Web app: $FINAL_WEB_STATE"
    fi
  fi

  echo ""
  if [ "$all_healthy" = "true" ]; then
    success "All health checks passed"
  else
    warn "Some checks failed - check the output above"
  fi
fi

# ── Summary ───────────────────────────────────────────────────────────────────

header "Startup complete"

echo ""
echo "┌─────────────────────────────────────────────────────────────┐"
echo "│ Component             │ Status                              │"
echo "├─────────────────────────────────────────────────────────────┤"
echo "│ CAPE Host VM          │ 10.80.20.4 (API) / 10.80.10.10      │"
echo "│ CAPE Worker VM        │ 10.80.10.4 / agent :8000            │"
if [ "$SKIP_WEBAPP" != "true" ]; then
  echo "│ Web App               │ https://$WEB_URL │"
fi
echo "└─────────────────────────────────────────────────────────────┘"
echo ""
success "Infrastructure startup completed in $(script_elapsed)"
echo ""
echo "Next steps:"
if [ "$SKIP_WEBAPP" != "true" ]; then
  echo "  1. Access webapp: https://$WEB_URL"
fi
echo "  2. SSH to CAPE host: ssh -i infra/cape/ssh/sshcapeadminpair.pem capeadmin@20.16.112.196"
echo "  3. Submit a URL through the webapp to verify end-to-end"
echo ""
