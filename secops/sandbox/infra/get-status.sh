#!/bin/bash

# CAPE Sandbox PoC - Infrastructure Status Check (Azure CLI version)

CAPE_RG="rg-cape-poc-weu-001"
WEB_RG="rg-cyber-sandbox-westeurope-001"
CAPE_HOST_NAME="capepoc001-cape-host"
CAPE_WORKER_NAME="capepoc001-cape-worker-01"
WEBAPP_NAME="soc-westeurope-001-soc-web"

CAPE_API_IP="10.80.20.4"
CAPE_API_PORT="8000"
WORKER_AGENT_IP="10.80.10.4"
WORKER_AGENT_PORT="8000"

echo ""
echo "╔════════════════════════════════════════════════════════════════╗"
echo "║     CAPE Sandbox PoC - Infrastructure Status                   ║"
echo "╚════════════════════════════════════════════════════════════════╝"
echo ""

# Check Azure CLI authentication
if ! az account show &>/dev/null; then
    echo "❌ Not authenticated to Azure. Run: az login"
    exit 1
fi

# CAPE Infrastructure
echo "📦 CAPE Infrastructure ($CAPE_RG)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Check CAPE Host
HOST_STATE=$(az vm get-instance-view --resource-group "$CAPE_RG" --name "$CAPE_HOST_NAME" --query "instanceView.statuses[?contains(code, 'PowerState')].displayStatus" -o tsv 2>/dev/null)

if [ -z "$HOST_STATE" ]; then
    echo "✗ CAPE Host                    : NOT FOUND"
elif [ "$HOST_STATE" = "VM running" ]; then
    echo "✓ CAPE Host                    : RUNNING"
    echo "  └─ IPs: 10.80.20.4 (API), 10.80.10.10 (resultserver)"
    echo "  └─ Public IP: 20.16.112.196"
else
    echo "✗ CAPE Host                    : $HOST_STATE"
    echo "  └─ IPs: 10.80.20.4 (API), 10.80.10.10 (resultserver)"
    echo "  └─ Public IP: 20.16.112.196"
fi

# Check CAPE Worker
WORKER_STATE=$(az vm get-instance-view --resource-group "$CAPE_RG" --name "$CAPE_WORKER_NAME" --query "instanceView.statuses[?contains(code, 'PowerState')].displayStatus" -o tsv 2>/dev/null)

if [ -z "$WORKER_STATE" ]; then
    echo "✗ CAPE Worker                  : NOT FOUND"
elif [ "$WORKER_STATE" = "VM running" ]; then
    echo "✓ CAPE Worker                  : RUNNING"
    echo "  └─ IP: 10.80.10.4"
    echo "  └─ Public IP: 51.137.126.186"
else
    echo "✗ CAPE Worker                  : $WORKER_STATE"
    echo "  └─ IP: 10.80.10.4"
    echo "  └─ Public IP: 51.137.126.186"
fi

echo ""
echo "🌐 Connectivity Checks"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Test CAPE API
if curl -s --connect-timeout 3 "http://$CAPE_API_IP:$CAPE_API_PORT/status" > /dev/null 2>&1; then
    echo "✓ CAPE API ($CAPE_API_IP:$CAPE_API_PORT)   : RESPONDING"
else
    echo "✗ CAPE API ($CAPE_API_IP:$CAPE_API_PORT)   : UNREACHABLE"
fi

# Test Worker Agent
if curl -s --connect-timeout 3 "http://$WORKER_AGENT_IP:$WORKER_AGENT_PORT/status" > /dev/null 2>&1; then
    echo "✓ CAPE Agent ($WORKER_AGENT_IP:$WORKER_AGENT_PORT) : RESPONDING"
else
    echo "✗ CAPE Agent ($WORKER_AGENT_IP:$WORKER_AGENT_PORT) : UNREACHABLE"
fi

echo ""
echo "🌍 Web Application ($WEB_RG)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

WEB_STATE=$(az webapp show --resource-group "$WEB_RG" --name "$WEBAPP_NAME" --query "state" -o tsv 2>/dev/null)
WEB_URL=$(az webapp show --resource-group "$WEB_RG" --name "$WEBAPP_NAME" --query "defaultHostName" -o tsv 2>/dev/null)

if [ -z "$WEB_STATE" ]; then
    echo "✗ Webapp                       : NOT FOUND"
elif [ "$WEB_STATE" = "Running" ]; then
    echo "✓ Webapp                       : RUNNING"
    echo "  └─ URL: https://$WEB_URL"
else
    echo "⊘ Webapp                       : $WEB_STATE"
    echo "  └─ URL: https://$WEB_URL"
fi

echo ""
echo "📋 Summary"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if [ "$HOST_STATE" = "VM running" ] && [ "$WORKER_STATE" = "VM running" ]; then
    echo "🟢 Infrastructure ready for use"
    echo ""
    echo "Next steps:"
    echo "  1. Access webapp: https://$WEB_URL"
    echo "  2. Submit URL: Use the webapp to submit a URL for analysis"
    echo "  3. Monitor: Check the CAPE web interface for task results"
else
    echo "🔴 Infrastructure offline"
    echo ""
    echo "To start infrastructure:"
    echo "  ./infra/startup-helper.ps1"
fi

echo ""
