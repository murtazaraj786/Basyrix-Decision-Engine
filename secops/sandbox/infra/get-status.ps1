#Requires -Version 5.1
#Requires -Modules @{ ModuleName='Az.Accounts'; ModuleVersion='2.10.0' }, @{ ModuleName='Az.Compute'; ModuleVersion='6.0.0' }, @{ ModuleName='Az.Web'; ModuleVersion='3.0.0' }

<#
.SYNOPSIS
    Quick status check for CAPE Sandbox PoC infrastructure

.DESCRIPTION
    Shows the current power state of VMs and web app, plus endpoint connectivity

.EXAMPLE
    .\get-status.ps1

.EXAMPLE
    .\get-status.ps1 -Verbose
#>

param()

$ErrorActionPreference = 'SilentlyContinue'
$VerbosePreference = 'Continue'

$capeRg = 'rg-cape-poc-weu-001'
$webRg = 'rg-cyber-sandbox-westeurope-001'

Write-Host ""
Write-Host "╔════════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║     CAPE Sandbox PoC - Infrastructure Status                   ║" -ForegroundColor Cyan
Write-Host "╚════════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""

$context = Get-AzContext
if (-not $context) {
    Write-Host "❌ Not authenticated to Azure. Run: Connect-AzAccount" -ForegroundColor Red
    exit 1
}

# CAPE Infrastructure
Write-Host "📦 CAPE Infrastructure (rg-cape-poc-weu-001)" -ForegroundColor Yellow
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Gray

try {
    $hostVm = Get-AzVM -ResourceGroupName $capeRg -Name capepoc001-cape-host -Status
    $hostPowerState = ($hostVm.Statuses | Where-Object {$_.Code -match 'PowerState'}).DisplayStatus
    $hostProvisionState = ($hostVm.Statuses | Where-Object {$_.Code -match 'ProvisioningState'}).DisplayStatus

    if ($hostPowerState -eq 'VM running') {
        Write-Host "✓ CAPE Host                    : RUNNING" -ForegroundColor Green
        Write-Host "  └─ IPs: 10.80.20.4 (API), 10.80.10.10 (resultserver)"
        Write-Host "  └─ Public IP: 20.16.112.196"
    }
    else {
        Write-Host "✗ CAPE Host                    : $hostPowerState" -ForegroundColor Red
        Write-Host "  └─ IPs: 10.80.20.4 (API), 10.80.10.10 (resultserver)"
        Write-Host "  └─ Public IP: 20.16.112.196"
    }

    $workerVm = Get-AzVM -ResourceGroupName $capeRg -Name capepoc001-cape-worker-01 -Status
    $workerPowerState = ($workerVm.Statuses | Where-Object {$_.Code -match 'PowerState'}).DisplayStatus

    if ($workerPowerState -eq 'VM running') {
        Write-Host "✓ CAPE Worker                  : RUNNING" -ForegroundColor Green
        Write-Host "  └─ IP: 10.80.10.4"
        Write-Host "  └─ Public IP: 51.137.126.186"
    }
    else {
        Write-Host "✗ CAPE Worker                  : $workerPowerState" -ForegroundColor Red
        Write-Host "  └─ IP: 10.80.10.4"
        Write-Host "  └─ Public IP: 51.137.126.186"
    }
}
catch {
    Write-Host "⚠  Could not retrieve VM status: $_" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "🌐 Connectivity Checks" -ForegroundColor Yellow
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Gray

# Test CAPE API
try {
    $response = Invoke-WebRequest -Uri 'http://10.80.20.4:8000/status' -TimeoutSec 3 -ErrorAction SilentlyContinue
    if ($response.StatusCode -eq 200) {
        Write-Host "✓ CAPE API (10.80.20.4:8000)   : RESPONDING" -ForegroundColor Green
    }
    else {
        Write-Host "✗ CAPE API (10.80.20.4:8000)   : HTTP $($response.StatusCode)" -ForegroundColor Red
    }
}
catch {
    Write-Host "✗ CAPE API (10.80.20.4:8000)   : UNREACHABLE" -ForegroundColor Red
}

# Test Worker Agent
try {
    $response = Invoke-WebRequest -Uri 'http://10.80.10.4:8000/status' -TimeoutSec 3 -ErrorAction SilentlyContinue
    if ($response.StatusCode -eq 200) {
        Write-Host "✓ CAPE Agent (10.80.10.4:8000) : RESPONDING" -ForegroundColor Green
    }
    else {
        Write-Host "✗ CAPE Agent (10.80.10.4:8000) : HTTP $($response.StatusCode)" -ForegroundColor Red
    }
}
catch {
    Write-Host "✗ CAPE Agent (10.80.10.4:8000) : UNREACHABLE" -ForegroundColor Red
}

Write-Host ""
Write-Host "🌍 Web Application (rg-cyber-sandbox-westeurope-001)" -ForegroundColor Yellow
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Gray

try {
    $webapp = Get-AzWebApp -ResourceGroupName $webRg -Name soc-westeurope-001-soc-web
    if ($webapp.State -eq 'Running') {
        Write-Host "✓ Webapp                       : RUNNING" -ForegroundColor Green
        Write-Host "  └─ URL: https://$($webapp.DefaultHostName)"
    }
    else {
        Write-Host "⊘ Webapp                       : $($webapp.State)" -ForegroundColor Yellow
        Write-Host "  └─ URL: https://$($webapp.DefaultHostName)"
    }
}
catch {
    Write-Host "✗ Webapp                       : UNKNOWN" -ForegroundColor Red
}

Write-Host ""
Write-Host "📋 Summary" -ForegroundColor Yellow
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Gray

$allRunning = $hostPowerState -eq 'VM running' -and $workerPowerState -eq 'VM running'

if ($allRunning) {
    Write-Host "🟢 Infrastructure ready for use" -ForegroundColor Green
    Write-Host ""
    Write-Host "Next steps:" -ForegroundColor Cyan
    Write-Host "  1. Access webapp: https://soc-westeurope-001-soc-web.azurewebsites.net"
    Write-Host "  2. Submit URL: Use the webapp to submit a URL for analysis"
    Write-Host "  3. Monitor: Check the CAPE web interface for task results"
}
else {
    Write-Host "🔴 Infrastructure offline" -ForegroundColor Red
    Write-Host ""
    Write-Host "To start infrastructure:" -ForegroundColor Cyan
    Write-Host "  .\infra\startup-helper.ps1"
}

Write-Host ""
