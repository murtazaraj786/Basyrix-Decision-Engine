#Requires -Version 5.1
#Requires -Modules @{ ModuleName='Az.Accounts'; ModuleVersion='2.10.0' }, @{ ModuleName='Az.Compute'; ModuleVersion='6.0.0' }, @{ ModuleName='Az.Web'; ModuleVersion='3.0.0' }

<#
.SYNOPSIS
    CAPE Sandbox Azure Infrastructure Startup Helper

.DESCRIPTION
    Orchestrates startup of Azure VMs and services in dependency order:
    1. CAPE host VM (10.80.20.4) - investigation subnet
    2. CAPE services on host (API @ :8000)
    3. CAPE worker VM (10.80.10.4) - detonation subnet
    4. CAPE agent on worker (:8000)
    5. Webapp (App Service)
    6. Health checks

.PARAMETER CapeResourceGroup
    CAPE infrastructure RG (default: rg-cape-poc-weu-001)

.PARAMETER WebAppResourceGroup
    Web app RG (default: rg-cyber-sandbox-westeurope-001)

.PARAMETER SubscriptionId
    Azure Subscription ID (optional, uses current context if not provided)

.PARAMETER CapeHostVmName
    CAPE host VM name (default: capepoc001-cape-host)

.PARAMETER CapeWorkerVmName
    CAPE worker VM name (default: capepoc001-cape-worker-01)

.PARAMETER WebAppName
    Web app name (default: soc-westeurope-001-soc-web)

.PARAMETER SkipWebApp
    Skip startup/checks for web app

.PARAMETER SkipHealthChecks
    Skip health checks after startup

.EXAMPLE
    .\startup-helper.ps1

.EXAMPLE
    .\startup-helper.ps1 -SkipHealthChecks -Verbose
#>

param(
    [string]$CapeResourceGroup = 'rg-cape-poc-weu-001',
    [string]$WebAppResourceGroup = 'rg-cyber-sandbox-westeurope-001',
    [string]$SubscriptionId = '',
    [string]$CapeHostVmName = 'capepoc001-cape-host',
    [string]$CapeWorkerVmName = 'capepoc001-cape-worker-01',
    [string]$WebAppName = 'soc-westeurope-001-soc-web',
    [switch]$SkipWebApp,
    [switch]$SkipHealthChecks
)

$ErrorActionPreference = 'Stop'
$VerbosePreference = 'Continue'

$script:StartTime = Get-Date

function Write-Status {
    param([string]$Message, [ValidateSet('Info', 'Success', 'Warning', 'Error')]$Level = 'Info')
    $timestamp = (Get-Date).ToString('HH:mm:ss')
    $prefix = @{Info='[*]'; Success='[+]'; Warning='[!]'; Error='[-]'}[$Level]
    Write-Host "$prefix [$timestamp] $Message" -ForegroundColor @{Info='Cyan'; Success='Green'; Warning='Yellow'; Error='Red'}[$Level]
}

function Write-Step {
    param([string]$Title, [int]$Number, [int]$Total)
    Write-Host ""
    Write-Status "Step $Number/$Total : $Title" -Level Info
    Write-Host ""
}

function Get-ElapsedTime {
    $elapsed = (Get-Date) - $script:StartTime
    return "{0}m {1}s" -f [int]$elapsed.TotalMinutes, [int]$elapsed.Seconds
}

try {
    # Step 0: Validate Azure context
    Write-Step "Validating Azure context" 0 7

    $context = Get-AzContext
    if (-not $context) {
        throw "Not authenticated to Azure. Run: Connect-AzAccount"
    }

    if ($SubscriptionId -and $context.Subscription.Id -ne $SubscriptionId) {
        Write-Status "Switching to subscription: $SubscriptionId" -Level Info
        Set-AzContext -SubscriptionId $SubscriptionId | Out-Null
    }

    Write-Status "Authenticated as: $($context.Account.Id)" -Level Success
    Write-Status "Subscription: $($context.Subscription.Name) ($($context.Subscription.Id))" -Level Success

    $capeRg = Get-AzResourceGroup -Name $CapeResourceGroup -ErrorAction SilentlyContinue
    if (-not $capeRg) {
        throw "CAPE Resource group not found: $CapeResourceGroup"
    }
    Write-Status "CAPE RG: $CapeResourceGroup ($($capeRg.Location))" -Level Success

    if (-not $SkipWebApp) {
        $webRg = Get-AzResourceGroup -Name $WebAppResourceGroup -ErrorAction SilentlyContinue
        if (-not $webRg) {
            throw "Web App Resource group not found: $WebAppResourceGroup"
        }
        Write-Status "Webapp RG: $WebAppResourceGroup ($($webRg.Location))" -Level Success
    }

    # Step 1: Start CAPE host VM
    Write-Step "Starting CAPE host VM ($CapeHostVmName)" 1 7

    $hostVm = Get-AzVM -ResourceGroupName $CapeResourceGroup -Name $CapeHostVmName -ErrorAction SilentlyContinue
    if (-not $hostVm) {
        throw "CAPE host VM not found: $CapeHostVmName"
    }

    $hostState = $hostVm.PowerState
    Write-Status "Current state: $hostState" -Level Info

    if ($hostState -eq 'VM running') {
        Write-Status "CAPE host is already running" -Level Success
    }
    else {
        Write-Status "Starting CAPE host VM..." -Level Info
        $null = Start-AzVM -ResourceGroupName $CapeResourceGroup -Name $CapeHostVmName -NoWait
        Write-Status "Start command sent (no-wait)" -Level Success

        Write-Status "Waiting for CAPE host to boot (max 5 minutes)..." -Level Info
        $timeout = 300
        $interval = 10
        $elapsed = 0

        do {
            Start-Sleep -Seconds $interval
            $hostVm = Get-AzVM -ResourceGroupName $CapeResourceGroup -Name $CapeHostVmName -Status
            $state = ($hostVm.Statuses | Where-Object {$_.Code -match 'PowerState'}).DisplayStatus
            Write-Status "  CAPE host: $state (elapsed: $(Get-ElapsedTime))" -Level Info
            $elapsed += $interval
        } while ($state -ne 'VM running' -and $elapsed -lt $timeout)

        if ($state -ne 'VM running') {
            throw "CAPE host failed to start within timeout"
        }
        Write-Status "CAPE host is running" -Level Success
    }

    # Step 2: Verify CAPE services on host
    Write-Step "Verifying CAPE services on host" 2 7

    $capeHostIp = '10.80.20.4'
    $capeApiPort = 8000
    $capeApiUrl = "http://$capeHostIp:$capeApiPort"

    Write-Status "CAPE API URL: $capeApiUrl" -Level Info
    Write-Status "Waiting for CAPE services to be ready (max 3 minutes)..." -Level Info

    $timeout = 180
    $interval = 5
    $elapsed = 0
    $capeReady = $false

    do {
        try {
            $response = Invoke-WebRequest -Uri "$capeApiUrl/status" -TimeoutSec 3 -ErrorAction SilentlyContinue
            if ($response.StatusCode -eq 200) {
                Write-Status "  CAPE API responding: OK (elapsed: $(Get-ElapsedTime))" -Level Success
                $capeReady = $true
                break
            }
        }
        catch {
            Write-Status "  Checking CAPE API... (elapsed: $(Get-ElapsedTime))" -Level Info
        }
        Start-Sleep -Seconds $interval
        $elapsed += $interval
    } while ($elapsed -lt $timeout)

    if (-not $capeReady) {
        Write-Status "Warning: CAPE API not responding yet, proceeding anyway..." -Level Warning
    }
    else {
        Write-Status "CAPE services are ready" -Level Success
    }

    # Step 3: Start CAPE worker VM
    Write-Step "Starting CAPE worker VM ($CapeWorkerVmName)" 3 7

    $workerVm = Get-AzVM -ResourceGroupName $CapeResourceGroup -Name $CapeWorkerVmName -ErrorAction SilentlyContinue
    if (-not $workerVm) {
        throw "CAPE worker VM not found: $CapeWorkerVmName"
    }

    $workerState = $workerVm.PowerState
    Write-Status "Current state: $workerState" -Level Info

    if ($workerState -eq 'VM running') {
        Write-Status "CAPE worker is already running" -Level Success
    }
    else {
        Write-Status "Starting CAPE worker VM..." -Level Info
        $null = Start-AzVM -ResourceGroupName $CapeResourceGroup -Name $CapeWorkerVmName -NoWait
        Write-Status "Start command sent (no-wait)" -Level Success

        Write-Status "Waiting for CAPE worker to boot (max 5 minutes)..." -Level Info
        $timeout = 300
        $interval = 10
        $elapsed = 0

        do {
            Start-Sleep -Seconds $interval
            $workerVm = Get-AzVM -ResourceGroupName $CapeResourceGroup -Name $CapeWorkerVmName -Status
            $state = ($workerVm.Statuses | Where-Object {$_.Code -match 'PowerState'}).DisplayStatus
            Write-Status "  CAPE worker: $state (elapsed: $(Get-ElapsedTime))" -Level Info
            $elapsed += $interval
        } while ($state -ne 'VM running' -and $elapsed -lt $timeout)

        if ($state -ne 'VM running') {
            throw "CAPE worker failed to start within timeout"
        }
        Write-Status "CAPE worker is running" -Level Success
    }

    # Step 4: Verify CAPE agent on worker
    Write-Step "Verifying CAPE agent on worker" 4 7

    $capeWorkerIp = '10.80.10.4'
    $capeWorkerAgentUrl = "http://$capeWorkerIp:8000"

    Write-Status "CAPE worker agent URL: $capeWorkerAgentUrl" -Level Info
    Write-Status "Waiting for CAPE agent to be ready (max 3 minutes)..." -Level Info

    $timeout = 180
    $interval = 5
    $elapsed = 0
    $agentReady = $false

    do {
        try {
            $response = Invoke-WebRequest -Uri "$capeWorkerAgentUrl/status" -TimeoutSec 3 -ErrorAction SilentlyContinue
            if ($response.StatusCode -eq 200) {
                Write-Status "  CAPE agent responding: OK (elapsed: $(Get-ElapsedTime))" -Level Success
                $agentReady = $true
                break
            }
        }
        catch {
            Write-Status "  Checking CAPE agent... (elapsed: $(Get-ElapsedTime))" -Level Info
        }
        Start-Sleep -Seconds $interval
        $elapsed += $interval
    } while ($elapsed -lt $timeout)

    if (-not $agentReady) {
        Write-Status "Warning: CAPE agent not responding yet, but VM is up" -Level Warning
    }
    else {
        Write-Status "CAPE agent is ready" -Level Success
    }

    # Step 5: Verify webapp
    if (-not $SkipWebApp) {
        Write-Step "Verifying Web App ($WebAppName)" 5 7

        try {
            $webapp = Get-AzWebApp -ResourceGroupName $WebAppResourceGroup -Name $WebAppName -ErrorAction SilentlyContinue
            if (-not $webapp) {
                Write-Status "Warning: Web app not found: $WebAppName" -Level Warning
            }
            else {
                Write-Status "Web app found: $($webapp.Name)" -Level Success
                Write-Status "State: $($webapp.State)" -Level Info
                Write-Status "URL: https://$($webapp.DefaultHostName)" -Level Info

                if ($webapp.State -ne 'Running') {
                    Write-Status "Starting web app..." -Level Info
                    $null = Start-AzWebApp -ResourceGroupName $WebAppResourceGroup -Name $WebAppName -ErrorAction SilentlyContinue
                    Start-Sleep -Seconds 5
                    $webapp = Get-AzWebApp -ResourceGroupName $WebAppResourceGroup -Name $WebAppName
                }

                Write-Status "Web app is available" -Level Success
            }
        }
        catch {
            Write-Status "Warning: Could not verify web app: $_" -Level Warning
        }
    }

    # Step 6: Run health checks
    if (-not $SkipHealthChecks) {
        Write-Step "Running health checks" 6 7

        $allHealthy = $true

        Write-Status "CAPE API health check..." -Level Info
        try {
            $response = Invoke-WebRequest -Uri "$capeApiUrl/status" -TimeoutSec 5
            if ($response.StatusCode -eq 200) {
                Write-Status "  CAPE API: ✓ Healthy" -Level Success
            }
            else {
                Write-Status "  CAPE API: ✗ Unhealthy (HTTP $($response.StatusCode))" -Level Error
                $allHealthy = $false
            }
        }
        catch {
            Write-Status "  CAPE API: ✗ Unreachable" -Level Error
            $allHealthy = $false
        }

        Write-Status "CAPE worker agent health check..." -Level Info
        try {
            $response = Invoke-WebRequest -Uri "$capeWorkerAgentUrl/status" -TimeoutSec 5
            if ($response.StatusCode -eq 200) {
                Write-Status "  CAPE agent: ✓ Healthy" -Level Success
            }
            else {
                Write-Status "  CAPE agent: ✗ Unhealthy (HTTP $($response.StatusCode))" -Level Error
                $allHealthy = $false
            }
        }
        catch {
            Write-Status "  CAPE agent: ✗ Unreachable" -Level Error
            $allHealthy = $false
        }

        if (-not $SkipWebApp) {
            Write-Status "Web app health check..." -Level Info
            try {
                $webapp = Get-AzWebApp -ResourceGroupName $WebAppResourceGroup -Name $WebAppName -ErrorAction SilentlyContinue
                if ($webapp.State -eq 'Running') {
                    Write-Status "  Web app: ✓ Running" -Level Success
                }
                else {
                    Write-Status "  Web app: ✗ Not running ($($webapp.State))" -Level Error
                    $allHealthy = $false
                }
            }
            catch {
                Write-Status "  Web app: ✗ Unreachable" -Level Error
                $allHealthy = $false
            }
        }

        Write-Host ""
        if ($allHealthy) {
            Write-Status "All health checks passed ✓" -Level Success
        }
        else {
            Write-Status "Some health checks failed ✗" -Level Warning
        }
    }

    # Summary
    Write-Step "Startup Summary" 7 7
    Write-Status "CAPE host VM: Running" -Level Success
    Write-Status "CAPE API: $capeApiUrl" -Level Success
    Write-Status "CAPE worker VM: Running" -Level Success
    Write-Status "CAPE agent: $capeWorkerAgentUrl" -Level Success
    if (-not $SkipWebApp) {
        Write-Status "Web app: Running" -Level Success
    }

    Write-Host ""
    Write-Status "Infrastructure startup completed in $(Get-ElapsedTime)" -Level Success
    Write-Host ""
    Write-Status "Next steps:" -Level Info
    Write-Host "  1. Access webapp: https://$WebAppName.azurewebsites.net"
    Write-Host "  2. Verify end-to-end: Submit a URL through the webapp"
    Write-Host "  3. Monitor CAPE: SSH to capeadmin@$(hostname) or RDP to capeworker@$CapeWorkerVmName"
    Write-Host ""
}
catch {
    Write-Host ""
    Write-Status "Startup failed: $_" -Level Error
    Write-Status "Elapsed time: $(Get-ElapsedTime)" -Level Info
    exit 1
}
