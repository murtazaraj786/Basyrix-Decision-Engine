param(
    [ValidateSet("up", "down", "restart", "status", "logs", "provision", "reset")]
    [string]$Action = "up",

    [switch]$WithFleet,

    [switch]$WithOtel
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$elasticCompose = Join-Path $repoRoot "infrastructure\docker\elastic.compose.yml"
$otelCompose = Join-Path $repoRoot "infrastructure\docker\otel.compose.yml"
$provisionScript = Join-Path $repoRoot "infrastructure\elastic\provision.py"

if (-not (Test-Path $elasticCompose)) {
    throw "Elastic compose file not found at $elasticCompose"
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker CLI was not found. Install Docker Desktop and ensure 'docker' is in PATH."
}

if (-not $env:ELASTIC_PASSWORD) {
    $env:ELASTIC_PASSWORD = "changeme-local-dev"
}
if (-not $env:ELASTIC_URL) {
    $env:ELASTIC_URL = "http://localhost:9200"
}
if (-not $env:KIBANA_URL) {
    $env:KIBANA_URL = "http://localhost:5601"
}

$composeArgs = @("-f", $elasticCompose)
if ($WithFleet) {
    $composeArgs += @("--profile", "fleet")
}

function Invoke-Provision {
    Write-Host "Applying Elastic configuration (templates, dashboards, detection rules)" -ForegroundColor Green

    $python = Join-Path $repoRoot ".venv\Scripts\python.exe"
    if (-not (Test-Path $python)) {
        $python = "python"
    }

    & $python $provisionScript
    if ($LASTEXITCODE -ne 0) {
        throw "Elastic provisioning failed. Check the output above."
    }
}

switch ($Action) {
    "up" {
        Write-Host "Starting Elastic stack" -ForegroundColor Green
        docker compose @composeArgs up -d
        Write-Host "Elasticsearch : $($env:ELASTIC_URL)" -ForegroundColor Green
        Write-Host "Kibana        : $($env:KIBANA_URL) (elastic / $($env:ELASTIC_PASSWORD))" -ForegroundColor Green
        Write-Host "First start takes a few minutes while Kibana initialises." -ForegroundColor Yellow

        if ($WithOtel) {
            Write-Host "Starting OpenTelemetry syslog gateway" -ForegroundColor Green
            docker compose -f $otelCompose up -d
            Write-Host "Syslog: PAN-OS 5514, FortiGate 5515, generic 5516, OTLP 4317/4318" -ForegroundColor Green
        }

        Write-Host "Run '.\scripts\dev-elastic.ps1 -Action provision' once Kibana is available." -ForegroundColor Yellow
    }
    "provision" {
        Invoke-Provision
    }
    "down" {
        Write-Host "Stopping Elastic stack" -ForegroundColor Yellow
        if ($WithOtel) {
            docker compose -f $otelCompose down
        }
        docker compose @composeArgs down
    }
    "restart" {
        docker compose @composeArgs down
        docker compose @composeArgs up -d
    }
    "status" {
        docker compose @composeArgs ps
    }
    "logs" {
        docker compose @composeArgs logs -f --tail 200
    }
    "reset" {
        Write-Host "This deletes all Elastic data volumes for the SOC lab." -ForegroundColor Red
        $confirm = Read-Host "Type 'reset' to confirm"
        if ($confirm -ne "reset") {
            Write-Host "Aborted." -ForegroundColor Yellow
            return
        }
        docker compose @composeArgs down -v
        Write-Host "Volumes removed. Run '-Action up' to rebuild." -ForegroundColor Yellow
    }
}
