param(
    [ValidateSet("up", "down", "restart", "status", "logs")]
    [string]$Action = "up"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$composeFile = Join-Path $repoRoot "infrastructure\docker\misp.compose.yml"

if (-not (Test-Path $composeFile)) {
    throw "MISP compose file not found at $composeFile"
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker CLI was not found. Install Docker Desktop and ensure 'docker' is in PATH."
}

switch ($Action) {
    "up" {
        Write-Host "Starting local MISP instance on http://localhost:8081" -ForegroundColor Green
        docker compose -f $composeFile up -d
        Write-Host "MISP startup can take a few minutes on first run." -ForegroundColor Yellow
    }
    "down" {
        Write-Host "Stopping local MISP instance" -ForegroundColor Yellow
        docker compose -f $composeFile down
    }
    "restart" {
        Write-Host "Restarting local MISP instance" -ForegroundColor Yellow
        docker compose -f $composeFile down
        docker compose -f $composeFile up -d
    }
    "status" {
        docker compose -f $composeFile ps
    }
    "logs" {
        docker compose -f $composeFile logs -f --tail 200
    }
}
