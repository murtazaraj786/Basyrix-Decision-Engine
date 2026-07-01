param(
    [switch]$UseDocker
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($UseDocker) {
    docker compose -f ./docker-compose.local.yml up -d --build
    Write-Host 'Local stack started with Docker. Web app: http://localhost:8080'
    exit 0
}

Push-Location './src/webapp'
try {
    if (-not (Test-Path './node_modules')) {
        npm install
    }

    $env:PORT = '8080'
    $env:APP_ENV = 'local'
    if (-not $env:SOC_MONITOR_PLATFORM_URL) {
        $env:SOC_MONITOR_PLATFORM_URL = 'http://localhost:3000'
    }
    if (-not $env:SOC_MONITOR_INGEST_URL) {
        $env:SOC_MONITOR_INGEST_URL = 'http://localhost:3000/api/intake/cases'
    }

    npm start
} finally {
    Pop-Location
}
