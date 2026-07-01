$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$dataDir = Join-Path $repoRoot "backend\data"
if (-not (Test-Path $dataDir)) {
    New-Item -ItemType Directory -Path $dataDir | Out-Null
}

$venvPython = Join-Path $repoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    throw "Python virtual environment not found at .venv. Create it first, then retry."
}

if (-not $env:MISP_BASE_URL) {
    $env:MISP_BASE_URL = "http://localhost:8081"
}
if (-not $env:MISP_VERIFY_TLS) {
    $env:MISP_VERIFY_TLS = "false"
}

if (-not $env:SANDBOX_BASE_URL -or $env:SANDBOX_BASE_URL -eq "http://127.0.0.1:8000") {
    # Local sandbox API runs on 8080; CAPE is treated as an engine behind sandbox backend
    $env:SANDBOX_BASE_URL = "http://127.0.0.1:8080"
}
if (-not $env:SANDBOX_VERIFY_TLS) {
    $env:SANDBOX_VERIFY_TLS = "false"
}

if (-not $env:SOC_STORE_BACKEND) {
    $env:SOC_STORE_BACKEND = "sql"
}
if (-not $env:SOC_DATABASE_URL -and -not $env:AZURE_SQL_CONNECTIONSTRING) {
    $env:SOC_DATABASE_URL = "sqlite:///./backend/data/soc_monitor.db"
}

if (-not $env:MISP_API_KEY) {
    $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
    if ($dockerCmd) {
        try {
            $keyRotationOutput = docker exec soc-monitor-misp bash -lc "sudo -u www-data /var/www/MISP/app/Console/cake user change_authkey 1" 2>$null
            if ($LASTEXITCODE -eq 0 -and $keyRotationOutput -match "new key created:\s+([A-Za-z0-9]+)") {
                $env:MISP_API_KEY = $matches[1].Trim()
                Write-Host "Generated fresh local MISP API key for backend sync." -ForegroundColor Yellow
            }
            else {
                $autoKey = docker exec soc-monitor-misp-db mariadb -uroot -pmisp-root -N -e "SELECT authkey FROM misp.users WHERE id=1;" 2>$null
                if ($LASTEXITCODE -eq 0 -and $autoKey) {
                    $env:MISP_API_KEY = ($autoKey | Select-Object -First 1).Trim()
                    Write-Host "Auto-discovered local MISP API key for backend sync." -ForegroundColor Yellow
                }
            }
        }
        catch {
            Write-Host "Could not auto-discover MISP API key; set MISP_API_KEY manually if needed." -ForegroundColor Yellow
        }
    }
}

Write-Host "Starting backend API on http://127.0.0.1:8002" -ForegroundColor Green
Write-Host "Sandbox integration target: $($env:SANDBOX_BASE_URL)" -ForegroundColor Green
Write-Host "Persistence backend: $($env:SOC_STORE_BACKEND)" -ForegroundColor Green
& $venvPython -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8002 --reload
