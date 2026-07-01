$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location (Join-Path $repoRoot "frontend")

$fnmPath = "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\Schniz.fnm_Microsoft.Winget.Source_8wekyb3d8bbwe\fnm.exe"
if (Test-Path $fnmPath) {
    & $fnmPath env --shell powershell | Out-String | Invoke-Expression
    & $fnmPath use --silent-if-unchanged lts-latest | Out-Null
}

if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw "npm is not available in this session. Run '. $PROFILE.CurrentUserCurrentHost' and retry."
}

if (-not (Test-Path "node_modules")) {
    Write-Host "Installing frontend dependencies..." -ForegroundColor Cyan
    npm install
}

Write-Host "Starting frontend dev server on http://localhost:5173" -ForegroundColor Green
npm run dev
