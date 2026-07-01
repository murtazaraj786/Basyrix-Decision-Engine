Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

docker compose -f ./docker-compose.local.yml down
Write-Host 'Local Docker stack stopped.'
