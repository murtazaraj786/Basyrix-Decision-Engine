param(
    [string]$EnvironmentFile = '.env',
    [switch]$SkipWebAppCode
)

. "$PSScriptRoot/common.ps1"

Write-Host 'Deploying sandbox infrastructure (PoC profile)...'
& "$PSScriptRoot/deploy.ps1" -EnvironmentFile $EnvironmentFile
if ($LASTEXITCODE -ne 0) {
    throw 'Sandbox infrastructure deployment failed.'
}

Write-Host 'Deploying SOC web app infrastructure...'
& "$PSScriptRoot/deploy-webapp.ps1" -EnvironmentFile $EnvironmentFile
if ($LASTEXITCODE -ne 0) {
    throw 'SOC web app infrastructure deployment failed.'
}

if (-not $SkipWebAppCode) {
    Write-Host 'Deploying SOC web app code package...'
    & "$PSScriptRoot/deploy-webapp-code.ps1" -EnvironmentFile $EnvironmentFile
    if ($LASTEXITCODE -ne 0) {
        throw 'SOC web app code deployment failed.'
    }
}

Write-Host 'PoC deployment complete (infra + SOC web app).'
