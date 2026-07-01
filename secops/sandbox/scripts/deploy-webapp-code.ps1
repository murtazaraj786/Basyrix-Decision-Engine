param(
    [string]$EnvironmentFile = '.env'
)

. "$PSScriptRoot/common.ps1"

$envMap = Get-EnvMap -EnvironmentFile $EnvironmentFile
$subscriptionId = Require-Value -Map $envMap -Key 'AZURE_SUBSCRIPTION_ID'
$resourceGroup = Require-Value -Map $envMap -Key 'AZURE_RESOURCE_GROUP'
$prefix = Require-Value -Map $envMap -Key 'WEBAPP_PREFIX'

$webAppName = ("{0}-soc-web" -f $prefix).ToLower()
$tmpZip = Join-Path $env:TEMP 'soc-webapp.zip'
$stagingPath = Join-Path $env:TEMP 'soc-webapp-staging'

if (Test-Path $tmpZip) {
    Remove-Item $tmpZip -Force
}

if (Test-Path $stagingPath) {
    Remove-Item $stagingPath -Recurse -Force
}

Push-Location './src/webapp'
try {
    $itemsToPackage = @(
        'server.js',
        'package.json',
        'package-lock.json',
        'config',
        'engines',
        'public',
        'services'
    )

    $missingItems = @($itemsToPackage | Where-Object { -not (Test-Path $_) })
    if ($missingItems.Count -gt 0) {
        throw "Missing required web app files/directories: $($missingItems -join ', ')"
    }

    tar -a -cf $tmpZip @itemsToPackage
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to create deployment zip with tar.'
    }
} finally {
    Pop-Location
    if (Test-Path $stagingPath) {
        Remove-Item $stagingPath -Recurse -Force
    }
}

az account set --subscription $subscriptionId | Out-Null
az webapp deploy --resource-group $resourceGroup --name $webAppName --src-path $tmpZip --type zip --async false
if ($LASTEXITCODE -ne 0) {
    throw "Web app code deployment failed for $webAppName"
}

Write-Host "Web app code deployed to $webAppName"
