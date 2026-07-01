param(
    [string]$EnvironmentFile = '.env'
)

. "$PSScriptRoot/common.ps1"

$envMap = Get-EnvMap -EnvironmentFile $EnvironmentFile
$subscriptionId = Require-Value -Map $envMap -Key 'AZURE_SUBSCRIPTION_ID'

az account set --subscription $subscriptionId | Out-Null

Write-Host 'Defender onboarding placeholder script.'
Write-Host 'TODO: Enable required Defender plans (Servers, Storage, KeyVault, Containers) using az security pricing create.'
Write-Host 'TODO: Onboard detonation and investigation hosts to Defender for Endpoint via extension or MDE onboarding package.'
