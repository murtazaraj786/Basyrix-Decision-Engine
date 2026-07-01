param(
    [string]$EnvironmentFile = '.env',
    [string]$IncidentId = 'TODO-INCIDENT-ID'
)

. "$PSScriptRoot/common.ps1"

$envMap = Get-EnvMap -EnvironmentFile $EnvironmentFile
$subscriptionId = Require-Value -Map $envMap -Key 'AZURE_SUBSCRIPTION_ID'
$resourceGroup = Require-Value -Map $envMap -Key 'AZURE_RESOURCE_GROUP'
$workspaceName = Require-Value -Map $envMap -Key 'LOG_ANALYTICS_WORKSPACE_NAME'

az account set --subscription $subscriptionId | Out-Null

$query = "SecurityEvent | where TimeGenerated > ago(24h) | take 100"
Write-Host "Collecting evidence for incident: $IncidentId"
az monitor log-analytics query `
  --workspace $workspaceName `
  --analytics-query $query `
  --timespan P1D `
  --output table

Write-Host 'TODO: Upload exported artifacts to evidence storage container with immutable policy enabled.'
