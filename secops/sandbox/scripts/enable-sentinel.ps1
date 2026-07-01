param(
    [string]$EnvironmentFile = '.env'
)

. "$PSScriptRoot/common.ps1"

$envMap = Get-EnvMap -EnvironmentFile $EnvironmentFile
$subscriptionId = Require-Value -Map $envMap -Key 'AZURE_SUBSCRIPTION_ID'
$resourceGroup = Require-Value -Map $envMap -Key 'AZURE_RESOURCE_GROUP'
$workspaceName = Require-Value -Map $envMap -Key 'LOG_ANALYTICS_WORKSPACE_NAME'

az account set --subscription $subscriptionId | Out-Null

Write-Host 'Ensuring Microsoft Sentinel solution is enabled...'
# TODO: If workspace name differs from Bicep output, update LOG_ANALYTICS_WORKSPACE_NAME in .env.
az monitor log-analytics workspace show --resource-group $resourceGroup --workspace-name $workspaceName | Out-Null

Write-Host 'Sentinel is deployed through Bicep solution resource. Configure analytics rules and data connectors manually or via API next.'
