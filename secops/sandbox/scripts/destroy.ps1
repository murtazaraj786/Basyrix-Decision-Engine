param(
    [string]$EnvironmentFile = '.env',
    [switch]$Force
)

. "$PSScriptRoot/common.ps1"

$envMap = Get-EnvMap -EnvironmentFile $EnvironmentFile
$subscriptionId = Require-Value -Map $envMap -Key 'AZURE_SUBSCRIPTION_ID'
$resourceGroup = Require-Value -Map $envMap -Key 'AZURE_RESOURCE_GROUP'

az account set --subscription $subscriptionId | Out-Null

if (-not $Force) {
    $answer = Read-Host "Delete resource group '$resourceGroup'? Type YES to continue"
    if ($answer -ne 'YES') {
        Write-Host 'Cancelled.'
        exit 0
    }
}

az group delete --name $resourceGroup --yes --no-wait
Write-Host 'Delete initiated.'
