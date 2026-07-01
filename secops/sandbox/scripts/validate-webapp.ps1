param(
    [string]$EnvironmentFile = '.env'
)

. "$PSScriptRoot/common.ps1"

$envMap = Get-EnvMap -EnvironmentFile $EnvironmentFile
$subscriptionId = Require-Value -Map $envMap -Key 'AZURE_SUBSCRIPTION_ID'
$resourceGroup = Require-Value -Map $envMap -Key 'AZURE_RESOURCE_GROUP'
$location = Require-Value -Map $envMap -Key 'AZURE_LOCATION'
$prefix = Require-Value -Map $envMap -Key 'WEBAPP_PREFIX'
$appServiceSku = if ($envMap.ContainsKey('WEBAPP_APP_SERVICE_SKU')) { $envMap['WEBAPP_APP_SERVICE_SKU'] } else { 'B1' }
$appServiceTier = if ($envMap.ContainsKey('WEBAPP_APP_SERVICE_TIER')) { $envMap['WEBAPP_APP_SERVICE_TIER'] } else { 'Basic' }
$submissionStore = if ($envMap.ContainsKey('WEBAPP_SUBMISSION_STORE')) { $envMap['WEBAPP_SUBMISSION_STORE'] } else { 'sqlite' }
$submissionsDbPath = if ($envMap.ContainsKey('WEBAPP_SUBMISSIONS_DB_PATH')) { $envMap['WEBAPP_SUBMISSIONS_DB_PATH'] } else { '/home/data/soc-triage/submissions.db' }

$socWebhookUrl = if ($envMap.ContainsKey('SOC_WEBHOOK_URL')) { $envMap['SOC_WEBHOOK_URL'] } else { '' }
$socWebhookToken = if ($envMap.ContainsKey('SOC_WEBHOOK_TOKEN')) { $envMap['SOC_WEBHOOK_TOKEN'] } else { '' }

az account set --subscription $subscriptionId | Out-Null
az bicep build --file ./infra/webapp/main.bicep | Out-Null

Write-Host 'Running web app what-if...'
az deployment group what-if `
  --resource-group $resourceGroup `
  --template-file ./infra/webapp/main.bicep `
  --parameters prefix=$prefix location=$location appServiceSku=$appServiceSku appServiceTier=$appServiceTier submissionStore=$submissionStore submissionsDbPath="$submissionsDbPath" socWebhookUrl=$socWebhookUrl socWebhookToken=$socWebhookToken

Write-Host 'Validation complete.'
