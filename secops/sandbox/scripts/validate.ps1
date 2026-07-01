param(
    [string]$EnvironmentFile = '.env'
)

. "$PSScriptRoot/common.ps1"

$envMap = Get-EnvMap -EnvironmentFile $EnvironmentFile
$subscriptionId = Require-Value -Map $envMap -Key 'AZURE_SUBSCRIPTION_ID'
$resourceGroup = Require-Value -Map $envMap -Key 'AZURE_RESOURCE_GROUP'
$location = Require-Value -Map $envMap -Key 'AZURE_LOCATION'
$prefix = Require-Value -Map $envMap -Key 'SANDBOX_PREFIX'
$deploymentMode = if ($envMap.ContainsKey('DEPLOYMENT_MODE')) { $envMap['DEPLOYMENT_MODE'] } else { 'poc' }
$existingFirewallPrivateIp = if ($envMap.ContainsKey('EXISTING_FIREWALL_PRIVATE_IP')) { $envMap['EXISTING_FIREWALL_PRIVATE_IP'] } else { '' }
$existingWorkspaceResourceId = if ($envMap.ContainsKey('EXISTING_LOG_ANALYTICS_WORKSPACE_RESOURCE_ID')) { $envMap['EXISTING_LOG_ANALYTICS_WORKSPACE_RESOURCE_ID'] } else { '' }
$deployBastion = if ($envMap.ContainsKey('DEPLOY_BASTION')) { $envMap['DEPLOY_BASTION'] } else { 'false' }
$deployLogAnalytics = if ($envMap.ContainsKey('DEPLOY_LOG_ANALYTICS')) { $envMap['DEPLOY_LOG_ANALYTICS'] } else { 'false' }
$deploySentinel = if ($envMap.ContainsKey('DEPLOY_SENTINEL')) { $envMap['DEPLOY_SENTINEL'] } else { 'false' }
$deployCape = if ($envMap.ContainsKey('DEPLOY_CAPE')) { $envMap['DEPLOY_CAPE'] } else { 'false' }
$capeHostVmSize = if ($envMap.ContainsKey('CAPE_HOST_VM_SIZE')) { $envMap['CAPE_HOST_VM_SIZE'] } else { 'Standard_D2s_v3' }
$capeHostImageId = if ($envMap.ContainsKey('CAPE_HOST_IMAGE_ID')) { $envMap['CAPE_HOST_IMAGE_ID'] } else { '' }
$capeHostAdminUsername = if ($envMap.ContainsKey('CAPE_HOST_ADMIN_USERNAME')) { $envMap['CAPE_HOST_ADMIN_USERNAME'] } else { 'capeadmin' }
$capeHostSshPublicKey = if ($envMap.ContainsKey('CAPE_HOST_SSH_PUBLIC_KEY')) { $envMap['CAPE_HOST_SSH_PUBLIC_KEY'] } else { '' }
$capeHostApiPrivateIp = if ($envMap.ContainsKey('CAPE_HOST_API_PRIVATE_IP')) { $envMap['CAPE_HOST_API_PRIVATE_IP'] } else { '10.80.20.4' }
$capeHostGuestPrivateIp = if ($envMap.ContainsKey('CAPE_HOST_GUEST_PRIVATE_IP')) { $envMap['CAPE_HOST_GUEST_PRIVATE_IP'] } else { '10.80.10.4' }
$capeApiPort = if ($envMap.ContainsKey('CAPE_API_PORT')) { $envMap['CAPE_API_PORT'] } else { '8000' }
$capeWorkerVmssInstanceCount = if ($envMap.ContainsKey('CAPE_WORKER_VMSS_INSTANCE_COUNT')) { $envMap['CAPE_WORKER_VMSS_INSTANCE_COUNT'] } else { '1' }
$capeWorkerVmSize = if ($envMap.ContainsKey('CAPE_WORKER_VM_SIZE')) { $envMap['CAPE_WORKER_VM_SIZE'] } else { 'Standard_D2s_v3' }
$capeWorkerDeploymentModel = if ($envMap.ContainsKey('CAPE_WORKER_DEPLOYMENT_MODEL')) { $envMap['CAPE_WORKER_DEPLOYMENT_MODEL'] } else { 'single' }
$capeWorkerAutoscaleEnabled = if ($envMap.ContainsKey('CAPE_WORKER_AUTOSCALE_ENABLED')) { $envMap['CAPE_WORKER_AUTOSCALE_ENABLED'] } else { 'false' }
$capeWorkerAutoscaleDefault = if ($envMap.ContainsKey('CAPE_WORKER_AUTOSCALE_DEFAULT')) { $envMap['CAPE_WORKER_AUTOSCALE_DEFAULT'] } else { '1' }
$capeWorkerAutoscaleMin = if ($envMap.ContainsKey('CAPE_WORKER_AUTOSCALE_MIN')) { $envMap['CAPE_WORKER_AUTOSCALE_MIN'] } else { '1' }
$capeWorkerAutoscaleMax = if ($envMap.ContainsKey('CAPE_WORKER_AUTOSCALE_MAX')) { $envMap['CAPE_WORKER_AUTOSCALE_MAX'] } else { '1' }
$capeWorkerScaleOutCpuPercent = if ($envMap.ContainsKey('CAPE_WORKER_SCALE_OUT_CPU_PERCENT')) { $envMap['CAPE_WORKER_SCALE_OUT_CPU_PERCENT'] } else { '70' }
$capeWorkerScaleInCpuPercent = if ($envMap.ContainsKey('CAPE_WORKER_SCALE_IN_CPU_PERCENT')) { $envMap['CAPE_WORKER_SCALE_IN_CPU_PERCENT'] } else { '30' }
$capeWorkerImageId = if ($envMap.ContainsKey('CAPE_WORKER_IMAGE_ID')) { $envMap['CAPE_WORKER_IMAGE_ID'] } else { '' }
$capeWorkerAdminUsername = if ($envMap.ContainsKey('CAPE_WORKER_ADMIN_USERNAME')) { $envMap['CAPE_WORKER_ADMIN_USERNAME'] } else { 'capeworker' }
$capeWorkerAdminPassword = if ($envMap.ContainsKey('CAPE_WORKER_ADMIN_PASSWORD')) { $envMap['CAPE_WORKER_ADMIN_PASSWORD'] } else { '' }
$capeMachinerySpObjectId = if ($envMap.ContainsKey('CAPE_MACHINERY_SP_OBJECT_ID')) { $envMap['CAPE_MACHINERY_SP_OBJECT_ID'] } else { '' }

if ($deploymentMode -ne 'poc') {
  throw 'This repository is PoC-only. Set DEPLOYMENT_MODE=poc in .env.'
}

if ($deployCape -eq 'true' -and [string]::IsNullOrWhiteSpace($capeHostSshPublicKey)) {
  throw 'CAPE_HOST_SSH_PUBLIC_KEY is required when DEPLOY_CAPE=true.'
}

if ($deployCape -eq 'true' -and -not [string]::IsNullOrWhiteSpace($capeWorkerImageId) -and [string]::IsNullOrWhiteSpace($capeWorkerAdminPassword)) {
  throw 'CAPE_WORKER_ADMIN_PASSWORD is required when DEPLOY_CAPE=true and CAPE_WORKER_IMAGE_ID is set.'
}

az account set --subscription $subscriptionId | Out-Null

Write-Host "Ensuring resource group $resourceGroup exists in $location..."
az group create --name $resourceGroup --location $location | Out-Null

Write-Host 'Building Bicep template...'
az bicep build --file ./infra/main.bicep | Out-Null

Write-Host 'Running what-if validation...'
az deployment group what-if `
  --resource-group $resourceGroup `
  --template-file ./infra/main.bicep `
  --parameters prefix=$prefix location=$location deploymentMode=$deploymentMode existingFirewallPrivateIp=$existingFirewallPrivateIp existingLogAnalyticsWorkspaceResourceId=$existingWorkspaceResourceId deployBastion=$deployBastion deployLogAnalytics=$deployLogAnalytics deploySentinel=$deploySentinel deployCape=$deployCape capeHostVmSize=$capeHostVmSize capeHostImageId="$capeHostImageId" capeHostAdminUsername=$capeHostAdminUsername capeHostSshPublicKey="$capeHostSshPublicKey" capeHostApiPrivateIp=$capeHostApiPrivateIp capeHostGuestPrivateIp=$capeHostGuestPrivateIp capeApiPort=$capeApiPort capeWorkerVmssInstanceCount=$capeWorkerVmssInstanceCount capeWorkerVmSize=$capeWorkerVmSize capeWorkerDeploymentModel=$capeWorkerDeploymentModel capeWorkerAutoscaleEnabled=$capeWorkerAutoscaleEnabled capeWorkerAutoscaleDefault=$capeWorkerAutoscaleDefault capeWorkerAutoscaleMin=$capeWorkerAutoscaleMin capeWorkerAutoscaleMax=$capeWorkerAutoscaleMax capeWorkerScaleOutCpuPercent=$capeWorkerScaleOutCpuPercent capeWorkerScaleInCpuPercent=$capeWorkerScaleInCpuPercent capeWorkerImageId="$capeWorkerImageId" capeWorkerAdminUsername=$capeWorkerAdminUsername capeWorkerAdminPassword="$capeWorkerAdminPassword" capeMachinerySpObjectId="$capeMachinerySpObjectId"

Write-Host 'Validation complete.'
