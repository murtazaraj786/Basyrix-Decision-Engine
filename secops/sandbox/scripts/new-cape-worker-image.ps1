param(
    [string]$EnvironmentFile = '.env',
    [switch]$CleanupBuildResources = $true
)

. "$PSScriptRoot/common.ps1"

$envMap = Get-EnvMap -EnvironmentFile $EnvironmentFile
$subscriptionId = Require-Value -Map $envMap -Key 'AZURE_SUBSCRIPTION_ID'
$location = Require-Value -Map $envMap -Key 'AZURE_LOCATION'

$imageRg = if ($envMap.ContainsKey('CAPE_IMAGE_RESOURCE_GROUP') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_IMAGE_RESOURCE_GROUP'])) { $envMap['CAPE_IMAGE_RESOURCE_GROUP'] } else { Require-Value -Map $envMap -Key 'AZURE_RESOURCE_GROUP' }
$galleryName = if ($envMap.ContainsKey('CAPE_IMAGE_GALLERY_NAME') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_IMAGE_GALLERY_NAME'])) { $envMap['CAPE_IMAGE_GALLERY_NAME'] } else { 'CAPEGoldImages' }
$imageDefName = if ($envMap.ContainsKey('CAPE_IMAGE_DEFINITION_NAME') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_IMAGE_DEFINITION_NAME'])) { $envMap['CAPE_IMAGE_DEFINITION_NAME'] } else { 'cape-worker-win-v1' }
$imageVersion = if ($envMap.ContainsKey('CAPE_IMAGE_VERSION') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_IMAGE_VERSION'])) { $envMap['CAPE_IMAGE_VERSION'] } else { '1.0.2' }
$sourceVmSize = if ($envMap.ContainsKey('CAPE_IMAGE_SOURCE_VM_SIZE') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_IMAGE_SOURCE_VM_SIZE'])) { $envMap['CAPE_IMAGE_SOURCE_VM_SIZE'] } else { 'Standard_D2s_v5' }
$sourceOffer = if ($envMap.ContainsKey('CAPE_IMAGE_SOURCE_OFFER') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_IMAGE_SOURCE_OFFER'])) { $envMap['CAPE_IMAGE_SOURCE_OFFER'] } else { 'windows-10' }
$sourceSku = if ($envMap.ContainsKey('CAPE_IMAGE_SOURCE_SKU') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_IMAGE_SOURCE_SKU'])) { $envMap['CAPE_IMAGE_SOURCE_SKU'] } else { 'win10-22h2-pro-g2' }

$adminUser = if ($envMap.ContainsKey('CAPE_WORKER_ADMIN_USERNAME') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_WORKER_ADMIN_USERNAME'])) { $envMap['CAPE_WORKER_ADMIN_USERNAME'] } else { 'capeworker' }
$adminPassword = if ($envMap.ContainsKey('CAPE_WORKER_ADMIN_PASSWORD')) { $envMap['CAPE_WORKER_ADMIN_PASSWORD'] } else { '' }
if ([string]::IsNullOrWhiteSpace($adminPassword)) {
    throw 'CAPE_WORKER_ADMIN_PASSWORD is required to build CAPE worker image.'
}

$stamp = Get-Date -Format 'yyyyMMddHHmmss'
$buildVmName = "capeworkimg-$stamp"
$managedImageName = "cape-worker-img-$stamp"

az account set --subscription $subscriptionId | Out-Null

Write-Host "Ensuring image resource group $imageRg exists..."
az group create --name $imageRg --location $location | Out-Null

Write-Host "Ensuring Shared Image Gallery $galleryName exists..."
az sig create --resource-group $imageRg --gallery-name $galleryName --location $location --only-show-errors | Out-Null

Write-Host "Ensuring image definition $imageDefName exists..."
az sig image-definition create --resource-group $imageRg --gallery-name $galleryName --gallery-image-definition $imageDefName --publisher cape --offer capev2 --sku worker-win10 --os-type Windows --hyper-v-generation V1 --architecture x64 --location $location --only-show-errors 2>$null | Out-Null

Write-Host "Creating temporary CAPE worker build VM $buildVmName..."
az vm create --resource-group $imageRg --name $buildVmName --image "MicrosoftWindowsDesktop:$sourceOffer:$sourceSku:latest" --size $sourceVmSize --admin-username $adminUser --admin-password "$adminPassword" --public-ip-sku Standard --only-show-errors | Out-Null

Write-Host 'Starting Sysprep in worker build VM (this can take several minutes)...'
$sysprepCmd = '$sysprep = "$env:WINDIR\\System32\\Sysprep\\Sysprep.exe"; Start-Process -FilePath $sysprep -ArgumentList "/oobe /generalize /shutdown /quiet /mode:vm" -Wait'
az vm run-command invoke --resource-group $imageRg --name $buildVmName --command-id RunPowerShellScript --scripts $sysprepCmd --only-show-errors | Out-Null

Write-Host 'Deallocating and generalizing build VM...'
az vm deallocate --resource-group $imageRg --name $buildVmName --only-show-errors | Out-Null
az vm generalize --resource-group $imageRg --name $buildVmName --only-show-errors | Out-Null

Write-Host "Creating managed image $managedImageName..."
az image create --resource-group $imageRg --name $managedImageName --source $buildVmName --hyper-v-generation V1 --os-type Windows --only-show-errors | Out-Null

$managedImageId = az image show --resource-group $imageRg --name $managedImageName --query id -o tsv

Write-Host "Publishing SIG image version $imageVersion for CAPE worker..."
az sig image-version create --resource-group $imageRg --gallery-name $galleryName --gallery-image-definition $imageDefName --gallery-image-version $imageVersion --managed-image $managedImageId --target-regions $location --replica-count 1 --storage-account-type Standard_LRS --only-show-errors | Out-Null

$workerImageId = az sig image-version show --resource-group $imageRg --gallery-name $galleryName --gallery-image-definition $imageDefName --gallery-image-version $imageVersion --query id -o tsv
Write-Host "CAPE worker image published: $workerImageId"

if ($CleanupBuildResources) {
    Write-Host 'Cleaning up temporary CAPE worker build resources...'
    az vm delete --resource-group $imageRg --name $buildVmName --yes --only-show-errors | Out-Null
    az image delete --resource-group $imageRg --name $managedImageName --only-show-errors | Out-Null
}
