param(
    [string]$EnvironmentFile = '.env',
    [switch]$CleanupBuildResources = $true
)

. "$PSScriptRoot/common.ps1"

$envMap = Get-EnvMap -EnvironmentFile $EnvironmentFile
$subscriptionId = Require-Value -Map $envMap -Key 'AZURE_SUBSCRIPTION_ID'
$location = Require-Value -Map $envMap -Key 'AZURE_LOCATION'

$imageRg = if ($envMap.ContainsKey('CAPE_HOST_IMAGE_RESOURCE_GROUP') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_HOST_IMAGE_RESOURCE_GROUP'])) { $envMap['CAPE_HOST_IMAGE_RESOURCE_GROUP'] } else { Require-Value -Map $envMap -Key 'AZURE_RESOURCE_GROUP' }
$galleryName = if ($envMap.ContainsKey('CAPE_HOST_IMAGE_GALLERY_NAME') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_HOST_IMAGE_GALLERY_NAME'])) { $envMap['CAPE_HOST_IMAGE_GALLERY_NAME'] } else { 'CAPEGoldImages' }
$imageDefName = if ($envMap.ContainsKey('CAPE_HOST_IMAGE_DEFINITION_NAME') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_HOST_IMAGE_DEFINITION_NAME'])) { $envMap['CAPE_HOST_IMAGE_DEFINITION_NAME'] } else { 'cape-host' }
$imageVersion = if ($envMap.ContainsKey('CAPE_HOST_IMAGE_VERSION') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_HOST_IMAGE_VERSION'])) { $envMap['CAPE_HOST_IMAGE_VERSION'] } else { '1.0.2' }
$sourceVmSize = if ($envMap.ContainsKey('CAPE_HOST_IMAGE_SOURCE_VM_SIZE') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_HOST_IMAGE_SOURCE_VM_SIZE'])) { $envMap['CAPE_HOST_IMAGE_SOURCE_VM_SIZE'] } else { 'Standard_D2s_v5' }
$sourceOffer = if ($envMap.ContainsKey('CAPE_HOST_IMAGE_SOURCE_OFFER') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_HOST_IMAGE_SOURCE_OFFER'])) { $envMap['CAPE_HOST_IMAGE_SOURCE_OFFER'] } else { '0001-com-ubuntu-server-jammy' }
$sourceSku = if ($envMap.ContainsKey('CAPE_HOST_IMAGE_SOURCE_SKU') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_HOST_IMAGE_SOURCE_SKU'])) { $envMap['CAPE_HOST_IMAGE_SOURCE_SKU'] } else { '22_04-lts-gen2' }

$adminUser = if ($envMap.ContainsKey('CAPE_HOST_ADMIN_USERNAME') -and -not [string]::IsNullOrWhiteSpace($envMap['CAPE_HOST_ADMIN_USERNAME'])) { $envMap['CAPE_HOST_ADMIN_USERNAME'] } else { 'capeadmin' }
$sshPubKey = if ($envMap.ContainsKey('CAPE_HOST_SSH_PUBLIC_KEY')) { $envMap['CAPE_HOST_SSH_PUBLIC_KEY'] } else { '' }
if ([string]::IsNullOrWhiteSpace($sshPubKey)) {
    throw 'CAPE_HOST_SSH_PUBLIC_KEY is required to build CAPE host image.'
}

$stamp = Get-Date -Format 'yyyyMMddHHmmss'
$buildVmName = "capehostimg-$stamp"
$managedImageName = "cape-host-img-$stamp"

az account set --subscription $subscriptionId | Out-Null

Write-Host "Ensuring image resource group $imageRg exists..."
az group create --name $imageRg --location $location | Out-Null

Write-Host "Ensuring Shared Image Gallery $galleryName exists..."
az sig create --resource-group $imageRg --gallery-name $galleryName --location $location --only-show-errors | Out-Null

Write-Host "Ensuring image definition $imageDefName exists..."
az sig image-definition create --resource-group $imageRg --gallery-name $galleryName --gallery-image-definition $imageDefName --publisher cape --offer capev2 --sku host-ubuntu --os-type Linux --hyper-v-generation V2 --architecture x64 --location $location --only-show-errors 2>$null | Out-Null

Write-Host "Creating temporary CAPE host build VM $buildVmName..."
az vm create --resource-group $imageRg --name $buildVmName --image "Canonical:$sourceOffer:$sourceSku:latest" --size $sourceVmSize --admin-username $adminUser --ssh-key-values "$sshPubKey" --public-ip-sku Standard --only-show-errors | Out-Null

Write-Host 'Running deprovision command inside Linux build VM...'
az vm run-command invoke --resource-group $imageRg --name $buildVmName --command-id RunShellScript --scripts "sudo waagent -deprovision+user -force" --only-show-errors | Out-Null

Write-Host 'Deallocating and generalizing build VM...'
az vm deallocate --resource-group $imageRg --name $buildVmName --only-show-errors | Out-Null
az vm generalize --resource-group $imageRg --name $buildVmName --only-show-errors | Out-Null

Write-Host "Creating managed image $managedImageName..."
az image create --resource-group $imageRg --name $managedImageName --source $buildVmName --hyper-v-generation V2 --only-show-errors | Out-Null

$managedImageId = az image show --resource-group $imageRg --name $managedImageName --query id -o tsv

Write-Host "Publishing SIG image version $imageVersion for CAPE host..."
az sig image-version create --resource-group $imageRg --gallery-name $galleryName --gallery-image-definition $imageDefName --gallery-image-version $imageVersion --managed-image $managedImageId --target-regions $location --replica-count 1 --storage-account-type Standard_LRS --only-show-errors | Out-Null

$hostImageId = az sig image-version show --resource-group $imageRg --gallery-name $galleryName --gallery-image-definition $imageDefName --gallery-image-version $imageVersion --query id -o tsv
Write-Host "CAPE host image published: $hostImageId"

if ($CleanupBuildResources) {
    Write-Host 'Cleaning up temporary CAPE host build resources...'
    az vm delete --resource-group $imageRg --name $buildVmName --yes --only-show-errors | Out-Null
    az image delete --resource-group $imageRg --name $managedImageName --only-show-errors | Out-Null
}
