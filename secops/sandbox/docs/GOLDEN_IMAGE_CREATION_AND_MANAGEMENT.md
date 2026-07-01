# Golden Image Creation and Management for Production

This guide covers how to create, store, and manage golden images for both CAPE host and worker VMs that can be reused across dev, test, and production environments.

## Current Status

### PoC VMs (Development)
- **CAPE Host:** `capepoc001-cape-host` (Ubuntu 24.04 LTS)
- **Worker:** `capepoc001-cape-worker-01` (Windows 10 Enterprise 22H2)
- **Storage Account:** `capepoc001evidence` (for evidence/analysis results)
- **OS Disks:** Unmanaged/attached to running VMs (not yet captured as images)

### What Exists Now
- Both VMs are fully provisioned and booted
- CAPE host has cloud-init that installed CAPEv2 during first boot
- Worker VM is using Azure marketplace image (`MicrosoftWindowsDesktop:Windows-10:win10-22h2-ent:latest`)
- **No golden images yet captured** for reuse

## Option 1: Create Images from Current VMs (Recommended for Production)

### Step 1: Generalize and Capture CAPE Host Image

The CAPE host needs to be prepared for image capture:

```bash
# SSH into CAPE host
ssh -i ~/.ssh/id_ed25519 capeadmin@<CAPE_HOST_IP>

# Clean up SSH keys and other VM-specific data
sudo waagent -deprovision+user --force

# Disconnect from SSH (waagent will terminate connection)
exit
```

Then from your local machine:

```powershell
# Stop the CAPE host VM
az vm deallocate -g rg-cape-poc-weu-001 -n capepoc001-cape-host

# Mark as generalized (required for image creation)
az vm generalize -g rg-cape-poc-weu-001 -n capepoc001-cape-host

# Create managed image from the VM
az image create \
  --resource-group rg-cape-poc-weu-001 \
  --name cape-host-ubuntu-golden-$(date +%Y%m%d) \
  --source capepoc001-cape-host \
  --os-type Linux
```

**Output will show:**
```
"id": "/subscriptions/.../resourceGroups/rg-cape-poc-weu-001/providers/Microsoft.Compute/images/cape-host-ubuntu-golden-20260625"
```

### Step 2: Capture Worker VM Image

For the Windows worker, it's simpler since we're using marketplace image:

```powershell
# Option A: Create snapshot of current worker disk (fastest)
$workerDiskId = az vm show -g rg-cape-poc-weu-001 -n capepoc001-cape-worker-01 --query 'storageProfile.osDisk.id' -o tsv

az snapshot create \
  --resource-group rg-cape-poc-weu-001 \
  --name worker-windows-golden-$(Get-Date -Format yyyyMMdd) \
  --source $workerDiskId

# Option B: Create managed image (recommended for redeployment)
az vm deallocate -g rg-cape-poc-weu-001 -n capepoc001-cape-worker-01

az image create \
  --resource-group rg-cape-poc-weu-001 \
  --name worker-windows-golden-$(Get-Date -Format yyyyMMdd) \
  --source capepoc001-cape-worker-01 \
  --os-type Windows
```

## Option 2: Use Shared Image Gallery (SIG) for Production

For production deployments, store images in an Azure Shared Image Gallery for versioning and cross-region replication.

### Step 1: Create Shared Image Gallery

```powershell
# Create SIG in the resource group
az sig create \
  --resource-group rg-cape-poc-weu-001 \
  --gallery-name CapeGoldenImages

# Create image definition for CAPE host
az sig image-definition create \
  --resource-group rg-cape-poc-weu-001 \
  --gallery-name CapeGoldenImages \
  --gallery-image-definition cape-host-ubuntu \
  --publisher CAPEProject \
  --offer CAPEHost \
  --sku Ubuntu24-CAPE \
  --os-type Linux \
  --os-state Specialized

# Create image definition for Windows worker
az sig image-definition create \
  --resource-group rg-cape-poc-weu-001 \
  --gallery-name CapeGoldenImages \
  --gallery-image-definition worker-windows \
  --publisher Microsoft \
  --offer Windows-CAPE-Worker \
  --sku Windows10-22H2 \
  --os-type Windows \
  --os-state Specialized
```

### Step 2: Publish Images to SIG

After capturing managed images:

```powershell
# Get the image ID
$capeImageId = az image show \
  -g rg-cape-poc-weu-001 \
  -n cape-host-ubuntu-golden-20260625 \
  --query id -o tsv

# Create image version in SIG
az sig image-version create \
  --resource-group rg-cape-poc-weu-001 \
  --gallery-name CapeGoldenImages \
  --gallery-image-definition cape-host-ubuntu \
  --gallery-image-version 1.0.0 \
  --managed-image $capeImageId \
  --target-regions westeurope=1 northeurope=1 \
  --replica-count 1
```

## Option 3: Export Images for Multi-Cloud or Archive

### Export to VHD for Archival or Other Cloud Providers

```powershell
# Create managed image if not already done
$imageName = "cape-host-ubuntu-golden-20260625"

# Generate export URL (valid for 1 hour)
$accessUrl = az image show \
  -g rg-cape-poc-weu-001 \
  -n $imageName \
  --query 'sourceVirtualMachine.id' -o tsv

# Note: Direct VHD export requires using storage account
# Alternative: Use managed snapshots and copy to storage

# Create snapshot from image
az snapshot create \
  --resource-group rg-cape-poc-weu-001 \
  --name $imageName-snapshot \
  --source $imageName

# Grant access and export to storage account
az snapshot grant-access \
  --resource-group rg-cape-poc-weu-001 \
  --name $imageName-snapshot \
  --duration-in-seconds 3600

# Use the returned accessUri to download VHD from Azure Portal
# or with:
# azcopy copy "<accessUri>" "local/path/cape-host-golden.vhd"
```

## Storing Images for Production Use

### Local Storage (Current Approach)

**For PoC/Dev Testing:**
- Images stored in resource group: `rg-cape-poc-weu-001`
- Accessible via Azure Portal → Resource Group → Images
- Redeployed via Bicep parameters: `CAPE_HOST_IMAGE_ID` and `CAPE_WORKER_IMAGE_ID`

**Bicep Parameter Example:**
```bicep
@description('Custom CAPE host image ID')
param capeHostImageId string = ''

resource capeHostVm 'Microsoft.Compute/virtualMachines@2023-12-01' = {
  properties: {
    storageProfile: {
      imageReference: !empty(capeHostImageId) ? {
        id: capeHostImageId
      } : {
        publisher: 'Canonical'
        offer: 'Ubuntu'
        sku: '24_04-lts-gen2'
        version: 'latest'
      }
    }
  }
}
```

### For Production Deployments

**Use Shared Image Gallery (Recommended):**

1. Central SIG in production resource group
2. Versioning (1.0.0, 1.1.0, 2.0.0, etc.)
3. Cross-region replication for DR
4. RBAC-controlled access

**Usage in Bicep:**
```bicep
param sigImageVersion string = '/subscriptions/.../resourceGroups/rg-prod/providers/Microsoft.Compute/galleries/CapeGoldenImages/images/cape-host-ubuntu/versions/1.0.0'

imageReference: {
  id: sigImageVersion
}
```

**Usage in Deployment:**
```powershell
$env:CAPE_HOST_IMAGE_ID = "/subscriptions/.../galleries/CapeGoldenImages/images/cape-host-ubuntu/versions/1.0.0"

./scripts/deploy-vs-ent-poc.ps1
```

## Image Management Workflows

### Workflow 1: Create and Test Golden Image (Dev)

```powershell
# 1. Deploy PoC with marketplace/default images
./scripts/deploy-vs-ent-poc.ps1

# 2. Configure and test (run CAPE, ensure everything works)
# ... testing ...

# 3. Prepare and capture images
az vm deallocate -g rg-cape-poc-weu-001 -n capepoc001-cape-host
az vm generalize -g rg-cape-poc-weu-001 -n capepoc001-cape-host
az image create -g rg-cape-poc-weu-001 -n cape-host-golden-$(date +%Y%m%d) --source capepoc001-cape-host --os-type Linux

# 4. Store in SIG with version 1.0.0
# ... publish to SIG ...

# 5. Test deployment with golden image
$env:CAPE_HOST_IMAGE_ID = "<SIG-image-version-id>"
./scripts/deploy-vs-ent-poc.ps1
```

### Workflow 2: Update Golden Image (Patch Management)

```powershell
# 1. Deploy from current golden image
$env:CAPE_HOST_IMAGE_ID = "/subscriptions/.../versions/1.0.0"
./scripts/deploy-vs-ent-poc.ps1

# 2. SSH in and apply updates
ssh capeadmin@<CAPE-HOST-IP>
sudo apt update && sudo apt upgrade -y

# 3. Run CAPE tests to verify nothing broke
curl http://localhost:8000/apiv2/tasks/list/

# 4. Prepare and capture new version
az vm deallocate -g rg-cape-poc-weu-001 -n capepoc001-cape-host
az vm generalize -g rg-cape-poc-weu-001 -n capepoc001-cape-host
az image create -g rg-cape-poc-weu-001 -n cape-host-golden-patch-$(date +%Y%m%d) --source capepoc001-cape-host --os-type Linux

# 5. Publish to SIG as version 1.0.1
az sig image-version create \
  --gallery-name CapeGoldenImages \
  --gallery-image-definition cape-host-ubuntu \
  --gallery-image-version 1.0.1 \
  --managed-image <new-image-id> \
  --target-regions westeurope=1 northeurope=1
```

### Workflow 3: Multi-Region Deployment (Production)

```powershell
# Create SIG image with replication targets
az sig image-version create \
  --resource-group rg-prod \
  --gallery-name CapeGoldenImages \
  --gallery-image-definition cape-host-ubuntu \
  --gallery-image-version 1.0.0 \
  --managed-image $imageId \
  --target-regions westeurope=2 northeurope=2 uksouth=1 \
  --replica-count 3

# Deploy to multiple regions
foreach ($region in @('westeurope', 'northeurope', 'uksouth')) {
  $env:AZURE_LOCATION = $region
  $env:AZURE_RESOURCE_GROUP = "rg-cape-$region"
  ./scripts/deploy-vs-ent-poc.ps1
}
```

## Current VM Status and Next Steps

### What to Do Now

**Option A: Keep Current VMs for Testing**
```powershell
# VMs are already running after start command
# SSH into CAPE host to verify services
ssh capeadmin@<CAPE_HOST_IP>
sudo systemctl status cape.service

# Proceed with testing as per AZURE_POC_TESTING_GUIDE.md
```

**Option B: Capture Current VMs as Golden Images**
```powershell
# 1. Verify both VMs are operational
az vm list -g rg-cape-poc-weu-001 -d -o table

# 2. Run your tests to ensure CAPE is working
# ... testing ...

# 3. Capture images for production reuse
az vm deallocate -g rg-cape-poc-weu-001 -n capepoc001-cape-host
az vm generalize -g rg-cape-poc-weu-001 -n capepoc001-cape-host
az image create -g rg-cape-poc-weu-001 -n cape-host-ubuntu-golden-v1 --source capepoc001-cape-host --os-type Linux
```

**Option C: Create SIG for Production**
```powershell
# See "Option 2" section above for full SIG setup
# Recommended for production deployments
```

## Accessing and Downloading Images

### Images are stored in Azure (not downloadable directly for local use)

Golden images in Azure **cannot be downloaded as a single file**. Instead:

**To reuse in Azure:**
1. Reference image ID in Bicep: `CAPE_HOST_IMAGE_ID=/subscriptions/.../images/cape-host-ubuntu-golden-v1`
2. Reference SIG version: `CAPE_HOST_IMAGE_ID=/subscriptions/.../versions/1.0.0`

**To export for other clouds or backup:**
1. Create a snapshot from the image
2. Export snapshot to storage account
3. Download VHD file via azcopy or Azure Portal

**To use locally (VirtualBox/Hyper-V):**
1. Export CAVE host as VHD (see export section above)
2. Download VHD to local machine
3. Import into VirtualBox: `VBoxManage createvm --name cape-local --ostype Ubuntu_64 && VBoxManage modifyvm cape-local --isopath cape-host.vhd`

## Recommended Setup for Your PoC → Prod Pipeline

1. **Current PoC (Dev):**
   - Deploy with marketplace images
   - Test thoroughly
   - Capture as: `cape-host-ubuntu-golden-dev`

2. **Test Environment:**
   - Create SIG: `CapeGoldenImages`
   - Publish PoC images with version `1.0.0-rc1`
   - Run integration tests

3. **Production:**
   - After successful testing, bump version to `1.0.0`
   - Deploy with `CAPE_HOST_IMAGE_ID=/sig-version-1.0.0`
   - Enable cross-region replication (westeurope, northeurope, uksouth)

## Summary: Image Locations and Reuse

| Location | Purpose | Reusable | Downloadable |
|----------|---------|----------|--------------|
| Local VM disk | Current testing | No (VM-specific) | No |
| Azure Managed Image | PoC testing, versioning | Yes (via Bicep param) | Via export |
| Shared Image Gallery | Production, multi-region | Yes (recommended) | Via export |
| Storage account VHD | Archival, cross-cloud | Yes | Yes (download) |

---

**Status:** Ready to capture golden images once PoC testing is successful  
**Next Action:** Boot VMs, run tests, then capture images
