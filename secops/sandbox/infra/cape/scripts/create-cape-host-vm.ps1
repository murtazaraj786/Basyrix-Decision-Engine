[CmdletBinding()]
param(
    [string]$Name = "cape-host-ubuntu",
    [int]$MemoryMb = 8192,
    [int]$Cpus = 4,
    [int]$DiskMb = 122880,
    [string]$HostOnlyAdapter = "",
    [string]$IsoPath = "",
    [string]$VBoxManagePath = ""
)

$ErrorActionPreference = "Stop"

function Resolve-VBoxManage {
    param([string]$CandidatePath)

    if ($CandidatePath -and (Test-Path -LiteralPath $CandidatePath)) {
        return (Resolve-Path -LiteralPath $CandidatePath).Path
    }

    $fromPath = Get-Command VBoxManage -ErrorAction SilentlyContinue
    if ($fromPath) {
        return $fromPath.Source
    }

    $defaultPath = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
    if (Test-Path -LiteralPath $defaultPath) {
        return $defaultPath
    }

    throw "VBoxManage was not found. Install VirtualBox or pass -VBoxManagePath."
}

function Get-FirstHostOnlyAdapter {
    param([string]$VBoxManage)

    $interfaces = & $VBoxManage list hostonlyifs
    foreach ($line in $interfaces) {
        if ($line -match '^Name:\s+(.+)$') {
            return $Matches[1].Trim()
        }
    }

    throw "No VirtualBox host-only adapter found. Run setup-hostonly.ps1 first."
}

$vboxManage = Resolve-VBoxManage -CandidatePath $VBoxManagePath

if (-not $HostOnlyAdapter) {
    $HostOnlyAdapter = Get-FirstHostOnlyAdapter -VBoxManage $vboxManage
}

if ($IsoPath -and -not (Test-Path -LiteralPath $IsoPath)) {
    throw "ISO path does not exist: $IsoPath"
}

$existingVms = & $vboxManage list vms
if ($existingVms -match ('"' + [regex]::Escape($Name) + '"')) {
    throw "A VirtualBox VM named '$Name' already exists."
}

$vmRoot = Join-Path $env:USERPROFILE "VirtualBox VMs"
$vmDir = Join-Path $vmRoot $Name
$diskPath = Join-Path $vmDir "$Name.vdi"

Write-Host "Creating VM '$Name'..."
& $vboxManage createvm --name $Name --ostype Ubuntu_64 --register

Write-Host "Configuring CPU, memory, graphics, boot order, and nested virtualization..."
& $vboxManage modifyvm $Name `
    --memory $MemoryMb `
    --cpus $Cpus `
    --vram 64 `
    --graphicscontroller vmsvga `
    --boot1 dvd `
    --boot2 disk `
    --boot3 none `
    --boot4 none `
    --nested-hw-virt on `
    --clipboard bidirectional `
    --draganddrop bidirectional `
    --audio-driver none `
    --usb on

Write-Host "Configuring NAT plus host-only networking..."
& $vboxManage modifyvm $Name --nic1 nat
& $vboxManage modifyvm $Name --nic2 hostonly --host-only-adapter2 $HostOnlyAdapter

Write-Host "Creating $DiskMb MB disk at $diskPath..."
& $vboxManage createmedium disk --filename $diskPath --size $DiskMb --format VDI

Write-Host "Attaching storage controllers and disk..."
& $vboxManage storagectl $Name --name "SATA" --add sata --controller IntelAhci
& $vboxManage storageattach $Name --storagectl "SATA" --port 0 --device 0 --type hdd --medium $diskPath
& $vboxManage storagectl $Name --name "IDE" --add ide

if ($IsoPath) {
    $resolvedIso = (Resolve-Path -LiteralPath $IsoPath).Path
    Write-Host "Attaching ISO $resolvedIso"
    & $vboxManage storageattach $Name --storagectl "IDE" --port 0 --device 0 --type dvddrive --medium $resolvedIso
} else {
    Write-Host "No ISO was provided. Attach an Ubuntu ISO before starting the VM."
    & $vboxManage storageattach $Name --storagectl "IDE" --port 0 --device 0 --type dvddrive --medium emptydrive
}

Write-Host ""
Write-Host "Created '$Name'."
Write-Host "Host-only adapter: $HostOnlyAdapter"
Write-Host "Disk: $diskPath"
