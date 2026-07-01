[CmdletBinding()]
param(
    [string]$VmName = "cape-host-ubuntu",
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$vboxManage = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
if (-not (Test-Path -LiteralPath $vboxManage)) {
    $cmd = Get-Command VBoxManage -ErrorAction SilentlyContinue
    if (-not $cmd) {
        throw "VBoxManage was not found."
    }
    $vboxManage = $cmd.Source
}

$repoCapeRoot = Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")
$isoPath = Join-Path $repoCapeRoot ".local\iso\ubuntu-24.04.4-live-server-amd64.iso"

if (-not (Test-Path -LiteralPath $isoPath)) {
    throw "Ubuntu ISO not found: $isoPath. Run start-cape-host-unattended.ps1 once to download and verify it."
}

$existing = & $vboxManage list vms
if ($existing -match ('"' + [regex]::Escape($VmName) + '"')) {
    if (-not $Force) {
        throw "VM '$VmName' already exists. Re-run with -Force to delete and recreate it."
    }

    Write-Host "Deleting existing VM '$VmName'..."
    $info = & $vboxManage showvminfo $VmName --machinereadable
    if ($info -match 'VMState="running"') {
        & $vboxManage controlvm $VmName poweroff
        Start-Sleep -Seconds 3
    }
    & $vboxManage unregistervm $VmName --delete
}

& (Join-Path $PSScriptRoot "create-cape-host-vm.ps1") -Name $VmName -IsoPath $isoPath
& $vboxManage modifyvm $VmName --boot1 dvd --boot2 disk --boot3 none --boot4 none
& $vboxManage modifyvm $VmName --natpf1 "ssh,tcp,127.0.0.1,2222,,22"

Write-Host ""
Write-Host "Manual Ubuntu Server install VM is ready."
Write-Host "VM: $VmName"
Write-Host "ISO: $isoPath"
Write-Host "User to create: capeadmin"
Write-Host "Password to use: CapeLab2026"
Write-Host "Install OpenSSH server: yes"
Write-Host "SSH after install: ssh capeadmin@127.0.0.1 -p 2222"
