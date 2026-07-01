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

& (Join-Path $PSScriptRoot "create-cape-host-vm.ps1") -Name $VmName
& (Join-Path $PSScriptRoot "start-cape-host-unattended.ps1") -VmName $VmName

Write-Host ""
Write-Host "Known-good baseline requested."
Write-Host "Ubuntu: 24.04.4 LTS Server"
Write-Host "User: capeadmin"
Write-Host "Password: CapeLab2026"
Write-Host "SSH port: 2222"
Write-Host "Next: .\infra\cape\scripts\wait-cape-host-ready.ps1"
