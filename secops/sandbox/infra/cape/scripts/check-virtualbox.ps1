[CmdletBinding()]
param(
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

$vboxManage = Resolve-VBoxManage -CandidatePath $VBoxManagePath

Write-Host "VBoxManage: $vboxManage"
Write-Host ""

Write-Host "Version"
& $vboxManage --version
Write-Host ""

Write-Host "Host-only interfaces"
& $vboxManage list hostonlyifs
Write-Host ""

Write-Host "Registered VMs"
& $vboxManage list vms
