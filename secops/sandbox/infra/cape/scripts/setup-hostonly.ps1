[CmdletBinding()]
param(
    [string]$HostIp = "192.168.56.1",
    [string]$Netmask = "255.255.255.0",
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
$existing = & $vboxManage list hostonlyifs
$interfaceName = $null

foreach ($line in $existing) {
    if ($line -match '^Name:\s+(.+)$') {
        $interfaceName = $Matches[1].Trim()
        break
    }
}

if (-not $interfaceName) {
    Write-Host "Creating VirtualBox host-only interface..."
    $created = & $vboxManage hostonlyif create
    foreach ($line in $created) {
        if ($line -match "'([^']+)'") {
            $interfaceName = $Matches[1]
            break
        }
    }
}

if (-not $interfaceName) {
    throw "Could not determine host-only interface name."
}

Write-Host "Configuring host-only interface '$interfaceName' as $HostIp/$Netmask"
& $vboxManage hostonlyif ipconfig $interfaceName --ip $HostIp --netmask $Netmask

Write-Host "Disabling VirtualBox DHCP server for host-only network, if present."
& $vboxManage dhcpserver modify --interface $interfaceName --disable 2>$null

Write-Host ""
Write-Host "Done. Attach the Ubuntu CAPE host VM to '$interfaceName' and use static guest addresses."
