[CmdletBinding()]
param(
    [string]$VmName = "cape-host-ubuntu",
    [string]$User = "capeadmin",
    [string]$Password = "CapeLab2026",
    [int]$Port = 2222,
    [int]$TimeoutMinutes = 45
)

$ErrorActionPreference = "Stop"

$repoCapeRoot = Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")
$localDir = Join-Path $repoCapeRoot ".local"
$keyPath = Join-Path $localDir "cape-host-ed25519"
$knownHostsPath = Join-Path $localDir "known_hosts-known-good"
$plinkPath = Join-Path $localDir "bin\plink.exe"
$vboxManage = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

$deadline = (Get-Date).AddMinutes($TimeoutMinutes)

while ((Get-Date) -lt $deadline) {
    $info = & $vboxManage showvminfo $VmName --machinereadable
    $state = ($info | Select-String 'VMState=').ToString()

    if ($state -match 'poweroff|saved') {
        Write-Host "VM is not running; starting it..."
        & $vboxManage modifyvm $VmName --cable-connected1 on | Out-Null
        & $vboxManage startvm $VmName --type headless | Out-Null
        Start-Sleep -Seconds 30
    } else {
        & $vboxManage controlvm $VmName setlinkstate1 on 2>$null
    }

    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    if (Test-Path -LiteralPath $plinkPath) {
        $fingerprintOutput = & $plinkPath -batch -v -ssh -P $Port -l $User -pw $Password 127.0.0.1 "id" 2>&1 | Out-String
        $fingerprint = $null
        if ($fingerprintOutput -match 'SHA256:[^\s]+') {
            $fingerprint = $Matches[0]
        }

        if ($fingerprint) {
            $result = & $plinkPath -batch -ssh -P $Port -l $User -pw $Password -hostkey $fingerprint 127.0.0.1 "id && lsb_release -a" 2>&1
            $sshExitCode = $LASTEXITCODE
        } else {
            $result = $fingerprintOutput
            $sshExitCode = 1
        }
    } else {
        $result = ssh `
            -o BatchMode=no `
            -o ConnectTimeout=8 `
            -o StrictHostKeyChecking=no `
            -o UserKnownHostsFile="$knownHostsPath" `
            -p $Port `
            "$User@127.0.0.1" `
            "id && lsb_release -a" 2>&1
        $sshExitCode = $LASTEXITCODE
    }
    $ErrorActionPreference = $previousErrorActionPreference

    if ($sshExitCode -eq 0 -and ($result | Out-String) -match 'uid=') {
        $result
        Write-Host ""
        Write-Host "CAPE host SSH is ready."
        exit 0
    }

    Write-Host "$(Get-Date -Format HH:mm:ss) waiting for installed Ubuntu SSH..."
    Start-Sleep -Seconds 30
}

throw "Timed out waiting for SSH to become ready."
