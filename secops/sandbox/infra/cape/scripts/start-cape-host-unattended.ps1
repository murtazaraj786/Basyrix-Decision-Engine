[CmdletBinding()]
param(
    [string]$VmName = "cape-host-ubuntu",
    [string]$IsoUrl = "https://releases.ubuntu.com/24.04.4/ubuntu-24.04.4-live-server-amd64.iso",
    [string]$ChecksumUrl = "https://releases.ubuntu.com/24.04.4/SHA256SUMS",
    [string]$IsoPath = "",
    [string]$User = "capeadmin",
    [string]$Password = "CapeLab2026",
    [string]$FullName = "CAPE Admin",
    [string]$Hostname = "cape-host",
    [string]$TimeZone = "Europe/London",
    [string]$VBoxManagePath = "",
    [int]$SshHostPort = 2222,
    [bool]$OfflineInstall = $true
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

$repoCapeRoot = Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")
$localDir = Join-Path $repoCapeRoot ".local"
$isoDir = Join-Path $localDir "iso"
$credentialPath = Join-Path $localDir "cape-host-credentials.txt"
$passwordFile = Join-Path $localDir "cape-host-password.txt"
$sshKeyPath = Join-Path $localDir "cape-host-ed25519"
$scriptTemplatePath = Join-Path $localDir "ubuntu_autoinstall_user_data_cape"

New-Item -ItemType Directory -Force -Path $isoDir | Out-Null

if (-not $IsoPath) {
    $IsoPath = Join-Path $isoDir (Split-Path -Leaf $IsoUrl)
}

if (-not (Test-Path -LiteralPath $IsoPath)) {
    Write-Host "Downloading $IsoUrl"
    Write-Host "Destination: $IsoPath"
    Start-BitsTransfer -Source $IsoUrl -Destination $IsoPath
} else {
    Write-Host "Using existing ISO: $IsoPath"
}

$checksumPath = Join-Path $isoDir (Split-Path -Leaf $ChecksumUrl)
Write-Host "Downloading checksums from $ChecksumUrl"
if (Test-Path -LiteralPath $checksumPath) {
    Remove-Item -LiteralPath $checksumPath -Force
}
Start-BitsTransfer -Source $ChecksumUrl -Destination $checksumPath

$isoFileName = Split-Path -Leaf $IsoPath
$checksumLine = Get-Content -LiteralPath $checksumPath | Where-Object { $_ -match [regex]::Escape($isoFileName) } | Select-Object -First 1
if (-not $checksumLine) {
    throw "Could not find checksum for $isoFileName in $checksumPath"
}

$expectedHash = ($checksumLine -split '\s+')[0].ToUpperInvariant()
$actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $IsoPath).Hash.ToUpperInvariant()
if ($actualHash -ne $expectedHash) {
    throw "ISO checksum mismatch for $isoFileName. Expected $expectedHash but got $actualHash."
}

Write-Host "Verified ISO SHA256: $actualHash"

$vboxManage = Resolve-VBoxManage -CandidatePath $VBoxManagePath

if (-not (Test-Path -LiteralPath $sshKeyPath)) {
    $keygenCommand = 'ssh-keygen -t ed25519 -N "" -f "' + $sshKeyPath + '" -C "' + $User + '@' + $VmName + '"'
    cmd.exe /c $keygenCommand | Out-Null
}

$publicKey = (Get-Content -Raw "$sshKeyPath.pub").Trim()
$baseTemplatePath = "C:\Program Files\Oracle\VirtualBox\UnattendedTemplates\ubuntu_autoinstall_user_data"
$baseTemplate = Get-Content -Raw -LiteralPath $baseTemplatePath
$lateCommands = @"
    - curtin in-target --target=/target -- mkdir -p /home/$User/.ssh
    - curtin in-target --target=/target -- sh -c 'printf "%s\n" "$publicKey" > /home/$User/.ssh/authorized_keys'
    - curtin in-target --target=/target -- chown -R ${User}:${User} /home/$User/.ssh
    - curtin in-target --target=/target -- chmod 700 /home/$User/.ssh
    - curtin in-target --target=/target -- chmod 600 /home/$User/.ssh/authorized_keys
"@
$customTemplate = $baseTemplate -replace "  apt:\r?\n    fallback: offline-install\r?\n", "  apt:`n    fallback: offline-install`n    geoip: false`n"
$customTemplate = $customTemplate -replace "  # Custom Commands\.\r?\n  late-commands:\r?\n", "  ssh:`n    install-server: true`n    allow-pw: true`n    authorized-keys:`n      - $publicKey`n`n  # Custom Commands.`n  late-commands:`n`n$lateCommands`n"
Set-Content -LiteralPath $scriptTemplatePath -Value $customTemplate

Set-Content -LiteralPath $passwordFile -Value $Password -NoNewline
Set-Content -LiteralPath $credentialPath -Value @"
VM: $VmName
User: $User
Password: $Password
SSH: ssh -i $sshKeyPath $User@localhost -p $SshHostPort
"@

Write-Host "Credentials written to $credentialPath"

Write-Host "Ensuring NAT SSH port forwarding is set on host port $SshHostPort..."
try {
    & $vboxManage modifyvm $VmName --natpf1 delete "ssh"
} catch {
    # Port-forwarding rule may not exist yet.
}
& $vboxManage modifyvm $VmName --natpf1 "ssh,tcp,127.0.0.1,$SshHostPort,,22"

if ($OfflineInstall) {
    Write-Host "Temporarily disconnecting NAT link for offline install; wait-cape-host-ready.ps1 reconnects it."
    & $vboxManage modifyvm $VmName --cable-connected1 off
}

Write-Host "Preparing unattended Ubuntu install..."
& $vboxManage unattended install $VmName `
    --iso=$IsoPath `
    --user=$User `
    --user-password-file=$passwordFile `
    --admin-password-file=$passwordFile `
    --full-user-name=$FullName `
    --hostname="$Hostname.local" `
    --locale=en_GB `
    --country=GB `
    --time-zone=$TimeZone `
    --package-selection-adjustment=minimal `
    --script-template=$scriptTemplatePath `
    --start-vm=headless

Write-Host ""
Write-Host "Unattended install started headlessly."
Write-Host "Credentials: $credentialPath"
Write-Host "After first boot, SSH should be available with: ssh $User@localhost -p $SshHostPort"
