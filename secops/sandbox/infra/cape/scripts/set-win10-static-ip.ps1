#!/usr/bin/env pwsh
<#
.SYNOPSIS
Configure static IP on win10-cape guest from Ubuntu CAPE host
.DESCRIPTION
Uses VBoxManage guestcontrol to set static IP 192.168.56.101/24 on win10-cape
.PARAMETER CapeAdminPassword
SSH password for capeadmin on CAPE host (default: CapeLab2026)
#>
param(
    [string]$CapeAdminPassword = 'CapeLab2026'
)

$ErrorActionPreference = 'Stop'

$plinkPath = Join-Path $PSScriptRoot '..\..\.local\bin\plink.exe'
if (-not (Test-Path $plinkPath)) {
    Write-Error "plink.exe not found at $plinkPath"
    exit 1
}

$sshCmd = '
# Get network adapter names
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
if ($adapters.Count -eq 0) {
    Write-Error "No active network adapters found"
    exit 1
}
$adapter = $adapters[0]
Write-Host "Configuring adapter: $($adapter.Name)"

# Remove any existing IP configuration
$ipConfig = Get-NetIPAddress -InterfaceIndex $adapter.IfIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
if ($ipConfig) {
    Remove-NetIPAddress -InterfaceIndex $adapter.IfIndex -AddressFamily IPv4 -Confirm:$false
}

# Set static IP
New-NetIPAddress -InterfaceIndex $adapter.IfIndex `
    -IPAddress 192.168.56.101 `
    -PrefixLength 24 `
    -DefaultGateway 192.168.56.1 | Out-Null

# Set DNS
Set-DnsClientServerAddress -InterfaceIndex $adapter.IfIndex `
    -ServerAddresses @("8.8.8.8", "8.8.4.4") | Out-Null

Write-Host "Static IP configured: 192.168.56.101/24"
ipconfig /all
'

Write-Host "Configuring static IP on win10-cape guest..."
Write-Host "Running PowerShell script on guest via guestcontrol..."

& $plinkPath `
    -batch `
    -ssh -P 2222 `
    -l capeadmin -pw $CapeAdminPassword `
    -hostkey "SHA256:kPbqsq+YSoULEmW0FzA5VH1tN36tzYeitj/U6Zl5cmk" `
    127.0.0.1 `
    "VBoxManage guestcontrol win10-cape run --username capeuser --password CapeGuest2026 -- powershell.exe -NoProfile -Command `"$sshCmd`""

if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ Static IP configuration complete"
} else {
    Write-Host "❌ Failed to configure static IP (guest may not be ready yet)"
    exit 1
}
