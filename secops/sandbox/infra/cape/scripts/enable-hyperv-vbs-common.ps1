[CmdletBinding()]
param(
    [switch]$Reboot,
    [switch]$EnableVbs
)

$ErrorActionPreference = "Stop"

function Assert-Administrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this script from an elevated PowerShell session."
    }
}

function Enable-OptionalFeatureIfPresent {
    param([string]$FeatureName)

    $feature = Get-WindowsOptionalFeature -Online -FeatureName $FeatureName -ErrorAction SilentlyContinue
    if ($null -eq $feature) {
        Write-Host "Feature not present: $FeatureName"
        return
    }

    if ($feature.State -ne "Enabled") {
        Write-Host "Enabling feature: $FeatureName"
        Enable-WindowsOptionalFeature -Online -FeatureName $FeatureName -NoRestart | Out-Null
    } else {
        Write-Host "Feature already enabled: $FeatureName"
    }
}

Assert-Administrator

Write-Host "Restoring Microsoft hypervisor launch at boot."
bcdedit /set hypervisorlaunchtype auto | Out-Host

Enable-OptionalFeatureIfPresent -FeatureName "VirtualMachinePlatform"
Enable-OptionalFeatureIfPresent -FeatureName "Windows-Hypervisor-Platform"

if ($EnableVbs) {
    Write-Host "Re-enabling VBS and memory-integrity policy registry values."
    New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -Force | Out-Null
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -Name "EnableVirtualizationBasedSecurity" -Type DWord -Value 1

    New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -Force | Out-Null
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -Name "Enabled" -Type DWord -Value 1
}

Write-Host ""
Write-Host "Done. Reboot Windows for changes to take effect."

if ($Reboot) {
    Write-Host "Rebooting in 15 seconds..."
    shutdown /r /t 15 /c "Rebooting to restore common Hyper-V/VBS settings"
}
