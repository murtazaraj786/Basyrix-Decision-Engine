[CmdletBinding()]
param(
    [switch]$Reboot,
    [string]$LogPath = ""
)

$ErrorActionPreference = "Stop"

if (-not $LogPath) {
    $repoCapePath = Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")
    $localPath = Join-Path $repoCapePath ".local"
    New-Item -Path $localPath -ItemType Directory -Force | Out-Null
    $LogPath = Join-Path $localPath "disable-hyperv-vbs.log"
}

Start-Transcript -Path $LogPath -Append | Out-Null

try {

function Assert-Administrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Run this script from an elevated PowerShell session."
    }
}

function Disable-OptionalFeatureIfPresent {
    param([string]$FeatureName)

    $feature = Get-WindowsOptionalFeature -Online -FeatureName $FeatureName -ErrorAction SilentlyContinue
    if ($null -eq $feature) {
        Write-Host "Feature not present: $FeatureName"
        return
    }

    if ($feature.State -eq "Enabled") {
        Write-Host "Disabling feature: $FeatureName"
        Disable-WindowsOptionalFeature -Online -FeatureName $FeatureName -NoRestart | Out-Null
    } else {
        Write-Host "Feature already $($feature.State): $FeatureName"
    }
}

Assert-Administrator

Write-Host "Disabling Microsoft hypervisor launch at boot."
bcdedit /set hypervisorlaunchtype off | Out-Host

Disable-OptionalFeatureIfPresent -FeatureName "Microsoft-Hyper-V-All"
Disable-OptionalFeatureIfPresent -FeatureName "VirtualMachinePlatform"
Disable-OptionalFeatureIfPresent -FeatureName "Windows-Hypervisor-Platform"
Disable-OptionalFeatureIfPresent -FeatureName "HypervisorPlatform"

Write-Host "Disabling VBS and memory-integrity policy registry values where present."
New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -Name "EnableVirtualizationBasedSecurity" -Type DWord -Value 0
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" -Name "RequirePlatformSecurityFeatures" -Type DWord -Value 0

New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" -Name "EnableVirtualizationBasedSecurity" -Type DWord -Value 0
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" -Name "RequirePlatformSecurityFeatures" -Type DWord -Value 0
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" -Name "HVCIMATRequired" -Type DWord -Value 0

New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -Name "Enabled" -Type DWord -Value 0

New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LsaCfgFlags" -Type DWord -Value 0

Write-Host ""
Write-Host "Done. Reboot Windows before retrying nested VirtualBox."
Write-Host "This can affect WSL2, Docker Desktop, Hyper-V VMs, Credential Guard, and memory integrity while disabled."

if ($Reboot) {
    Write-Host "Rebooting in 15 seconds..."
    shutdown /r /t 15 /c "Rebooting to disable Hyper-V/VBS for VirtualBox nested virtualization"
}
} finally {
    Stop-Transcript | Out-Null
}
