param(
    [string]$EnvironmentFile = '.env',
    [string]$SampleName = 'simulated-suspicious-script'
)

. "$PSScriptRoot/common.ps1"

$envMap = Get-EnvMap -EnvironmentFile $EnvironmentFile
$resourceGroup = Require-Value -Map $envMap -Key 'AZURE_RESOURCE_GROUP'

Write-Host "Starting safe detonation simulation for sample: $SampleName"
Write-Host 'This script does not execute malware. It only demonstrates workflow markers.'

# TODO: Trigger an isolated detonation VM job in your orchestrator.
# TODO: Capture process/network/file telemetry from EDR and Sysmon.
# TODO: Attach incident metadata in Sentinel.

Write-Host "Simulation complete. Correlate events in Log Analytics for resource group: $resourceGroup"
