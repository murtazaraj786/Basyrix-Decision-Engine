#requires -Version 7.4
[CmdletBinding()]
param([Parameter(Mandatory)] [string] $LiteralPath)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'clamav.psm1')
$result = Invoke-ShieldAntivirusScan -Path $LiteralPath
$result | ConvertTo-Json -Compress
switch ($result.status) {
    'no_match' { exit 0 }
    'detected' { exit 1 }
    default { exit 2 }
}
