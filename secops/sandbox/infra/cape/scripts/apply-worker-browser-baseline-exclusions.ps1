$ErrorActionPreference = 'Stop'

$capeDir = 'C:\CAPE'
New-Item -ItemType Directory -Path $capeDir -Force | Out-Null

$signatures = @(
    'stealth_network',
    'antivm_checks_available_memory',
    'queries_keyboard_layout',
    'antidebug_setunhandledexceptionfilter',
    'stealth_timeout',
    'language_check_registry',
    'privilege_elevation_check',
    'registers_vectored_exception_handler',
    'creates_suspended_process',
    'reads_memory_remote_process',
    'enumerates_running_processes',
    'antisandbox_unhook',
    'query_fips_reconnaissance',
    'mountpoints_volume_discovery',
    'discover_registry_mount_points',
    'deletes_executed_files'
)

$lowSignal = @('network_icmp')

$infraPrefixes = @(
    '4.207.',
    '4.208.',
    '20.',
    '52.112.',
    '52.120.',
    '52.123.',
    '52.168.',
    '52.178.',
    '52.182.',
    '13.89.',
    '51.105.',
    '51.116.',
    '104.99.',
    '104.208.',
    '135.233.',
    '135.236.',
    '57.128.',
    '57.153.',
    '150.171.',
    '204.79.197.',
    '172.211.',
    '140.248.',
    '48.192.',
    '48.200.',
    '48.209.',
    '168.63.129.',
    '169.254.169.',
    '40.126.',
    '64.233.',
    '142.250.',
    '142.251.',
    '192.178.',
    '108.177.',
    '172.217.',
    '216.239.',
    '216.58.',
    '34.104.',
    '34.143.',
    '2.18.',
    '2.19.',
    '2.21.',
    '23.33.',
    '23.220.',
    '72.145.',
    '72.153.',
    '84.53.',
    '92.122.',
    '88.221.',
    '104.85.',
    '104.97.',
    '18.239.'
)

$payload = [ordered]@{
    signatureExclusions = $signatures
    lowSignalSignatures = $lowSignal
    infrastructureIpPrefixes = $infraPrefixes
}

$jsonPath = Join-Path $capeDir 'browser-baseline-exclusions.json'
$txtPath = Join-Path $capeDir 'browser-baseline-excluded-signatures.txt'

$payload | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $jsonPath -Encoding ASCII
$signatures | Set-Content -LiteralPath $txtPath -Encoding ASCII

Write-Output "Installed worker browser baseline exclusions:"
Write-Output $jsonPath
Write-Output $txtPath
