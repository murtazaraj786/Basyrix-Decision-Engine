[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$IsoPath,

    [string]$HostName = "127.0.0.1",
    [int]$Port = 2222,
    [string]$User = "capeadmin",
    [string]$Password = "CapeLab2026",
    [string]$HostKey = "SHA256:kPbqsq+YSoULEmW0FzA5VH1tN36tzYeitj/U6Zl5cmk",
    [string]$RemoteIsoPath = "/home/capeadmin/Win10_22H2_English_x64.iso",
    [string]$RemoteWorkDir = "/home/capeadmin/cape-local",
    [string]$ProductKey = "VK7JG-NPHTM-C97JM-9MPGT-3V66T",
    [string]$AdditionsIsoPath,
    [switch]$InstallAdditions,
    [switch]$SkipHashCheck,
    [switch]$CopyOnly
)

$ErrorActionPreference = "Stop"

$knownHashes = @{
    "A6F470CA6D331EB353B815C043E327A347F594F37FF525F17764738FE812852E" = "Windows 10 22H2 English 64-bit"
    "EDC53C5C5FE6926DEA23FC3E884FBCF78CC2B9E76364BE968F806FC6D42B59D2" = "Windows 10 22H2 English International 64-bit"
}

if (-not (Test-Path -LiteralPath $IsoPath -PathType Leaf)) {
    throw "ISO not found: $IsoPath"
}

$repoCapePath = Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")
$plink = Join-Path $repoCapePath ".local\bin\plink.exe"
$pscp = Join-Path $repoCapePath ".local\bin\pscp.exe"

if (-not (Test-Path -LiteralPath $plink -PathType Leaf)) {
    throw "plink.exe not found: $plink"
}

if (-not (Test-Path -LiteralPath $pscp -PathType Leaf)) {
    throw "pscp.exe not found: $pscp"
}

if (-not $SkipHashCheck) {
    $hash = (Get-FileHash -LiteralPath $IsoPath -Algorithm SHA256).Hash.ToUpperInvariant()
    if (-not $knownHashes.ContainsKey($hash)) {
        $known = ($knownHashes.Keys | Sort-Object) -join "`n  "
        throw "ISO SHA256 was not one of the expected Microsoft Windows 10 22H2 hashes.`nActual: $hash`nExpected:`n  $known`nUse -SkipHashCheck only if you intentionally chose another official Windows 10 language/architecture."
    }
    Write-Host "Verified ISO: $($knownHashes[$hash])"
}

Write-Host "Copying ISO to Ubuntu CAPE host: $RemoteIsoPath"
& $pscp -batch -P $Port -l $User -pw $Password -hostkey $HostKey $IsoPath "${HostName}:$RemoteIsoPath"
if ($LASTEXITCODE -ne 0) {
    throw "pscp failed with exit code $LASTEXITCODE"
}

Write-Host "Copying Windows install helper to Ubuntu CAPE host."
& $plink -batch -ssh -P $Port -l $User -pw $Password -hostkey $HostKey $HostName "mkdir -p '$RemoteWorkDir/scripts'"
if ($LASTEXITCODE -ne 0) {
    throw "plink mkdir failed with exit code $LASTEXITCODE"
}

& $pscp -batch -P $Port -l $User -pw $Password -hostkey $HostKey (Join-Path $PSScriptRoot "install-win10-cape-from-iso.sh") "${HostName}:$RemoteWorkDir/scripts/install-win10-cape-from-iso.sh"
if ($LASTEXITCODE -ne 0) {
    throw "pscp helper copy failed with exit code $LASTEXITCODE"
}

$prepCommand = "sed -i 's/\r$//' '$RemoteWorkDir/scripts/install-win10-cape-from-iso.sh' && chmod +x '$RemoteWorkDir/scripts/install-win10-cape-from-iso.sh'"
& $plink -batch -ssh -P $Port -l $User -pw $Password -hostkey $HostKey $HostName $prepCommand
if ($LASTEXITCODE -ne 0) {
    throw "remote helper prep failed with exit code $LASTEXITCODE"
}

if ($CopyOnly) {
    Write-Host "Copy complete. Skipped install because -CopyOnly was set."
    return
}

Write-Host "Starting unattended Windows 10 install in nested VirtualBox VM."
$installEnv = @(
    "ISO_PATH='$RemoteIsoPath'"
    "PRODUCT_KEY='$ProductKey'"
)

if ($InstallAdditions) {
    $installEnv += "INSTALL_ADDITIONS='1'"
}

if ($AdditionsIsoPath) {
    $installEnv += "ADDITIONS_ISO_PATH='$AdditionsIsoPath'"
}

$installCommand = "cd '$RemoteWorkDir' && $($installEnv -join ' ') ./scripts/install-win10-cape-from-iso.sh"
& $plink -batch -ssh -P $Port -l $User -pw $Password -hostkey $HostKey $HostName $installCommand
if ($LASTEXITCODE -ne 0) {
    throw "remote Windows install failed with exit code $LASTEXITCODE"
}
