#requires -Version 7.4
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$module = Import-Module (Join-Path $PSScriptRoot '../windows/clamav.psm1') -PassThru
$fixtureDir = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($fixtureDir)
try {
    $engine = [string] (Get-Command -Name clamscan -CommandType Application | Select-Object -First 1).Source
    $marker = [Text.Encoding]::UTF8.GetBytes('Basyrix harmless standalone antivirus integration fixture v1')
    $other = [Text.Encoding]::UTF8.GetBytes('Basyrix benign control; no test marker')
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($marker)).ToLowerInvariant()
    $signature = Join-Path $fixtureDir 'shield-ci.hsb'
    [IO.File]::WriteAllText($signature, ("${hash}:" + $marker.Length + ":Shield.CI.Harmless`n"))
    & $module {
        param($engine, $signature, $marker, $other)
        $detected = Invoke-ClamEngine -Engine $engine -Database $signature -Bytes $marker -Fixture
        if ($detected.status -ne 'detected') { throw "Harmless signature was not detected: $($detected.reason)" }
        $negative = Invoke-ClamEngine -Engine $engine -Database $signature -Bytes $other -Fixture
        if ($negative.status -ne 'no_match') { throw "Benign control did not scan: $($negative.reason)" }
        $missing = Invoke-ClamEngine -Engine $engine -Database "$signature.missing" -Bytes $other -Fixture
        if ($missing.status -ne 'incomplete') { throw 'Missing database must not produce no_match' }
        $limit = ConvertFrom-ClamScanResult 1 'stdin: Heuristics.Limits.Exceeded.MaxScanSize FOUND' ''
        if ($limit.status -ne 'incomplete') { throw 'Engine limit must be incomplete' }
        foreach ($out in @('', 'stdin: OK (skipped)', "stdin: OK`nWARNING: file skipped")) {
            if ((ConvertFrom-ClamScanResult 0 $out '').status -ne 'incomplete') {
                throw 'Unexpected output must not produce no_match'
            }
        }
        if ((ConvertFrom-ClamScanResult 0 'stdin: OK' 'database warning').status -ne 'incomplete') {
            throw 'Warnings must not produce no_match'
        }
    } $engine $signature $marker $other
    & pwsh -NoProfile -File (Join-Path $PSScriptRoot '../windows/scan.ps1') -LiteralPath /tmp/fixture
    if ($LASTEXITCODE -ne 2) { throw 'Standalone command must reject unsupported Linux use' }
    Write-Output 'ClamAV fixture and fail-closed tests passed'
}
finally {
    [IO.Directory]::Delete($fixtureDir, $true)
}
exit 0
