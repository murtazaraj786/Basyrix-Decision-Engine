$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\..\src\browser_discovery.ps1" -TestFixtures
function Assert-Equal($actual, $expected, $label) {
    if ($actual -ne $expected) { throw "Fixture failed: $label" }
}
$dir = Join-Path ([IO.Path]::GetTempPath()) ("shield-browser-fixture-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $fixture = Join-Path $dir 'chrome.exe'
    [IO.File]::WriteAllText($fixture,'not executable; discovery only')
    Assert-Equal (Test-LocalBrowserPath $fixture @('chrome.exe')) $true 'known executable path candidate'
    Assert-Equal (Test-LocalBrowserPath ('"' + $fixture + '"') @('chrome.exe')) $true 'quoted App Paths'
    Assert-Equal (Test-LocalBrowserPath $fixture @('msedge.exe')) $false 'wrong executable name'
    Assert-Equal (Test-LocalBrowserPath "$fixture --flag" @('chrome.exe')) $false 'command line'
    Assert-Equal (Test-LocalBrowserPath "$dir\..\chrome.exe" @('chrome.exe')) $false 'traversal'
    Assert-Equal (Test-LocalBrowserPath '\\localhost\share\chrome.exe' @('chrome.exe')) $false 'UNC'
    Assert-Equal (Test-LocalBrowserPath ($fixture + ':stream') @('chrome.exe')) $false 'alternate stream'
    Assert-Equal (Test-LocalBrowserPath "$dir\brave.exe" @('brave.exe')) $false 'missing'
    Assert-Equal (Test-LocalBrowserPath 'chrome.exe' @('chrome.exe')) $false 'relative path'
    $target = Join-Path $dir 'target'
    New-Item -ItemType Directory -Path $target | Out-Null
    [IO.File]::WriteAllText((Join-Path $target 'chrome.exe'),'not executable')
    $link = Join-Path $dir 'link'
    New-Item -ItemType Junction -Path $link -Target $target | Out-Null
    Assert-Equal (Test-LocalBrowserPath (Join-Path $link 'chrome.exe') @('chrome.exe')) $false 'reparse ancestor'
    $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $stagingScript = Get-Content -LiteralPath "$PSScriptRoot\..\src\browser_staging_directory.ps1" -Raw
    $result = @{path=$dir} | ConvertTo-Json -Compress | & $shell -NoProfile -NonInteractive -Command $stagingScript
    Assert-Equal $LASTEXITCODE 0 'local staging directory accepted'
    Assert-Equal $result 'local' 'staging validates directory'
    $ErrorActionPreference = 'Continue'
    $null = @{path=$link} | ConvertTo-Json -Compress | & $shell -NoProfile -NonInteractive -Command $stagingScript 2>$null
    $status = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($status -eq 0) { throw 'Fixture failed: staging reparse ancestor' }
    [IO.Directory]::Delete($link)
    Assert-Equal ([IO.File]::ReadAllText($fixture)) 'not executable; discovery only' 'no fixture mutation'
    Write-Output '14 local path/discovery/staging safety assertions passed.'
} finally { Remove-Item -LiteralPath $dir -Recurse -Force }
