param([switch]$TestFixtures)
$ErrorActionPreference = 'Stop'
# Read-only candidate discovery; no path is executed, and nothing is read from browser profiles.
function Test-LocalBrowserPath([string]$candidate, [string[]]$names) {
    if (-not $candidate -or $candidate.Length -gt 1024) { return $false }
    $candidate = [Environment]::ExpandEnvironmentVariables($candidate.Trim())
    if ($candidate.StartsWith('"') -and $candidate.EndsWith('"')) {
        $candidate = $candidate.Substring(1, $candidate.Length - 2)
    }
    # Reject UNC/device paths, control characters, command lines, alternate streams and dot segments.
    if ($candidate -notmatch '^[A-Za-z]:\\[^:"<>|?*\x00-\x1f]+$' -or
        $candidate -match '(^|\\)\.{1,2}(\\|$)' -or $candidate.Contains('/')) { return $false }
    try {
        $path = [IO.Path]::GetFullPath($candidate)
        if ($path -ne $candidate -or $names -notcontains [IO.Path]::GetFileName($path)) { return $false }
        if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($path)).DriveType -ne [IO.DriveType]::Fixed) { return $false }
        # Do not follow junctions/symlinks, including a reparse point in an ancestor directory.
        $ancestors = [Collections.Generic.Stack[string]]::new()
        $cursor = $path
        while ($cursor) {
            $ancestors.Push($cursor)
            $cursor = [IO.Path]::GetDirectoryName($cursor)
        }
        foreach ($cursor in $ancestors) {
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
            if ($cursor -eq $path -and $item.PSIsContainer) { return $false }
        }
        return $true
    } catch { return $false }
}
if ($TestFixtures) { return }

$catalog = @(
    @{id='chrome'; names=@('chrome.exe'); titles=@('Google Chrome'); suffixes=@('Google\Chrome\Application\chrome.exe','Google\Chrome Beta\Application\chrome.exe','Google\Chrome Dev\Application\chrome.exe','Google\Chrome SxS\Application\chrome.exe')},
    @{id='edge'; names=@('msedge.exe'); titles=@('Microsoft Edge','Microsoft Edge Beta','Microsoft Edge Dev'); suffixes=@('Microsoft\Edge\Application\msedge.exe','Microsoft\Edge Beta\Application\msedge.exe','Microsoft\Edge Dev\Application\msedge.exe','Microsoft\Edge SxS\Application\msedge.exe')},
    @{id='brave'; names=@('brave.exe'); titles=@('Brave','Brave Browser'); suffixes=@('BraveSoftware\Brave-Browser\Application\brave.exe')},
    @{id='vivaldi'; names=@('vivaldi.exe'); titles=@('Vivaldi'); suffixes=@('Vivaldi\Application\vivaldi.exe')},
    @{id='opera'; names=@('opera.exe','launcher.exe'); titles=@('Opera Stable','Opera','Opera GX Stable','Opera GX'); suffixes=@('Opera\opera.exe','Opera\launcher.exe','Opera GX\opera.exe','Opera GX\launcher.exe','Programs\Opera\opera.exe','Programs\Opera\launcher.exe','Programs\Opera GX\opera.exe','Programs\Opera GX\launcher.exe')},
    @{id='chromium'; names=@('chromium.exe','chrome.exe'); titles=@('Chromium'); suffixes=@('Chromium\Application\chrome.exe','Chromium\Application\chromium.exe')}
)
$roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA) | Where-Object { $_ }
$regRoots = @('HKLM:\SOFTWARE','HKLM:\SOFTWARE\WOW6432Node','HKCU:\SOFTWARE','HKCU:\SOFTWARE\WOW6432Node')
$found = @{}
foreach ($browser in $catalog) {
    $candidates = [Collections.Generic.List[string]]::new()
    foreach ($root in $roots) {
        foreach ($suffix in $browser.suffixes) { $candidates.Add([IO.Path]::Combine($root,$suffix)) }
    }
    # Chrome and Chromium may share chrome.exe; never infer Chromium from the Chrome App Path.
    # Opera's launcher.exe is ambiguous too: only consider it under a known install root.
    foreach ($keyRoot in $regRoots) {
        foreach ($name in $browser.names) {
            if (($browser.id -eq 'chromium' -and $name -eq 'chrome.exe') -or $name -eq 'launcher.exe') { continue }
            try {
                $key = Get-Item -LiteralPath "$keyRoot\Microsoft\Windows\CurrentVersion\App Paths\$name" -ErrorAction Stop
                $value = $key.GetValue('')
                if ($value -is [string]) { $candidates.Add($value) }
            } catch {}
        }
    }
    foreach ($keyRoot in $regRoots) {
        $keys = @(Get-ChildItem -LiteralPath "$keyRoot\Microsoft\Windows\CurrentVersion\Uninstall" -ErrorAction SilentlyContinue | Select-Object -First 1024)
        foreach ($key in $keys) {
            try {
                if ($browser.titles -notcontains $key.GetValue('DisplayName')) { continue }
                $location = $key.GetValue('InstallLocation')
                if ($location -isnot [string] -or -not $location -or $location.Length -gt 768) { continue }
                foreach ($name in $browser.names) {
                    $candidates.Add([IO.Path]::Combine($location,$name))
                    $candidates.Add([IO.Path]::Combine($location,'Application',$name))
                }
            } catch {}
        }
    }
    foreach ($candidate in $candidates) {
        if (Test-LocalBrowserPath $candidate $browser.names) {
            $found[$browser.id] = $true
            break
        }
    }
}
# Only catalog identifiers leave this script, not paths, registry values or personal information.
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
ConvertTo-Json -InputObject @($found.Keys | Sort-Object) -Compress
