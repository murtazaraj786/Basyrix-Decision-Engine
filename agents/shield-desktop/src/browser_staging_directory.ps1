param([switch]$TestFixtures)
$ErrorActionPreference = 'Stop'
function Test-LocalStagingDirectory([string]$p) {
    # A path is data, never executable text. Accept only local fixed-drive directories.
    if ($p -notmatch '^[A-Za-z]:\\[^:"<>|?*\x00-\x1f]*$' -or $p.Contains('/') -or
        $p -match '(^|\\)\.{1,2}(\\|$)' -or $p.Length -gt 1024) { return $false }
    try {
        # GetFullPath can expand a Windows short directory name. The original input must
        # already be absolute and traversal-free; check all normalized ancestor components.
        $p = [IO.Path]::GetFullPath($p)
        if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($p)).DriveType -ne [IO.DriveType]::Fixed) {
            return $false
        }
        $ancestors = [Collections.Generic.Stack[string]]::new()
        for ($cursor = $p; $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
            $ancestors.Push($cursor)
        }
        foreach ($cursor in $ancestors) {
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if (-not $item.PSIsContainer -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
                return $false
            }
        }
        return $true
    } catch { return $false }
}
if ($TestFixtures) { return }
$p = $env:SHIELD_BROWSER_SETUP_PATH
if (-not (Test-LocalStagingDirectory $p)) { throw 'Staging requires an ordinary fixed-drive directory' }
'local'
