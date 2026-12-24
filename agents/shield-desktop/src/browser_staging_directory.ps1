$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
# A path is data, never executable text. Accept only local fixed-drive directories.
$p = ([Console]::In.ReadToEnd() | ConvertFrom-Json).path
if ($p -notmatch '^[A-Za-z]:\\[^:"<>|?*\x00-\x1f]*$' -or $p.Contains('/') -or
    $p -match '(^|\\)\.{1,2}(\\|$)' -or $p.Length -gt 1024 -or
    [IO.Path]::GetFullPath($p) -ne $p) { throw 'Invalid staging directory' }
if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($p)).DriveType -ne [IO.DriveType]::Fixed) {
    throw 'Staging requires a fixed drive'
}
$ancestors = [Collections.Generic.Stack[string]]::new()
for ($cursor = $p; $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
    $ancestors.Push($cursor)
}
foreach ($cursor in $ancestors) {
    $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw 'Staging requires ordinary directories'
    }
}
'local'
