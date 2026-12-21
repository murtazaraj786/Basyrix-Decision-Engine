Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:MaxInputBytes = 16MB

function New-ScanResult([string] $Status, [string] $Reason) {
    [pscustomobject] @{ provider = 'ClamAV'; status = $Status; reason = $Reason }
}

function ConvertFrom-ClamScanResult([int] $ExitCode, [string] $Output, [string] $ErrorOutput) {
    $line = $Output.Trim()
    if ($ExitCode -eq 1 -and $line -match '^stdin: Heuristics\.Limits\.Exceeded[.a-zA-Z0-9_-]* FOUND$') {
        return New-ScanResult 'incomplete' 'engine_scan_limit'
    }
    if ($ExitCode -eq 1 -and $line -match '^stdin: [a-zA-Z0-9._-]{1,160} FOUND$') {
        return New-ScanResult 'detected' 'signature_match'
    }
    if ($ExitCode -eq 0 -and $line -ceq 'stdin: OK' -and -not $ErrorOutput.Trim()) {
        return New-ScanResult 'no_match' 'no_signature_match'
    }
    return New-ScanResult 'incomplete' 'engine_error_or_unverified_result'
}

function Invoke-ClamEngine {
    param(
        [Parameter(Mandatory)] [string] $Engine,
        [Parameter(Mandatory)] [string] $Database,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [byte[]] $Bytes,
        [switch] $Fixture
    )

    $process = [Diagnostics.Process]::new()
    $deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(90))
    $started = $false
    try {
        $start = $process.StartInfo
        $start.FileName = $Engine
        $start.WorkingDirectory = [IO.Path]::GetDirectoryName($Engine)
        $start.UseShellExecute = $false
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.CreateNoWindow = $true
        foreach ($key in @($start.Environment.Keys)) {
            if ($key -like 'DYLD_*' -or $key -like 'LD_*') {
                $null = $start.Environment.Remove($key)
            }
        }
        foreach ($argument in @(
            "--database=$Database", '--stdout', '--no-summary', '--max-filesize=16M',
            '--max-scansize=64M', '--max-files=1000', '--max-recursion=12', '--alert-exceeds-max=yes'
        )) {
            $start.ArgumentList.Add($argument)
        }
        if (-not $Fixture) {
            $start.ArgumentList.Add('--official-db-only=yes')
            $start.ArgumentList.Add('--fail-if-cvd-older-than=3')
        }
        $start.ArgumentList.Add('-')
        $started = $process.Start()
        if (-not $started) { return New-ScanResult 'incomplete' 'engine_start_failed' }
        $stdout = $process.StandardOutput.ReadToEndAsync($deadline.Token)
        $stderr = $process.StandardError.ReadToEndAsync($deadline.Token)
        $null = $process.StandardInput.BaseStream.WriteAsync($Bytes, 0, $Bytes.Length, $deadline.Token).GetAwaiter().GetResult()
        $process.StandardInput.Close()
        $null = $process.WaitForExitAsync($deadline.Token).GetAwaiter().GetResult()
        ConvertFrom-ClamScanResult $process.ExitCode $stdout.GetAwaiter().GetResult() $stderr.GetAwaiter().GetResult()
    }
    catch {
        if ($deadline.IsCancellationRequested) {
            return New-ScanResult 'incomplete' 'engine_timeout'
        }
        return New-ScanResult 'incomplete' 'engine_invocation_failed'
    }
    finally {
        if ($started -and -not $process.HasExited) {
            try { $process.Kill($true) } catch { }
        }
        $process.Dispose()
        $deadline.Dispose()
    }
}

function Test-OrdinaryPath([string] $FullPath) {
    $part = $FullPath
    while ($part) {
        if ([IO.File]::GetAttributes($part).HasFlag([IO.FileAttributes]::ReparsePoint)) {
            return $false
        }
        $part = [IO.Path]::GetDirectoryName($part)
    }
    return $true
}

function Test-MacAdminPath([string] $FullPath) {
    if (-not (Test-OrdinaryPath $FullPath)) { return $false }
    $part = $FullPath
    while ($part) {
        $metadata = & /usr/bin/stat -f '%u %Lp' $part 2>$null
        if ($LASTEXITCODE -ne 0 -or $metadata -notmatch '^0 ([0-7]{3,4})
    param([Parameter(Mandatory)] [string] $Path)

    if (-not ($IsWindows -or $IsMacOS)) { return New-ScanResult 'incomplete' 'unsupported_platform' }
    $stream = $null
    $buffer = $null
    try {
        $full = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
        if ($IsWindows -and $full -notmatch '^[a-zA-Z]:\\[^:]*
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        if ($IsWindows) {
            if ($full -notmatch '^[a-zA-Z]:\\[^:]*
        if (-not [IO.File]::Exists($full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        if ($IsWindows) {
            $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
            if (-not [IO.Path]::IsPathFullyQualified($programFiles)) {
                return New-ScanResult 'incomplete' 'trusted_install_directory_unavailable'
            }
            $installation = [IO.Path]::Combine($programFiles, 'ClamAV')
            $engine = [IO.Path]::Combine($installation, 'clamscan.exe')
        }
        else {
            $installation = '/Library/Application Support/Basyrix/Antivirus/ClamAV'
            $engine = [IO.Path]::Combine($installation, 'clamscan')
            if (-not (Test-MacAdminPath $engine)) {
                return New-ScanResult 'incomplete' 'admin_installed_clamav_and_database_required'
            }
        }
        $database = [IO.Path]::Combine($installation, 'database')
        if (-not [IO.File]::Exists($engine) -or -not [IO.Directory]::Exists($database)) {
            return New-ScanResult 'incomplete' 'admin_installed_clamav_and_database_required'
        }
        if (-not (Test-OrdinaryPath $engine) -or -not (Test-OrdinaryPath $database)) {
            return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
        }
        if ($IsMacOS -and -not (Test-MacAdminPath $database)) {
            return New-ScanResult 'incomplete' 'untrusted_macos_install_permissions'
        }
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($database)) {
            if ($IsMacOS -and -not (Test-MacAdminPath $entry)) {
                return New-ScanResult 'incomplete' 'untrusted_macos_install_permissions'
            }
            if ([IO.File]::GetAttributes($entry).HasFlag([IO.FileAttributes]::ReparsePoint)) {
                return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
            }
        }
        $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ($stream.Length -gt $script:MaxInputBytes) {
            return New-ScanResult 'incomplete' 'input_exceeds_16_mib'
        }
        $buffer = [byte[]]::new([int] $stream.Length)
        $stream.ReadExactly($buffer)
        if ($stream.ReadByte() -ne -1) {
            return New-ScanResult 'incomplete' 'input_changed_during_read'
        }
        Invoke-ClamEngine -Engine $engine -Database $database -Bytes $buffer
    }
    catch {
        New-ScanResult 'incomplete' 'input_or_install_unavailable'
    }
    finally {
        if ($null -ne $buffer) { [Array]::Clear($buffer, 0, $buffer.Length) }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

Export-ModuleMember -Function Invoke-ShieldAntivirusScan
) { return $false }
        $mode = [Convert]::ToInt32($Matches[1], 8)
        if (($mode -band 18) -ne 0) { return $false } # Octal 022.
        $part = [IO.Path]::GetDirectoryName($part)
    }
    return $true
}

function Invoke-ShieldAntivirusScan {
    param([Parameter(Mandatory)] [string] $Path)

    if (-not $IsWindows) { return New-ScanResult 'incomplete' 'windows_only' }
    $stream = $null
    $buffer = $null
    try {
        $full = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
        if ($full -notmatch '^[a-zA-Z]:\\[^:]*$' -or -not (Test-OrdinaryPath $full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
        if ($volume.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        if (-not [IO.File]::Exists($full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
        if (-not [IO.Path]::IsPathFullyQualified($programFiles)) {
            return New-ScanResult 'incomplete' 'trusted_install_directory_unavailable'
        }
        $engine = [IO.Path]::Combine($programFiles, 'ClamAV', 'clamscan.exe')
        $database = [IO.Path]::Combine($programFiles, 'ClamAV', 'database')
        if (-not [IO.File]::Exists($engine) -or -not [IO.Directory]::Exists($database)) {
            return New-ScanResult 'incomplete' 'admin_installed_clamav_and_database_required'
        }
        if (-not (Test-OrdinaryPath $engine) -or -not (Test-OrdinaryPath $database)) {
            return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
        }
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($database)) {
            if ([IO.File]::GetAttributes($entry).HasFlag([IO.FileAttributes]::ReparsePoint)) {
                return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
            }
        }
        $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ($stream.Length -gt $script:MaxInputBytes) {
            return New-ScanResult 'incomplete' 'input_exceeds_16_mib'
        }
        $buffer = [byte[]]::new([int] $stream.Length)
        $stream.ReadExactly($buffer)
        if ($stream.ReadByte() -ne -1) {
            return New-ScanResult 'incomplete' 'input_changed_during_read'
        }
        Invoke-ClamEngine -Engine $engine -Database $database -Bytes $buffer
    }
    catch {
        New-ScanResult 'incomplete' 'input_or_install_unavailable'
    }
    finally {
        if ($null -ne $buffer) { [Array]::Clear($buffer, 0, $buffer.Length) }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

Export-ModuleMember -Function Invoke-ShieldAntivirusScan
) {
                return New-ScanResult 'incomplete' 'local_ordinary_file_required'
            }
            $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
            if ($volume.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable)) {
                return New-ScanResult 'incomplete' 'local_ordinary_file_required'
            }
        }
        elseif ($full -notmatch '^/Users/[^/]+/.+' -or $full -match '[\r\n]' -or
                (& /usr/bin/stat -f '%HT' $full 2>$null) -ne 'Regular File' -or $LASTEXITCODE -ne 0) {
            return New-ScanResult 'incomplete' 'macos_user_home_file_required'
        }
        if (-not [IO.File]::Exists($full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
        if (-not [IO.Path]::IsPathFullyQualified($programFiles)) {
            return New-ScanResult 'incomplete' 'trusted_install_directory_unavailable'
        }
        $engine = [IO.Path]::Combine($programFiles, 'ClamAV', 'clamscan.exe')
        $database = [IO.Path]::Combine($programFiles, 'ClamAV', 'database')
        if (-not [IO.File]::Exists($engine) -or -not [IO.Directory]::Exists($database)) {
            return New-ScanResult 'incomplete' 'admin_installed_clamav_and_database_required'
        }
        if (-not (Test-OrdinaryPath $engine) -or -not (Test-OrdinaryPath $database)) {
            return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
        }
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($database)) {
            if ([IO.File]::GetAttributes($entry).HasFlag([IO.FileAttributes]::ReparsePoint)) {
                return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
            }
        }
        $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ($stream.Length -gt $script:MaxInputBytes) {
            return New-ScanResult 'incomplete' 'input_exceeds_16_mib'
        }
        $buffer = [byte[]]::new([int] $stream.Length)
        $stream.ReadExactly($buffer)
        if ($stream.ReadByte() -ne -1) {
            return New-ScanResult 'incomplete' 'input_changed_during_read'
        }
        Invoke-ClamEngine -Engine $engine -Database $database -Bytes $buffer
    }
    catch {
        New-ScanResult 'incomplete' 'input_or_install_unavailable'
    }
    finally {
        if ($null -ne $buffer) { [Array]::Clear($buffer, 0, $buffer.Length) }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

Export-ModuleMember -Function Invoke-ShieldAntivirusScan
) { return $false }
        $mode = [Convert]::ToInt32($Matches[1], 8)
        if (($mode -band 18) -ne 0) { return $false } # Octal 022.
        $part = [IO.Path]::GetDirectoryName($part)
    }
    return $true
}

function Invoke-ShieldAntivirusScan {
    param([Parameter(Mandatory)] [string] $Path)

    if (-not $IsWindows) { return New-ScanResult 'incomplete' 'windows_only' }
    $stream = $null
    $buffer = $null
    try {
        $full = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
        if ($full -notmatch '^[a-zA-Z]:\\[^:]*$' -or -not (Test-OrdinaryPath $full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
        if ($volume.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        if (-not [IO.File]::Exists($full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
        if (-not [IO.Path]::IsPathFullyQualified($programFiles)) {
            return New-ScanResult 'incomplete' 'trusted_install_directory_unavailable'
        }
        $engine = [IO.Path]::Combine($programFiles, 'ClamAV', 'clamscan.exe')
        $database = [IO.Path]::Combine($programFiles, 'ClamAV', 'database')
        if (-not [IO.File]::Exists($engine) -or -not [IO.Directory]::Exists($database)) {
            return New-ScanResult 'incomplete' 'admin_installed_clamav_and_database_required'
        }
        if (-not (Test-OrdinaryPath $engine) -or -not (Test-OrdinaryPath $database)) {
            return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
        }
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($database)) {
            if ([IO.File]::GetAttributes($entry).HasFlag([IO.FileAttributes]::ReparsePoint)) {
                return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
            }
        }
        $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ($stream.Length -gt $script:MaxInputBytes) {
            return New-ScanResult 'incomplete' 'input_exceeds_16_mib'
        }
        $buffer = [byte[]]::new([int] $stream.Length)
        $stream.ReadExactly($buffer)
        if ($stream.ReadByte() -ne -1) {
            return New-ScanResult 'incomplete' 'input_changed_during_read'
        }
        Invoke-ClamEngine -Engine $engine -Database $database -Bytes $buffer
    }
    catch {
        New-ScanResult 'incomplete' 'input_or_install_unavailable'
    }
    finally {
        if ($null -ne $buffer) { [Array]::Clear($buffer, 0, $buffer.Length) }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

Export-ModuleMember -Function Invoke-ShieldAntivirusScan
) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        if (-not (Test-OrdinaryPath $full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        if ($IsWindows) {
            if ($full -notmatch '^[a-zA-Z]:\\[^:]*
        if (-not [IO.File]::Exists($full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        if ($IsWindows) {
            $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
            if (-not [IO.Path]::IsPathFullyQualified($programFiles)) {
                return New-ScanResult 'incomplete' 'trusted_install_directory_unavailable'
            }
            $installation = [IO.Path]::Combine($programFiles, 'ClamAV')
            $engine = [IO.Path]::Combine($installation, 'clamscan.exe')
        }
        else {
            $installation = '/Library/Application Support/Basyrix/Antivirus/ClamAV'
            $engine = [IO.Path]::Combine($installation, 'clamscan')
            if (-not (Test-MacAdminPath $engine)) {
                return New-ScanResult 'incomplete' 'admin_installed_clamav_and_database_required'
            }
        }
        $database = [IO.Path]::Combine($installation, 'database')
        if (-not [IO.File]::Exists($engine) -or -not [IO.Directory]::Exists($database)) {
            return New-ScanResult 'incomplete' 'admin_installed_clamav_and_database_required'
        }
        if (-not (Test-OrdinaryPath $engine) -or -not (Test-OrdinaryPath $database)) {
            return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
        }
        if ($IsMacOS -and -not (Test-MacAdminPath $database)) {
            return New-ScanResult 'incomplete' 'untrusted_macos_install_permissions'
        }
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($database)) {
            if ($IsMacOS -and -not (Test-MacAdminPath $entry)) {
                return New-ScanResult 'incomplete' 'untrusted_macos_install_permissions'
            }
            if ([IO.File]::GetAttributes($entry).HasFlag([IO.FileAttributes]::ReparsePoint)) {
                return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
            }
        }
        $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ($stream.Length -gt $script:MaxInputBytes) {
            return New-ScanResult 'incomplete' 'input_exceeds_16_mib'
        }
        $buffer = [byte[]]::new([int] $stream.Length)
        $stream.ReadExactly($buffer)
        if ($stream.ReadByte() -ne -1) {
            return New-ScanResult 'incomplete' 'input_changed_during_read'
        }
        Invoke-ClamEngine -Engine $engine -Database $database -Bytes $buffer
    }
    catch {
        New-ScanResult 'incomplete' 'input_or_install_unavailable'
    }
    finally {
        if ($null -ne $buffer) { [Array]::Clear($buffer, 0, $buffer.Length) }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

Export-ModuleMember -Function Invoke-ShieldAntivirusScan
) { return $false }
        $mode = [Convert]::ToInt32($Matches[1], 8)
        if (($mode -band 18) -ne 0) { return $false } # Octal 022.
        $part = [IO.Path]::GetDirectoryName($part)
    }
    return $true
}

function Invoke-ShieldAntivirusScan {
    param([Parameter(Mandatory)] [string] $Path)

    if (-not $IsWindows) { return New-ScanResult 'incomplete' 'windows_only' }
    $stream = $null
    $buffer = $null
    try {
        $full = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
        if ($full -notmatch '^[a-zA-Z]:\\[^:]*$' -or -not (Test-OrdinaryPath $full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
        if ($volume.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        if (-not [IO.File]::Exists($full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
        if (-not [IO.Path]::IsPathFullyQualified($programFiles)) {
            return New-ScanResult 'incomplete' 'trusted_install_directory_unavailable'
        }
        $engine = [IO.Path]::Combine($programFiles, 'ClamAV', 'clamscan.exe')
        $database = [IO.Path]::Combine($programFiles, 'ClamAV', 'database')
        if (-not [IO.File]::Exists($engine) -or -not [IO.Directory]::Exists($database)) {
            return New-ScanResult 'incomplete' 'admin_installed_clamav_and_database_required'
        }
        if (-not (Test-OrdinaryPath $engine) -or -not (Test-OrdinaryPath $database)) {
            return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
        }
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($database)) {
            if ([IO.File]::GetAttributes($entry).HasFlag([IO.FileAttributes]::ReparsePoint)) {
                return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
            }
        }
        $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ($stream.Length -gt $script:MaxInputBytes) {
            return New-ScanResult 'incomplete' 'input_exceeds_16_mib'
        }
        $buffer = [byte[]]::new([int] $stream.Length)
        $stream.ReadExactly($buffer)
        if ($stream.ReadByte() -ne -1) {
            return New-ScanResult 'incomplete' 'input_changed_during_read'
        }
        Invoke-ClamEngine -Engine $engine -Database $database -Bytes $buffer
    }
    catch {
        New-ScanResult 'incomplete' 'input_or_install_unavailable'
    }
    finally {
        if ($null -ne $buffer) { [Array]::Clear($buffer, 0, $buffer.Length) }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

Export-ModuleMember -Function Invoke-ShieldAntivirusScan
) {
                return New-ScanResult 'incomplete' 'local_ordinary_file_required'
            }
            $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
            if ($volume.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable)) {
                return New-ScanResult 'incomplete' 'local_ordinary_file_required'
            }
        }
        elseif ($full -notmatch '^/Users/[^/]+/.+' -or $full -match '[\r\n]') {
            return New-ScanResult 'incomplete' 'macos_user_home_file_required'
        }
        if (-not [IO.File]::Exists($full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
        if (-not [IO.Path]::IsPathFullyQualified($programFiles)) {
            return New-ScanResult 'incomplete' 'trusted_install_directory_unavailable'
        }
        $engine = [IO.Path]::Combine($programFiles, 'ClamAV', 'clamscan.exe')
        $database = [IO.Path]::Combine($programFiles, 'ClamAV', 'database')
        if (-not [IO.File]::Exists($engine) -or -not [IO.Directory]::Exists($database)) {
            return New-ScanResult 'incomplete' 'admin_installed_clamav_and_database_required'
        }
        if (-not (Test-OrdinaryPath $engine) -or -not (Test-OrdinaryPath $database)) {
            return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
        }
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($database)) {
            if ([IO.File]::GetAttributes($entry).HasFlag([IO.FileAttributes]::ReparsePoint)) {
                return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
            }
        }
        $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ($stream.Length -gt $script:MaxInputBytes) {
            return New-ScanResult 'incomplete' 'input_exceeds_16_mib'
        }
        $buffer = [byte[]]::new([int] $stream.Length)
        $stream.ReadExactly($buffer)
        if ($stream.ReadByte() -ne -1) {
            return New-ScanResult 'incomplete' 'input_changed_during_read'
        }
        Invoke-ClamEngine -Engine $engine -Database $database -Bytes $buffer
    }
    catch {
        New-ScanResult 'incomplete' 'input_or_install_unavailable'
    }
    finally {
        if ($null -ne $buffer) { [Array]::Clear($buffer, 0, $buffer.Length) }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

Export-ModuleMember -Function Invoke-ShieldAntivirusScan
) { return $false }
        $mode = [Convert]::ToInt32($Matches[1], 8)
        if (($mode -band 18) -ne 0) { return $false } # Octal 022.
        $part = [IO.Path]::GetDirectoryName($part)
    }
    return $true
}

function Invoke-ShieldAntivirusScan {
    param([Parameter(Mandatory)] [string] $Path)

    if (-not $IsWindows) { return New-ScanResult 'incomplete' 'windows_only' }
    $stream = $null
    $buffer = $null
    try {
        $full = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))
        if ($full -notmatch '^[a-zA-Z]:\\[^:]*$' -or -not (Test-OrdinaryPath $full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
        if ($volume.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        if (-not [IO.File]::Exists($full)) {
            return New-ScanResult 'incomplete' 'local_ordinary_file_required'
        }
        $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
        if (-not [IO.Path]::IsPathFullyQualified($programFiles)) {
            return New-ScanResult 'incomplete' 'trusted_install_directory_unavailable'
        }
        $engine = [IO.Path]::Combine($programFiles, 'ClamAV', 'clamscan.exe')
        $database = [IO.Path]::Combine($programFiles, 'ClamAV', 'database')
        if (-not [IO.File]::Exists($engine) -or -not [IO.Directory]::Exists($database)) {
            return New-ScanResult 'incomplete' 'admin_installed_clamav_and_database_required'
        }
        if (-not (Test-OrdinaryPath $engine) -or -not (Test-OrdinaryPath $database)) {
            return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
        }
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($database)) {
            if ([IO.File]::GetAttributes($entry).HasFlag([IO.FileAttributes]::ReparsePoint)) {
                return New-ScanResult 'incomplete' 'engine_install_contains_reparse_point'
            }
        }
        $stream = [IO.File]::Open($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ($stream.Length -gt $script:MaxInputBytes) {
            return New-ScanResult 'incomplete' 'input_exceeds_16_mib'
        }
        $buffer = [byte[]]::new([int] $stream.Length)
        $stream.ReadExactly($buffer)
        if ($stream.ReadByte() -ne -1) {
            return New-ScanResult 'incomplete' 'input_changed_during_read'
        }
        Invoke-ClamEngine -Engine $engine -Database $database -Bytes $buffer
    }
    catch {
        New-ScanResult 'incomplete' 'input_or_install_unavailable'
    }
    finally {
        if ($null -ne $buffer) { [Array]::Clear($buffer, 0, $buffer.Length) }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

Export-ModuleMember -Function Invoke-ShieldAntivirusScan
