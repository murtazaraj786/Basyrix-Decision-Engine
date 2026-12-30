# Standalone Shield Antivirus: Windows and macOS on-demand prototype

Status: on-demand, separately installed engine prototype for Windows/macOS, not a component of
a validated signed real-time AV suite. The Android 1.0.7 private selected-file and installed-app
SHA-256 indicator checks are separate local functionality; see the [Android README](../mobile/spyshield-android/README.md).

This Defender-independent prototype scans one explicitly chosen, ordinary local file with Cisco Talos ClamAV. It does **not** ship ClamAV, automatically change Windows protection, register an antivirus provider, upload the file, quarantine it, or run a scanner service. It is not yet a replacement for supported real-time antivirus.

An administrator must install a supported 64-bit ClamAV build from ClamAV's official Windows release into the OS Program Files known folder under `ClamAV`. Setup must retain administrator-only writes to the engine, its DLLs and `database` subfolder. Set up official databases in that subfolder using ClamAV's [FreshClam guidance](https://docs.clamav.net/manual/Usage/SignatureManagement.html); keep the daily database current. This command never auto-downloads binaries or database files. Do not run it as administrator or load an engine from a user-writable folder. Requires PowerShell 7.4+.

On macOS, an administrator must install ClamAV and its runtime dependencies from verified upstream packages into `/Library/Application Support/Basyrix/Antivirus/ClamAV` with a `database` subdirectory. The scanner requires root-owned, non-user-writable paths and rejects symlinks. Support for an arbitrary PATH or a developer-owned Homebrew engine is intentionally disabled. Only ordinary files under `/Users` are accepted in this prototype. Keep the same official database freshness rules. Use the same `scan.ps1` entry point with the macOS local file path. A supported non-Defender Windows machine and a macOS device with the protected install must both be validated before distribution.

```powershell
pwsh -NoProfile -File .\agents\shield-antivirus\windows\scan.ps1 -LiteralPath 'C:\Users\Example\Downloads\sample.txt'
```

Exit 0 means the engine reported no signature match within its configured inspection limits; it does not mean a file is safe. Exit 1 means a signature match, not remediation. Exit 2 means incomplete or not verifiable (including oversized files, detected engine limit conditions, stale database, errors, unsupported paths, and timeouts). Files >16 MiB and network or reparse paths are not scanned. The only engine input is the selected file's bytes over a local process pipe; the arguments are fixed and the installation is resolved independently of PATH. This prototype does not inspect files in memory, automatically scan nested files that the engine does not support, or accept remote commands.

Before Windows preview: validate supported installer layout, signed release provenance, protected installation ACLs, official database freshness and local result codes on a clean Windows device where Defender is not serving as antivirus. Production gates: signed Windows package, independently reviewed real-time integration (including Microsoft driver signing if needed), protected local quarantine and authorized restore, interruption-safe signed updates, compatibility and performance tests, and legal/licensing review before any engine or database redistribution.
