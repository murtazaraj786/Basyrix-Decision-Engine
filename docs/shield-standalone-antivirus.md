# Standalone Shield Antivirus: Windows on-demand prototype

This Defender-independent prototype scans one explicitly chosen, ordinary local file with Cisco Talos ClamAV. It does **not** ship ClamAV, automatically change Windows protection, register an antivirus provider, upload the file, quarantine it, or run a scanner service. It is not yet a replacement for supported real-time antivirus.

An administrator must install a supported 64-bit ClamAV build from ClamAV's official Windows release into the OS Program Files known folder under `ClamAV`. Setup must retain administrator-only writes to the engine, its DLLs and `database` subfolder. Set up official databases in that subfolder using ClamAV's [FreshClam guidance](https://docs.clamav.net/manual/Usage/SignatureManagement.html); keep the daily database current. This command never auto-downloads binaries or database files. Do not run it as administrator or load an engine from a user-writable folder. Tested using PowerShell 7.4+ APIs.

```powershell
pwsh -NoProfile -File .\agents\shield-antivirus\windows\scan.ps1 -LiteralPath 'C:\Users\Example\Downloads\sample.txt'
```

Exit 0 means the engine reported no signature match within its configured inspection limits; it does not mean a file is safe. Exit 1 means a signature match, not remediation. Exit 2 means incomplete or not verifiable (including oversized files, detected engine limit conditions, stale database, errors, unsupported paths, and timeouts). Files >16 MiB and network or reparse paths are not scanned. The only engine input is the selected file's bytes over a local process pipe; the arguments are fixed and the installation is resolved independently of PATH. This prototype does not inspect files in memory, automatically scan nested files that the engine does not support, or accept remote commands.

Before Windows preview: validate supported installer layout, signed release provenance, protected installation ACLs, official database freshness and local result codes on a clean Windows device where Defender is not serving as antivirus. Production gates: signed Windows package, independently reviewed real-time integration (including Microsoft driver signing if needed), protected local quarantine and authorized restore, interruption-safe signed updates, compatibility and performance tests, and legal/licensing review before any engine or database redistribution.
