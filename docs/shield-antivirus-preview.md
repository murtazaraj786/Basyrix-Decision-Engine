# Shield Antivirus add-on (Windows preview)

This is a local companion to the existing Microsoft Defender Antivirus engine, not a Basyrix scanner, antivirus replacement, or EDR feature. It does nothing automatically. No enrollment or network connection to Basyrix is needed. For Defender's own security intelligence updates, Windows uses its configured update source and policy.

```powershell
shield-desktop av status
shield-desktop av quick-scan --confirm
shield-desktop av update-signatures --confirm
```

Status is read-only and reports Defender's actual mode, health and signature details. Active real-time protection is reported only when Defender is in Normal mode and its service, antivirus and real-time protection flags are all true. Passive, unknown and unavailable states are not active. Windows governs permissions and policy; commands never self-elevate, modify configuration, allow a custom file path, or accept remote requests. Mutation requires explicit confirmation for every invocation. Use Windows Security for scan results and remediation. If a command times out, check Windows Security before retrying: Defender may still be processing the request.

## Acceptance before release

Run `cargo test --locked --manifest-path agents/shield-desktop/Cargo.toml` for CLI guard and classification tests. CI does not invoke Defender scans or updates. On an isolated Windows machine, separately compare read-only output with Windows Security, check passive/unavailable behavior when applicable without changing policies, then verify confirmation, a quick scan, and signature refresh. Use no malware samples. Do not advertise this as available before its Windows validation and distribution.

Reference: [Microsoft Defender Antivirus PowerShell cmdlets](https://learn.microsoft.com/en-us/defender-endpoint/use-powershell-cmdlets-microsoft-defender-antivirus).
