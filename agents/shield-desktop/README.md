# Basyrix Shield desktop preview

Windows-first process and TCP sensor with a visible console, local behavioural detections, a durable
metadata queue and opt-in response controls. This is an unsigned development preview. Read
[`docs/shield-endpoint-preview.md`](../../docs/shield-endpoint-preview.md) for activation, privacy,
coverage and the required disposable-VM response checks.

```powershell
cargo build --locked --release
.\target\release\shield-desktop.exe dry-run
.\target\release\shield-desktop.exe enroll
.\target\release\shield-desktop.exe run
# Optional: read an existing, configured Sysmon event log instead of snapshots
.\target\release\shield-desktop.exe run --sysmon
# On a disposable Windows test machine after the release checks:
.\target\release\shield-desktop.exe run --allow-response --allow-isolation
```

Create the device token on Shield's `/protection` page. Enrollment masks the token and stores it with
Windows DPAPI CurrentUser. Keep the console visible; closing it stops collection. No service install,
hidden mode, location tracking, wipe, remote shell or file collection. The isolation exception is
IP-based, not process-exclusive. CI runs dry-run only and never locks or isolates a runner.

Linux supports compilation/tests/dry-run only. The standalone Cargo workspace has its own lockfile.

Sysmon mode persists its event-record cursor with queued evidence and reports reader degradation. It does not install/configure Sysmon or change audit policy. New remote-thread, LSASS-access and process-tampering signals require analyst validation; they are not malware verdicts.


## Browser setup wizard (unsigned developer preview)

The Windows executable includes the reviewed Shield Manifest V3 source, not a browser installer
or signed store listing. In PowerShell, use the genuine executable and release metadata
downloaded independently from the official HTTPS distribution site:

```powershell
# Save https://spyshield.basyrix.com/downloads/agents/shield-agents-release.json first.
.\basyrix-shield-windows-x64.exe browser-setup .\shield-agents-release.json
```

The helper checks Chrome, Edge, Brave, Vivaldi, Opera/Opera GX and Chromium installation
candidates (current user/system App Paths, uninstall install locations and common fixed-drive paths).
It prompts separately for each detected browser, never runs a discovered executable, and does
not inspect profiles or history. A candidate is NOT proof of publisher identity. Portable/custom
browsers may not appear; do not assume unidentified software is Chromium.

After selection, it checks this executable's exact size, SHA-256 and version against the supplied
official release metadata, then asks before creating a new directory in your current folder with
the embedded extension files (a local fixed-drive folder with no junctions or symlinks). The hash is a consistency check; it is not Authenticode verification
or an authenticated extension ID. The manifest must independently come from the official origin.
There is no approved Chrome Web Store/Edge Add-ons listing yet. Keep the staged folder in place,
then use only your genuine browser's own Extensions screen and normal developer-preview loading
option, reviewing the existing permissions. If it is blocked by browser/organization policy, stop.
No browser changes, enrollment, remote tracking or silent installation are performed by the wizard.
It does not elevate, modify registry policies/preferences or enable Developer mode. Preview requires
Chromium 120+; variant-specific compatibility has not been certified. For other browsers use the
vendor's own supported extension installation process only. To remove, uninstall via each browser
before removing the staged directory.

Vendor developer instructions: [Chrome](https://developer.chrome.com/docs/extensions/get-started/tutorial/hello-world),
[Edge](https://learn.microsoft.com/microsoft-edge/extensions/getting-started/extension-sideloading),
[Vivaldi](https://help.vivaldi.com/desktop/appearance-customization/extensions/),
[Opera](https://help.opera.com/en/extensions/testing/). No preview should be represented as signed
or ready for consumer mass distribution before official publisher/store validation.
