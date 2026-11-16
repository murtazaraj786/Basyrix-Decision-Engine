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
