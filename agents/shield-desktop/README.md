# Basyrix Shield desktop agent

The endpoint agent from `docs/shield-edr.md`. This directory holds the Windows build; macOS and Linux
follow the same `Platform` trait. The backend it talks to is `rust/spyshield-api/src/edr.rs`.

## Status: not for installation

- **Visible tray icon (safeguard 1): not built.** The agent runs as a console process that prints every
  command it receives and what happened to it. It must not be installed on a machine until the tray
  icon exists, and it must never run hidden.
- **Built:** enrolment for company computers (`enrol`, with the organisation's code), pairing for
  personal devices (`pair`), the check-in loop (`run`), `status`, and `uninstall`.
- **Commands on Windows:** `lock` (the session locks; the owner's message is not shown yet), `scream`
  (an alarm at the current volume, not forced to full), `scan` (processes, Run-key autostart values and
  established remote addresses).
- **Not built, and not advertised to the backend:** `isolate` and `release` (firewall changes; need a
  hand test on a real machine first), `locate` (the Windows location service), the 24-hour local release
  check, and running as a Windows service.

## Build and test

```bash
cargo test                                                   # host: command handling, state, parsing
cargo clippy --all-targets -- -D warnings
cargo build --release --target x86_64-pc-windows-gnu         # needs gcc-mingw-w64-x86-64 for ring
```

`cargo test` on the host does not run the Windows-only tests in `src/windows.rs` or the DPAPI code in
`src/protect.rs`. Those are checked by `cargo check --target x86_64-pc-windows-gnu --tests` only, and
run for the first time on a real Windows machine. No test locks, sounds an alarm or changes the network:
tests use `DryRun`.

## Storage

The token is protected with DPAPI under the signed-in user's key (`%ProgramData%\Basyrix\Shield`).
Outside Windows the agent refuses to store a token unless `SHIELD_DEV_PLAINTEXT_STORE=1` is set.
`SHIELD_STATE_DIR` and `SHIELD_BASE_URL` override the location and backend for development.
