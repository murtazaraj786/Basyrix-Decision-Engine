# Shield endpoint agents and EDR: design for sign-off

Status (24 December 2026): the November design below was approved as a roadmap, not a
production feature guarantee. [Endpoint and AI protection preview](shield-endpoint-preview.md)
is the implementation contract. The released Windows/browser artifacts are gated unsigned
previews. There is no signed production Windows/macOS/iOS EDR agent, no complete AV/EDR,
no remote Android containment or location, and no lost-mode tracking. The old God's Eye page
name is a legacy compatibility path, not a current product.

### Android enterprise local posture assessment

Android 1.0.7 includes a separate local company-equipment posture preview. An enrolled user
must explicitly affirm authorization and start the assessment. It uses standard OS queries
to review patch age, device lock, USB debugging and the app's own managed-device context.
The shared enrollment code is not proof of corporate ownership or EDR entitlement. Results
remain on-device, are cleared when leaving/closing the screen, and are not sent to the
enterprise console. No location, files, personal content, hidden collection or setting writes.
The [isolated incident validation fixture](../prototypes/android-enterprise-posture/README.md)
tests immutable device identity, challenges, tenant/role, expiry and revocation on synthetic data;
it is not a mounted API, managed-device enrolment or hardware attestation.

Future managed-company containment requires verified device ownership and Android Enterprise
DPC/MDM authority, local visible participation, separately authorized incident response,
auditing, bounded duration and rollback with physical-device tests. It does not include
employee/person monitoring, arbitrary commands or remote personal connectivity changes.

### Historical design review (November 2026)

The following sections retain historical design intent and options for comparison with the
implementation. They are not instructions to activate untested commands or proof that any
platform supports them today. Later safety/consent and release boundaries above supersede the
old design where they conflict.

## Proposed components

| Piece | Language | Where |
| --- | --- | --- |
| EDR backend: device registry, agent channel, command queue, audit log | Rust | new modules in `rust/spyshield-api` |
| Desktop agent (Windows first, then macOS and Linux) | Rust | `agents/shield-desktop/` |
| Android agent | Kotlin | inside the existing app, `mobile/spyshield-android` |
| Owner and fleet pages | static HTML | `app/spyshield-protection.html`; historical compatibility pages may retain older names |

iOS is out: none of this is possible there without MDM.

## Historical platform capability proposals (not implemented or verified)

| Command | Android (user-installed app) | Windows | macOS | Linux |
| --- | --- | --- | --- | --- |
| `locate` | GPS, while the phone is on and online | Windows location service if the user allowed it, otherwise the public IP's city | Core Location if allowed, otherwise IP city | IP city only |
| `scream` | Alarm stream at full volume, over silent mode | Yes, full volume | Yes | Yes, where an audio session exists |
| `lock` with a message | Yes, after the owner grants Device Admin | Yes (locks the session and shows the message) | Yes | Yes on systemd desktops |
| `isolate` | Partial: a local VPN that drops everything but the control channel. The user can turn it off in system settings | Yes: firewall rules that allow only the Shield control channel. Needs the agent installed as a service | Yes with `pf`, needs root | Yes with `nftables`, needs root |
| `release` (end isolation) | Yes | Yes | Yes | Yes |
| `scan` | Existing Shield scan (apps, permissions, indicators) | Processes, autoruns, installed software and network listeners, matched against Shield indicators | Same | Same |
| Wipe | Not built | Not built | Not built | Not built |
| Kill process, remote shell, file collection | Not possible | Not built | Not built | Not built |

The current desktop agent is a visible Windows-first preview. The capabilities it actually
advertises, and the required physical validation, are specified in [endpoint preview](shield-endpoint-preview.md).
Do not infer supported device actions from this proposed matrix.

## Proposed backend contract

### Device registry

`POST /spyshield/devices` (session only) registers a device to the signed-in person, who becomes its
**owner**. It returns a device id and a one-time **device token** (256 bits, shown once, stored hashed).
The agent keeps the token in the OS keystore (Android Keystore, Windows DPAPI, macOS Keychain, the Secret
Service on Linux).

Tables, all new, in the `spyshield` D1: `edr_devices`, `edr_commands`, `edr_command_log`, `edr_device_shares`.
No existing table changes.

### Agent channel

The agent authenticates with its device token only, on its own routes under `/spyshield/agent/*`:

- `POST /agent/checkin`: reports platform, agent version, what it can do, and battery and network state.
  Returns the pending commands.
- `POST /agent/commands/:id/result`: reports a result once.
- `POST /agent/location`: only accepted while a `locate` is pending or lost mode is on.

A device token can do nothing else. It cannot read the account, other devices, scans or family data.

Delivery is polling to start with: every 15 minutes normally, every 30 seconds while lost mode is on or
a command is pending. Push (FCM on Android) needs Firebase credentials the project does not have; it can
replace polling later without changing the API.

### Commands

`locate`, `scream`, `lock`, `isolate`, `release`, `scan`. Each command:

- is issued by a signed-in session, never an API key;
- is single-use, expires after 5 minutes if the agent has not collected it, and is signed into the audit
  log with who issued it, from which session, and the result;
- is refused if the device does not report that capability.

### Lost mode

The owner marks a device lost. That raises the polling rate, allows repeated `locate`, and keeps the last
24 hours of positions for that device only (the one exception to "only the latest location is stored",
because a moving stolen laptop is the point). Ending lost mode needs a fresh password check (and MFA where
the account has it), so a thief holding a signed-in device cannot cancel it. Positions are deleted when
lost mode ends.

## Safeguards

1. **The agent is always visible.** A tray icon on desktop and a persistent notification on Android, the
   whole time it runs. No hidden mode, no "stealth" build flag. The device's own screen lists every
   command it has received and who sent it.
2. **Installed and removed by the person at the device.** Enrolment needs the owner's own session on that
   device. The agent can be uninstalled normally; uninstalling shows in the owner's log. There is no
   uninstall protection in Family Shield.
3. **Owner-only for `lock`, `isolate` and lost mode.** Never another family member, never a guardian over
   an adult.
4. **Family members get `locate` and `scream` only if the owner turns that on for that device**, per
   device and per person, and the device shows who triggered it while it happens.
5. **No location outside a command or lost mode.** The EDR agent does not track. Ongoing family location
   sharing stays the separate consented feature in `docs/family-shield.md`.
6. **Rate limits:** 6 `locate`, 3 `scream`, 3 `lock` and 2 `isolate` per device per hour.
7. **Isolation always has an exit on the device itself.** The person at the device can end isolation
   locally with the owner's password after 24 hours offline, so a failed backend cannot brick a machine.
8. **No wipe, no remote shell, no file collection** in this release.
9. **404, never 403,** for a device id that is not yours, as with circles.
10. **Account deletion removes devices, tokens, commands and logs.**

### Shield for Business

A business enrols machines it owns. The organisation is the owner, and the difference from the family
rules is stated on the device, not hidden:

- Enrolment shows a notice naming the organisation and listing what it can do. The person accepts it on
  the device. The tray icon and command list are the same as the family agent's.
- Roles with fleet write (`admin`, `tenant_admin`) can issue every command to enrolled company devices.
  The fleet map shows a device's position **only while it is marked lost**, never routinely.
- `scan` findings go to SecOps through the existing ingest key path.

## Testing

- The command executor is a trait with a dry-run implementation. Tests and CI use only dry-run. No test
  ever locks, isolates or sounds an alarm on a real machine.
- Real `lock` and `isolate` are tried by hand on a test machine before any release, and that is recorded.
- The backend gets the same HTTP contract suite as the other Rust Workers.

## Decisions

Historical design decisions from 2026-11-14: these choices are not present-day release approvals.
The current safety contracts and actual endpoint implementation take precedence.

1. **Go ahead on this design?** In particular safeguards 1 to 5 and the business rules.
2. **Desktop order:** Windows first (recommended, it is the only one that can be built and tested on
   this machine), then macOS and Linux.
3. **Desktop privilege:** install as a service with administrator rights so `isolate` works
   (recommended, with the visible tray icon), or user-level only and no isolation on desktop.
4. **Delivery:** polling now and FCM later (recommended), or wait for Firebase credentials.
5. **Plan gating:** which Shield plans get device commands. Suggested: `locate`, `scream` and `lock` on
   Family, all six on Business.
6. **Lost-mode position history:** 24 hours for the lost device only, deleted when lost mode ends
   (recommended), or latest position only.

### Managed equipment location readiness (not a location release)

The signed-in Shield protection view reads `GET /spyshield/security/location-readiness` from the endpoint Worker. This is a real corporate inventory, not a map of sample positions. It requires an active session, enterprise entitlement and fleet administrator authority. Even a platform administrator is restricted to their own tenant. Only enrolled, unrevoked corporate physical devices are listed; personal devices and browser profiles are excluded. Responses are marked private/no-store. There is no location coordinate, location history, credential, owner identity or write action in the response.

EDR enrollment is not location permission. All rows intentionally report separate location enrollment unavailable and location collection off. The readiness view does not call a geolocation API, issue a locate command or load a basemap. It must not be described as live GPS. Before any real position appears, a separate feature grant, signed client, explicit on-device operator consent with visible bounded sharing and immediate stop/revocation, expiry/deletion, role checks, privacy review and a device integration test are required. No admin-side toggle may confer operator consent. The existing public street map remains an isolated synthetic demo. Family safety and employee monitoring are not part of this endpoint.
