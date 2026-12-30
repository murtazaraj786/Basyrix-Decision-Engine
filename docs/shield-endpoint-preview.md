# Shield endpoint and AI protection preview

Initial implementation 2026-11-16; status updated 24 December 2026. The gated endpoint and
browser downloads are unsigned previews, not certified production EDR, complete antivirus or
full AI-application coverage. Use the live [agent download page](https://spyshield.basyrix.com/protection#agents)
and its release manifest to determine the published build: source changes and a successful CI
build alone do not mean a new version has been distributed. Windows signing, supported installer
validation, actual managed deployment and physical response validation remain production gates.
Android local posture is separate from this device/command channel; its on-device results are
not forwarded. See [EDR design and current Android limits](shield-edr.md).

## What exists

| Surface | Implementation | Boundary |
| --- | --- | --- |
| Rust control plane | `rust/spyshield-api/src/endpoint.rs` | Session-only enrollment/management, tenant and owner boundaries, explicit company-device scope, 256-bit device credentials stored as SHA-256 lookups, revocation, capability-gated commands, 10-minute expiry, atomic one-time collection and result handling |
| Device evidence | New `edr_*` D1 tables | Process lifecycle, TCP connection and detection metadata, browser application/policy decisions; no prompt bodies, attachment contents, complete process command lines or location |
| SecOps connection | Durable per-event outbox | Company-device detections use the existing ingest service binding/key, stable event IDs, an atomic retry lease and exponential retry; delivery state is visible in the device timeline |
| AI policy | Versioned user/fleet policies | Monitor, warn or block; credentials, private keys, emails, Luhn-checked payment cards and literal custom keywords; application restrictions and handling of files that cannot be inspected |
| Management page | `app/spyshield-protection.html`, `/protection` | Device enrollment/revocation, one-time token display, capabilities, command history, evidence timeline and policy editing; protected before asset lookup |
| Browser extension | `extensions/shield-browser/` | Chrome/Edge Manifest V3; supported ChatGPT, Claude and Gemini composers; local classification; file input/change events held before the application's immediate upload handler; metadata-only evidence queue |
| Desktop sensor | `agents/shield-desktop/` | Visible Windows console, process and established TCP snapshots every 60 seconds, three local behavioural rules, user-bound DPAPI credential storage, bounded evidence queue, replay journal, explicitly enabled responses |

The browser mode is deterministic DLP for AI use. It does not call an LLM, claim semantic classification
or detect all prompt injection. SecOps can use its existing investigation assistance on the resulting
events. The extension and endpoint are enrolled separately; their credentials are never shared.

## Downloads

`.github/workflows/release-shield-agents.yml` (run it from Actions with a version, or push tag
`shield-agents-v<version>`) tests and builds the Windows agent on `windows-latest`, packages the
browser extension as a reproducible zip, and publishes both to R2 (`spyshield-downloads`, under
`downloads/agents/`) with `shield-agents-release.json` (version, size and SHA-256 of each file). The
release version must equal `agents/shield-desktop/Cargo.toml` and
`extensions/shield-browser/manifest.json`, or nothing is published.

`frontends/spyshield/src/index.js` serves the metadata publicly and the two files only to signed-in
accounts an admin has approved (signed-out visitors go to sign-in and back to `/protection#agents`;
pending accounts get 403). The endpoint API refuses pending accounts too. Users find the agents on
the Shield page (Scan, then "Your computer and browser") and on `/protection`, where creating a device
credential shows the install steps for that platform: download, check the SHA-256, `enroll` and
`run` for Windows; load unpacked and connect for the browser.

The released Windows/browser artifacts remain unsigned previews. There is no customer-trusted
Authenticode signing identity and the extension is not in the Chrome Web Store, so Windows
SmartScreen and Chrome may warn before installation. Do not bypass a warning on an unverified
file. Use the latest verified manifest and download from the approved account's portal.
No macOS/Linux agent or signed iOS app is distributed through this workflow.

## Desktop commands and privileges

Build on Windows with `cargo build --locked --release` in `agents/shield-desktop`.

1. In Shield protection, create a Windows device. Check the company-owned box only for an authorized
   company enrollment. A tenant administrator or platform administrator is required for that scope.
2. Run `shield-desktop.exe enroll`. The token prompt is masked. The token is validated against Shield
   before being encrypted with Windows DPAPI CurrentUser in `%LOCALAPPDATA%\Basyrix\Shield`.
3. Run `shield-desktop.exe run` for read-only process/network observation. Keep its console visible.
4. `--allow-response` enables lock and audible alarm requests. `--allow-isolation` requires an elevated
   administrator console and enables isolation/release. These options are local installation decisions;
   the backend never executes arbitrary shell text. The UI shows only advertised capabilities.

`dry-run` is available on Windows and Linux and performs no host operations or network requests. CI
uses it exclusively. Optional --sysmon reads existing Sysmon process/network/tampering records with a persisted cursor, capturing short-lived processes recorded between snapshots. It does not install Sysmon, enable events or change audit policy. First read: up to five minutes; each pass: at most 100 records. Log rollover, outages and queue pressure can still lose coverage. Sysmon event 13 also flags writes to Windows Run and RunOnce values on supported machine and user registry paths. Legitimate installers can trigger this signal. The detection records the writer image name, PID, rule, severity and UTC observation time. SecOps searches use that observation time, including after an offline upload. Older sensors fall back to the receipt time. The registry value, its data and the user SID stay local. Company detections appear in SecOps log search after forwarding. Use the full DNS hostname as the company Windows enrollment label to pivot to Defender alerts on the same host. Remote-thread, high-access LSASS and process-tampering signals join the existing rules. Treat them as investigation signals.

macOS/Linux live operation, production Windows service/tray packaging and publicly trusted signing
remain outside the validated release. Source-level installer work is not evidence of distribution. Lock/alarm actions are best-effort Windows requests, not proof
of a locked user session or audible playback.

Isolation adds only rules in `Basyrix Shield isolation`. It blocks IPv6 and all remote IPv4 destinations
except the IPv4 addresses pinned for the authenticated TLS control channel, in both directions. It
does not rewrite existing firewall profiles or rules. A failed connectivity check removes Shield's
rules. A SYSTEM scheduled recovery task removes them after 24 hours even if the agent stops. This is
an IP-based exception: other traffic to those shared control IPs is not isolated. Administrator/driver
tampering and tamper-resistant enforcement are outside this preview. Test on a disposable Windows VM
before enabling live response. Do not deploy it as a service: DPAPI and lock behavior are user-context
dependent.

The 60-second snapshot sensor can miss short-lived processes/connections. Initial rules flag encoded
PowerShell, remote mshta content and script hosts executing from temporary directories. These are
investigation signals with medium/high severity, not proof of maliciousness and not autonomous
process termination. Raw command lines are inspected only in local memory and are not persisted or
sent. No executable/file collection, wipe, remote shell, process kill or continuous location tracking.

## Browser installation and coverage

In Chrome/Edge's extensions page, enable developer mode and load the `extensions/shield-browser`
directory from the reviewed source or CI preview artifact. Enroll a **browser** device in Shield and
enter its token in the extension popup/options page. The browser profile stores the token; storage
access is restricted to trusted extension contexts, but profile compromise can still expose it.

The extension caches policy, polls each minute, and retains up to 100 metadata events. Content scripts
never receive the token. A missing/stale policy or full evidence queue fails closed for warn/block
modes on supported composers; monitor mode stays monitor. Warning overrides are bound to unchanged
composer/attachment content and policy version, and permit one submission. Unknown origins cannot
send extension messages. Credentialed redirects are rejected. Keys and content are not logged.

Coverage is restricted to the selectors in `content.js`. Direct inference APIs, desktop AI apps,
voice, images, drag-and-drop, alternative controls and changed application DOMs require other
coverage. Binary/oversized files can be restricted by policy; they are not classified. Synthetic
input/change events for an allowed attachment may be rejected by an application: do not silently
fall back to sending a blocked or uninspected attachment. An unmanaged user can disable the extension.
Corporate/personal AI account recognition, managed extension deployment and tamper protection remain
release work. Do not advertise general browser/network DLP or complete Harmonic feature parity.

## API

All paths below have the `/spyshield` prefix. Management endpoints require the existing authenticated
Shield session. Device tokens are accepted only in `x-shield-device` on agent routes, never as sessions.

| Method | Path | Purpose |
| --- | --- | --- |
| GET, POST | `/devices` | List authorized devices; register with `label`, `platform`, `organization`, `consent:true` |
| GET, DELETE | `/devices/:id` | Read or revoke an owned/authorized company device |
| GET, POST | `/devices/:id/commands` | Read command history; issue a supported `kind` |
| GET | `/devices/:id/events` | Last 200 minimized evidence records |
| GET, PUT | `/security/policy` | User policy; PUT includes current `version` and full `policy` |
| GET, PUT | `/security/policy?organization=1` | Administrator fleet scope; PUT may instead include `organization:true` |
| POST | `/agent/checkin` | Report version/capabilities, obtain cached policy and atomically collect commands |
| POST | `/agent/result` | One command result with `command_id`, allowlisted `status` and safe reason `code` |
| POST | `/agent/events` | 1-100 allowlisted metadata events with device-local unique `event_id` |

Body limit 64 KiB, 240 agent requests/hour/device, 20 enrollments/hour/account. Command quotas match
the approved design (locate 6, alarm/lock 3, isolate 2, scan/release 20 per device per hour). Locate is
not advertised by either shipped client. A revoked/deleted/disabled device owner cannot use the
device credential. Device/account erasure deletes personal device credentials, evidence and commands;
company-owned devices remain organization records. Coordinate organization retention separately.

Delivered/non-forwarded evidence expires after 30 days during outbox maintenance. Undelivered
detections are retained and retried; they are not silently deleted to satisfy the retention limit.
Maintenance runs after device requests and on a dedicated minute cron. ENDPOINT_MAINTENANCE_ONLY prevents that cron from running the legacy daily feed job.

## Activation and rollback (operator release procedure, not a customer setup guide)

Keep existing scanning traffic on the TypeScript APIs while testing this new surface. The frontend
routes only `/spyshield/devices`, `/spyshield/agent`, `/spyshield/security` and account erasure to the
Rust preview binding. Without that binding the new API returns a visible setup error; legacy scans
keep their existing route.

`Deploy platform` selects the reusable endpoint deployment for Rust endpoint/build changes.
It builds/tests the Worker, provisions the current public verifier, includes it in coordinated
ingest-key rotation and proves the restricted machine route. Shield frontend deployment remains
in its sole owner and waits for selected backend jobs. A frontend-only release preserves the
tracked endpoint binding without rebuilding or provisioning the backend. Manual full releases
use `Deploy platform` from main. See `docs/ci-and-deployments.md`. The real Windows response
checklist still applies before enabling local response options.

Before activation:

1. Build and deploy `rust/spyshield-api` as `spyshield-api-rs`. Its two existing D1 bindings and
   SecOps service binding must match the current Shield configuration. Keep its daily feed cron
   disabled while the TypeScript feed job remains active.
2. Provision the **current public verifier** `MLDSA_PUBLIC_KEY` and `MLDSA_KEY_ID` from the verified
   deployment record, the rate-limit salt `JWT_SIGNING_SECRET`, and the current `SECOPS_INGEST_KEY`.
   Never copy the issuer private key. Cloudflare cannot read back secret values: use the existing
   coordinated ingest-key rotation, extended to include this new sender, rather than inventing or
   logging a secret. Include the Rust verifier/sender in all future key-rotation inventories.
3. Smoke-test a real session, device enrollment, wrong token (401), cross-tenant device (404), policy
   refresh and successful SecOps delivery. Verify actual outbound calls on workerd before cutover.
4. The clients use `https://spyshield-api-rs.basyrix.workers.dev`, avoiding the zone Bot Fight Mode
   challenge. The Worker exposes only the three POST agent routes and GET/HEAD health on that host;
   account/policy routes return 404 there. Session management is served through the signed-in frontend
   binding. Confirm this machine host is enabled and returns 401 for an invalid device token before
   distribution. Never disable zone protection globally.
5. Add this binding to `frontends/spyshield/wrangler.toml`, then deploy that frontend:

   ```toml
   [[services]]
   binding = "SPYSHIELD_ENDPOINT_API"
   service = "spyshield-api-rs"
   ```

6. Run the real Windows response checklist below before distributing a signed release. Browser
   stores and installer signing, updates and rollback packages are separate distribution work.

Rollback removes the new frontend binding and redeploys the previous frontend revision. Stop the
preview agents, release any isolated test machine using the Shield command or local administrator
rule removal, and revoke preview device credentials. Keep the additive tables for evidence until
the authorized retention/deletion decision. No existing scan schema is altered.

## Verification and release gates

Local verified: Rust host tests, host/WASM clippy with warnings denied, WASM target check, Node policy
and credential-boundary tests, page-route authorization tests, icon/menu/design checks, and the
hashed Python dependency audit after the OpenTelemetry API 1.45.2 patch. The focused GitHub workflow
also runs the Windows build and real headless browser fixtures at 1440px/390px. See the PR's final
check results for the current revision. Browser fixtures test interception and UI logic; they do not
establish selector compatibility with live vendors or store acceptance.

Before a production release, record on a disposable Windows VM:

- Process/TCP events and the three benign detection simulations arrive under the correct tenant.
- A normal run cannot execute response actions; its advertised capabilities are scan-only.
- Explicit lock/alarm work in the intended interactive session and display the issuing operator.
- Isolation preserves the real control channel, blocks a separate IPv4/IPv6 test destination and
  releases without changing other firewall rules. Prove rollback and 24-hour scheduled recovery.
- Restart/crash never re-executes an already claimed command; expired/revoked credentials fail.
- Revoke/uninstall and cleanup work, policies update, and a blocked live supported prompt/file is
  never transmitted. Verify offline and disabled-extension behavior in the intended managed setup.

Still outside this preview: full kernel/ETW telemetry, malware prevention/quarantine, protected
agent updates, macOS/Linux agents, Android command execution, lost mode/location, MCP/agent-tool
gateway enforcement, semantic classification/prompt-injection coverage and independent EDR testing.

The protection console includes tenant-isolated corporate physical device location **readiness**,
not GPS. The current rows intentionally indicate separate location enrollment unavailable and
collection off; EDR credentials, entitlement or a tenant admin cannot confer local operator consent.
Family check-ins and own-device maps are separate experiences. See [location readiness](shield-edr.md#managed-equipment-location-readiness-not-a-location-release).

References: [Chrome webRequest](https://developer.chrome.com/docs/extensions/reference/api/webRequest),
[Windows firewall rules](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule),
[DPAPI ProtectedData](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.protecteddata).

