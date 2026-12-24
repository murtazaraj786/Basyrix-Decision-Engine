# Enterprise location consent: signed-device protocol proof

**Not a production location client.** The EDR corporate inventory readiness view stays read-only. No route, collector, command, point, or location history is added by this proof.

The current EDR enrollment bearer may be copied by the fleet administrator who creates it. It authenticates device API traffic, not genuine local operator consent or corporate ownership. DPAPI CurrentUser storage and application code signing alone cannot turn that bearer into a local consent proof. The existing signed Android APK release identity similarly establishes publisher continuity, not a particular physical device, the device operator, or a verified foreground gesture. Never interpret a self-reported capability, location flag, app certificate hash, or admin consent as the device operator's consent.

## Protocol shape

The test-only reference uses an ephemeral ECDSA P-256 key pair to show cryptographic binding of a server-issued one-time challenge. Its registry and local operator context are synthetic. The challenge binds tenant, corporate device ID, separately verified local operator, registered key ID, recovery purpose, immutable named recipient, server issued time, and expiration. A receipt signed by a different key or for altered fields fails. A valid receipt cannot be replayed or authorize an overlapping lease. Read-only status is visible only to the named authorized recipient in the same tenant. Grant and endpoint revocation, local stop and expiry clear visibility. No real data is used.

Run locally without dependencies:

`node --test scripts/test/enterprise-location-consent.test.mjs`

## Required integration gates (all outstanding)

1. Separate product and per-asset location grant, disabled by default. Establish corporate asset ownership with verified managed enrollment, independently of a fleet admin's checkbox; exclude BYOD, personal devices and routine employee monitoring.
2. Real hardware-bound, non-exportable device key, validated application signer and attestation, and independently authenticated local operator presence. Use the genuine original distribution-signing identity; no substitute certificates. On Android verify hardware-backed Key Attestation/signing lineage and user-authentication properties against appropriate trusted roots and current revocation evidence; do not accept caller-supplied trust anchors. Windows needs a signed foreground client and equivalent device-bound, local user-verification proof on supported hardware. The precise attestations and device/platform compatibility must be validated before trusting operator receipts. Prevent remote sessions and unattended use where a local opt-in cannot be established; never claim hardware proof from a console prompt or an existing EDR bearer.
3. Separately verified on-device user approval explicitly names the corporate equipment recovery purpose, exact recipient, duration and immediate stop. No background mode, automatic renewal or administrator-initiated location. The consent action cannot be issued by the EDR command channel.
4. Dedicated challenge/lease persistence with transactional single-use challenges, revoked key/credential/tenant/grant invalidation, expiry and audience immutability enforced on every read and write; no coordinates in logs, general EDR evidence or analytics. Fail closed on offline, logout, restart or unknown verifier state. Limit location to a single locally initiated coarse recovery share, not history. No live point in this proof.
5. Actual signed-device and disposable corporate-device test, including attempted admin impersonation/copy of device bearer, modified or unsigned app, wrong signer, key rotation, replay, device/tenant crossover, local stop/read/write race, expiry, reboot/logout and grant removal before opening production routes. Never test using somebody else's live location.
6. First-party-only private map assets and geocoding. No third-party tile host, external fonts/geocoder/telemetry or location-bearing network requests. Verify network traces and no coordinate-bearing local persistence or logs.

Until these are proven, there is no production consent verifier, no location activation or collection, and no actual GPS readiness claim. The test verifier is not usable as a production trust provider.
