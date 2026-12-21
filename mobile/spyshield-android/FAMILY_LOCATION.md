# Android Family location sender: release gates

The Android app does not send Family location. An explicitly enabled debug
variant now exercises foreground capture with an injected local discard transport.
It never sends or stores coordinates and has no production pilot network adapter.
Personal sign-in already provides
a signed-in session. Business enrollment must never authenticate Family requests.
No location or foreground-service permission is required by this design note.

The current POST /spyshield/family/location route is account-wide. It accepts a
point when any sharing circle is active, and stores one latest point per account.
The visibility route is useful for explaining existing sharing, but a separate
visibility check cannot restrict or authorize the next point for a selected circle.
DELETE /me/location revokes every circle, rather than just the current session.
Do not use those endpoints to implement selected-circle tracking without the
server-side boundaries below.

## Required before enabling

- Authenticated adult member chooses one existing circle, reviews the audience,
  and explicitly starts a finite sharing window from the visible app.
- The server opens an expiring lease for that member and circle. At write and read,
  enforce current membership, revocation, expiry, and the bound circle. Switching
  to a different circle cannot reuse either a lease or its last location. Stop
  must affect only this lease and hide its point, not other active shares.
- Native Android permissions, a visible location foreground service with ongoing
  notification and a Stop action, and no boot receivers or remote starts. Denied
  permissions, denied notification visibility, sign-out, process death, or
  expired/unauthorized leases must never result in silent collection or restart.
- No disk queue or location history. Stop capture immediately when offline;
  the server lease must expire independently and limit any residual visibility.
  Explain the offline behavior before consent. Do not claim instant remote
  revocation when the network is unavailable.

## Test before any user-device rollout

Use a disposable adult account in a non-production environment, two circles,
and simulated coordinates only. Check that a second circle cannot see the point,
expiry and removal reject uploads and hide stored coordinates, stop works from
the notification and on sign-out, and denied permissions or process restart
never resume sharing. Cover approximate location and denied notifications on
a recent Android emulator, then repeat permission/lifecycle checks on hardware.

## Local Android pilot

From `mobile/spyshield-android/` with Android SDK 37 and the configured Gradle toolchain:

```sh
./gradlew :app:assembleDebug -PspyshieldFamilyLocationPilot=true
```

This debug APK installs alongside normal Shield as `com.basyrix.spyshield.locationpilot`.
Open Shield, then **Adult location pilot (local only)**. The activity also appears
on the initial Shield screen, so no account or network login is needed for the
local check. Its mock audience is nobody. Consent and adult self-attestation are
new for each session, not saved. Review precise location and notification
permissions, then tap Start separately. A visible ongoing notification offers
Stop. The opt-in manifest is not included in ordinary debug or release builds,
including release builds invoked with the pilot property.

The private service never starts from an external intent, OS permission
callback, process restart, reboot, or saved setting. It never asks for the
background location permission. The OS foreground notification must be active
before GPS is requested. Native GNSS capture stops on offline status, notification
dismissal or loss of visibility, permission/GPS loss, local Stop or sign-out,
invalid lease and at the conservative five-minute deadline. No local queue,
history, account credentials, or real network subscriber are part of the pilot
transport. Approximate-only permission means this precise-GNSS pilot stays off.

The injected lease interface mirrors the server draft: selected adult circle,
explicit consent and duration; a bounded expiration; one latest fix; lease-only
stop. A future verified staging transport must cancel in-flight I/O, stop on a
rejected lease, never fall back to account-wide writes, and only be selectable
after the existing release gates are met. This local transport doesn't call
the draft endpoints, and the local demo doesn't reflect a real person's sharing.

For the pure-Java checks (no Android SDK needed):

```sh
out="$(mktemp -d)"
javac --release 17 -d "$out" \
  app/src/familyPilot/java/com/basyrix/spyshield/family/{LeaseTransport,LocationPilotGate}.java \
  tests/LocationPilotGateCheck.java
java -cp "$out" com.basyrix.spyshield.family.LocationPilotGateCheck
```

## Explicit disposable staging mode (not provisioned)

The normal opted-in debug APK remains local-only and pins its API origin to
`https://shield-family-pilot.invalid`. It does not display sign-in, app scanning,
or enterprise enrollment. It exercises native GPS only after consent and never
transmits the result. The ordinary APK and release application ID, manifest and
remote settings are unchanged.

A separate explicitly compiled variant can use the revocable normal sign-in on
the isolated `https://shield-family-pilot-staging.basyrix.com` host:

```sh
./gradlew :app:assembleDebug -PspyshieldFamilyLocationPilot=true -PspyshieldFamilyPilotStaging=true
```

No host has been provisioned. Do not use production credentials or expect
sign-in to work until the isolated staging server is configured and verified.
This mode does not request precise location permission or subscribe to GNSS.
It submits exactly one fixed synthetic point at a time, only to the selected
disposable adult staging circle after two local consent checks and a verified
session. HTTPS and mutation Origin are pinned; redirects and alternate origins
are rejected. Only staged authentication and staged pilot endpoints are used.
The in-app revocation button clears the disposable credential locally, stops
the local sender and asks staging auth to revoke only that session. If the
network fails, it reports that remote revocation could not be confirmed. The
lease still expires independently in at most five minutes.

The local-only and staging pilot are debug-signed, with an isolated
`com.basyrix.spyshield.locationpilot` application ID. Never use the production
signing key for either mode.
