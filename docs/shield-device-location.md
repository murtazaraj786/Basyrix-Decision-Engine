# Shield device location: prototype and launch gates

This branch demonstrates a new street-map workspace. It does not use the retired
Godseye route, IP-derived location, or real device data. No deployment, new
permission, collector, database migration or route registration ships with the
prototype.

## Try the sample workspace

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory prototypes/device-location
```

Open http://127.0.0.1:8080 with WebGL and internet access. Exercise the family
latest-fix and missed-check-in example, then switch to managed devices and
scrub the fictional device's route. That route is illustrative and not stored
or promised as a live product feature.

## Components in this branch

| Area | Scope |
| --- | --- |
| [Street-map workspace](../prototypes/device-location/) | Real basemap, synthetic locations, search, accuracy and freshness, family safe-place and check-in example, managed-device route example. No GPS calls or location API use. |
| [Family browser adapter](family-map-web-contract.md) | Existing signed-session endpoints behind an isolated adapter; bounded map model, stale/paused suppression and own sharing actions. No production viewer wired. |
| [Family D1 lease foundation](../services/spyshield-api/src/family-location-lease.ts) | Isolated SQLite-tested statements for one circle and latest point, finite expiry and revoke/erase. No active migration or route. |
| [Android sender gates](../mobile/spyshield-android/FAMILY_LOCATION.md) | Visible foreground sharing initiated by the device holder; local stop, short server expiry and revocation. Android OS and authenticated device acceptance still needed. |
| [Enterprise location contract](shield-enterprise-location.md) | Disabled synthetic authorization tests, independent device opt-in, tenant/scope and retention requirements. No automatic collection from enrollment or endpoint telemetry. |

## Pilot scope

The first pilot is adult self-sharing on Android. A person explicitly starts a
short session for one circle from their device; a visible notification shows
that sharing is active and lets them stop it. Production remains disabled.
The [disabled pilot API](../services/spyshield-api/FAMILY_ADULT_PILOT.md) and
[first-party map boundary](family-map-web-contract.md) are built for synthetic
validation before the signed-device pilot.

[Guardian-managed wandering safety](shield-guardian-wandering-safety.md) follows
as a separate design. Do not reuse adult consent, family memberships, or
enterprise enrollment as evidence of caregiver authority.

## Signed test build and disposable sign-in

The opt-in debug build has a separate Android application ID. Its default
is local-only; it never submits coordinates. A second, explicit build option
is reserved for an approved disposable staging origin and submits only fixed
synthetic points. The staging host described in the repo is not provisioned.

The staging server requires an explicit mode, an exact approved origin and a
marker in the disposable D1 database. Verified login identity, lease state and
circle membership are checked in the write/read scope, so logout hides the
latest point and rejects delayed writes. The local staging rehearsal exercised
signed cookies and logout against a disposable D1 emulator; no live account,
device position, production bindings, or tracked data were used.

See [Android test-build instructions](../mobile/spyshield-android/FAMILY_LOCATION.md)
and the [staging prerequisites](../services/spyshield-api/FAMILY_ADULT_PILOT.md).
A physical-device install and notification/permission smoke test are separate
from signature verification.

## Rollout order

1. Host street-zoom public basemap assets, style, sprites and glyphs on Basyrix
   infrastructure before any real map uses them. [Protomaps on a CDN](https://docs.protomaps.com/deploy/)
   documents PMTiles range delivery. Keep device points and viewport data out
   of third-party requests, analytics and logs. Existing coarse world tiles
   do not substitute for street detail.
2. Integrate the Family lease with validated session identity, consent, a
   schedule for deletion, scan-free location sharing controls and a reviewed
   privacy notice. Prove pause, logout and expiration with two synthetic adult
   circle accounts and one signed Android test device. An expired or offline
   device must never be presented as actively tracked.
3. Review a separate consent and safeguarding design before allowing tracking
   of a person who cannot independently opt in. Existing adult circles do not
   authorize that case. Alerts are not emergency dispatch; verify delivery,
   debounce, stale fixes and false alarms independently before offering them.
4. Keep enterprise location disabled until dedicated permission, native
   authorization, access audit and tenant/device isolation pass end-to-end
   tests. Do not keep enterprise location history by default. Any later
   retention expansion is a separate, explicit product decision.

## Focused tests

```sh
node --test prototypes/device-location/workspace.test.mjs \
  app/test/family-map-client.test.mjs \
  app/test/family-map-assets.test.mjs \
  app/test/family-pilot-fixes.test.mjs \
  scripts/test/enterprise-location-contract.test.mjs \
  services/spyshield-api/test/family-location-lease-sql.node.mjs \
  services/spyshield-api/test/family-adult-pilot.node.mjs
```
