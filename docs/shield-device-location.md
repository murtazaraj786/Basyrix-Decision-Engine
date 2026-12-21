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
  scripts/test/enterprise-location-contract.test.mjs \
  services/spyshield-api/test/family-location-lease-sql.node.mjs
```
