# Shield own-device location on the web

The only enabled document is `https://spyshield.basyrix.com/my-location`. On that Shield Worker the old `/walk` aliases redirect to it. The Worker serves this page directly from its static assets (no shared page decorator, auth refresh or analytics). It sets route-specific geolocation policy and CSP; other Shield HTML denies geolocation. The page makes no fetch, beacon, analytics, tile, share, or coordinate uploads. Its initial same-origin assets are fixed independently of the device position. Browser/OS location services manage the underlying provider and permission; a web fix does not guarantee satellite GPS.

Start requires a genuine user click in a visible, focused top-level document. One in-memory watch stops and clears on explicit Stop, focus or visibility loss, page hide/freeze, expiry, stale fix, page closure, or denied/failed browser provider. Distance from start uses only the first and most recent fix in memory. There is no account, guardian enrolment, recipient or enterprise location flow on this page. It is not navigation or an emergency/wandering service.

## Offline map

The Shield Worker build runs `node frontends/spyshield/prepare-own-location-map.mjs` to generate a static public asset from the single canonical Android Mauritius BRM1 pack from PR #132. The script checks the asset's size and SHA-256 against its checked-in metadata. The browser accepts bounded public geometry only; no position is used to select or fetch data. See the [canonical source, license and attribution](../mobile/spyshield-android/app/src/main/assets/maps/mauritius/ATTRIBUTION.md). Only Mauritius streets are covered in the initial web preview. Elsewhere, or if offline streets are unavailable, the page explicitly displays the real position and accuracy on a coordinate grid. UK/world overview or additional street packs are separate.

## Local checks

```sh
node frontends/spyshield/prepare-own-location-map.mjs
node --test scripts/test/shield-protection-gate.test.mjs
cd app
npm test -- spyshield-own-location.spec.ts
```

The browser tests intercept the production hostname and exercise the actual Worker and page with synthetic location fixtures. No production requests or physical handset validation are involved. Before promoting a release, confirm the served CSP/Permissions-Policy at the edge and exercise real browser permission/unavailability on an owner-controlled device, without sending coordinates to tests or chat.
