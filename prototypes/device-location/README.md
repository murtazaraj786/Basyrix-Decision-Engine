# Basyrix device location prototype

Isolated static UX prototype. It is not linked, registered, or deployed by any production Worker. All names, histories, device points, and the meeting area are example data. The browser does not request its location, store location data, contact any device or Basyrix backend, or send notifications. The fixed example viewport covers a public area around Greenwich and the Docklands.

## Try it locally

From the repository root:

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory prototypes/device-location
```

Open http://127.0.0.1:8080/ in a browser with WebGL and internet access. Run tests with `node --test prototypes/device-location/workspace.test.mjs`. Without WebGL or when the tile service is unavailable, the device list, search, details, and playback controls still work.

- **Family safety:** only the last shared point; freshness, accuracy, a sample meeting area and clear paused/offline states. A missed check-in can be previewed without sending anything. No family trail or tracking toggle. Production Family Shield currently uses adult self-consent and does not retain trails, see [Family Shield](../../docs/family-shield.md).
- **Managed devices:** separate synthetic fixtures and an illustrative route for one managed tablet. Move through points using the keyboard-accessible slider or play/pause. This is not a real fleet feed or a permission to track staff.
- **Map:** MapLibre GL JS 5.6.0 (version and SRI pinned), [OpenFreeMap](https://openfreemap.org/quick_start/) street basemap, [OpenMapTiles](https://www.openmaptiles.org/), [OpenStreetMap contributors](https://www.openstreetmap.org/copyright). The demo fetches third-party libraries and tiles for its fixed public viewport. This is acceptable for fixtures only.

## Before any live use

1. Keep this demo and its external map configuration separate. Host and pin the renderer, worker, style, glyphs, sprites and street-level tiles on the Basyrix origin. Enforce same-origin loading end to end, not just for the style JSON, and deny geolocation in viewer pages with response security headers. Disable analytics and any unnecessary referrer; don't log view bounds or coordinates. The checked-in world tiles stop at zoom 5 and are not street data.
2. Use the family session-only scopes and returned API position states. Polling/resubscribe and all controls must follow current access server-side. Don't add family location history to the existing latest-fix contract. Production must disclose retention and location sharing and make pause, erase and exit obvious to the member. The existing adult-only consent API is not a model for a child or adult who cannot independently consent.
3. Make any enterprise location ingestion separate from the family API, with organization and approved enterprise devices enforced server-side. Require documented purpose and visible enrollment/notice; do not repurpose endpoint telemetry as staff surveillance. Set clear retention and audit access. Only enable any real route playback after its authorization and retention design is approved.
4. Do not interpret a stale or accuracy-limited point as a current position. Do not claim emergency monitoring, push delivery, or live tracking unless verified end to end.
