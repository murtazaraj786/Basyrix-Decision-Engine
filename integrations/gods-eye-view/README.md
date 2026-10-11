# Basyrix God's Eye View

The complete God's Eye View 0.2.1 client and provider middleware, pinned to
`bilawalsidhu/gods-eye-view@591f299d11f38a612629a274463196d57ae3862e`.
The integration adds Basyrix authentication, one sleeping Cloudflare Container
per tenant/user, tenant-only Shield aggregates, browser voice commands, GeoJSON
imports with building extrusion, and connection status. The original tracking,
cockpit, shaders, weather timelines, camera video, scene director, recording,
annotations, share links, local receivers and source/layer controls remain.
Basyrix-owned SVG glyphs and system fonts replace external web/icon fonts, so
controls retain their icons when font services are unavailable.

`spyshield.basyrix.com/godseye` redirects to `godseye.basyrix.com`.
The original fleet/demo view remains at `/fleet-map` and its existing HTML URL.
Provider keys are optional. A self-hosted NASA Blue Marble globe runs without
an imagery key; Google 3D activates at runtime after its connection is configured.

## Build and run

Node 24.14+ (24.x), npm, Git and Docker are required. No credentials belong in source.

```sh
node integrations/gods-eye-view/prepare.mjs
cd integrations/gods-eye-view/.upstream
PUPPETEER_SKIP_DOWNLOAD=true npm ci
npm run build -- --config .basyrix/vite.config.mjs
# Production assets AND provider APIs; a static-only server loses the live feeds.
npm run preview -- --config .basyrix/vite.config.mjs --host 0.0.0.0 --port 4173
```

The preview needs the authenticated Worker endpoints `/basyrix/config` and
`/basyrix/fleet`. For browser QA, intercept those endpoints with explicit fixtures.
Never expose this preview port directly on the Internet; deploy the Worker gate.

With the preview running and Chromium installed:

```sh
node integrations/gods-eye-view/qa.mjs
# Records the actual app with explicit fleet fixtures, without waiting screens.
GODSEYE_BASE_URL=http://localhost:4173 GODSEYE_CHROMIUM=/usr/bin/chromium node scripts/capture-product-media.mjs godseye
```

The QA script defaults to 1440px and 390px and writes ignored screenshots/results.
`GODSEYE_CHROMIUM` selects another Chromium binary. Product capture also needs
`app/`'s Playwright dependencies and ffmpeg, as documented by the capture script.

```sh
cd frontends/godseye
npm ci
npm run typecheck
npm test
npm run dry-run
```

The Dockerfile fetches the locked Git commit, installs the reviewed integration lockfile,
adds the integration, builds the full browser, and runs the upstream preview
middleware as an unprivileged user. Secrets are supplied only at runtime.
In the managed workspace, pass the session CA as the `proxy_ca` build secret;
the Dockerfile also builds normally in GitHub Actions without that secret.

CI checks this Worker and builds the complete upstream application and image.
The existing Deploy Apps workflow deploys the new Container Worker after merge
and creates its custom domain. Existing frontend CI remains in place. The
account already has Workers Paid and Containers. This integration adds a
separate workload, capped at ten simultaneous Containers with a 15-minute idle
sleep. Live provider requests, data caches, OAuth state and scene/debug state
are not shared between users. Ephemeral Container disk is not durable storage;
export scenes before a Container is replaced. User uploads stay in the browser.

## Connections

Configure the `godseye` Worker's secrets with Wrangler or the Cloudflare dashboard.
Alternatively, set the repository Actions secret `GODSEYE_GOOGLE_MAPS_API_KEY`;
the Deploy Apps workflow installs it as `GOOGLE_MAPS_API_KEY` after deployment.
Do not commit values. Source presence flags are **configured**, not verified health;
actual source freshness/failure remains in each upstream layer's panel.

| Connection | Runtime secret/setting | What it adds |
| --- | --- | --- |
| Google Maps | `GOOGLE_MAPS_API_KEY` | Licensed photorealistic 3D and browser place search |
| Google Places server | `GOOGLE_MAPS_SERVER_API_KEY` | Server-side Places context, separately restricted |
| OpenAI (optional) | `OPENAI_API_KEY` | Full upstream realtime AI voice and visual grounding; browser commands work without it |
| AISStream | `AISSTREAM_API_KEY` | Observed live ship positions, subject to its available receiver coverage |
| NASA FIRMS | `FIRMS_MAP_KEY` | VIIRS/MODIS active-fire observations |
| TomTom | `TOMTOM_API_KEY` | Traffic flow observations; the original animated vehicles remain labelled simulated |
| Mapillary | `MAPILLARY_CLIENT_TOKEN` | Street-level images and coverage |
| OpenSky (optional agreement) | `OPENSKY_LICENSED=true`, `OPENSKY_CLIENT_ID`, `OPENSKY_CLIENT_SECRET` | OpenSky global snapshots and historical tracks |
| Launch Library 2 quota upgrade | `LL2_API_TOKEN` | Higher space-launch request allowance |
| Cesium ion (optional) | `CESIUM_ION_TOKEN` | Alternative Google 3D route, only with an account/plan allowing this deployment |

Browser Google, Cesium and Mapillary tokens are public by provider design and
returned only to authenticated business sessions. OpenAI, AISStream, FIRMS,
TomTom, OpenSky and server Maps credentials never enter the browser build.

For Google: enable Maps billing and Map Tiles API, create a browser-restricted
key allowing `https://godseye.basyrix.com/*`, restrict the key to the APIs it
uses, and set the project's quotas. If Google place search is wanted, enable
Places API too. Use a separate server key for server-side Places. The app keeps
Google's original attribution visible, including recordings, and never proxies,
stores or rehosts Google tile content. The supplied key passed a server-side root request, but browser access was
rejected for this new domain. Its website restriction must include
`https://godseye.basyrix.com/*` before Google 3D can load here.
No licence or billing change was made by this code change; the operator must supply the Google project/key.

## Source coverage

The upstream catalog is retained, including these keyless or public feeds:

- Regional civilian aircraft and military aircraft: adsb.lol with original
  timestamps and coverage. Civilian coverage is 250 nautical miles around the
  current globe view, **not a global census**. OpenSky is opt-in after an agreement.
- Satellite orbital elements: CelesTrak; trajectories are propagated from TLEs.
- Earthquakes: USGS; fire perimeters: WFIGS/InciWeb.
- Weather, radar, lightning, forecast wind and cyclones: upstream NOAA/NWS,
  ECMWF and other documented weather sources, each retaining provenance.
- Public road-camera catalogs and still/HLS feeds where available: upstream
  municipal/regional packs, including Finland, Delaware, Norway, British Columbia
  and Calgary. Coverage depends on each publisher and network.
- Bikeshare: GBFS; transit: MBTA, CapMetro, Metro Transit, OVapi, Entur,
  TransLink and HSL as implemented upstream.
- Radio directories: Radio Browser; USB SDR/ADS-B receiver controls remain.
- Launches: Launch Library 2; geographic context: Natural Earth.
- Military installations, ALPR locations and infrastructure: upstream OSM and
  bundled open datasets, retaining attribution and source limitations.
- Regional news: GDELT. The research/personal-only Google News RSS path is bypassed.
- Tenant fleet detections: the existing authoritative Basyrix Shield API.
- Own assets: GeoJSON points, lines, polygons, building heights and existing
  scene/data-pack import tools. No fabricated contacts are added.

The upstream source register and its attributions are authoritative:
[DATA_SOURCES.md](https://github.com/bilawalsidhu/gods-eye-view/blob/591f299d11f38a612629a274463196d57ae3862e/DATA_SOURCES.md).
Free API access is not a grant of commercial data rights. The upstream MIT
licence covers code, not every dataset. The bundled TeleGeography cable source
is replaced by an unavailable-source adapter; import independently owned/open
cable GeoJSON instead. Its renderer remains available. The example Nepal event
assets are excluded from the hosted package; scene creation/import is retained.
Google, OpenSky and other source-specific agreements are not purchased by CI.

## Upgrade and validation

`upstream-package-lock.json` updates the original dependency lock within its
existing version ranges to remove the three audit findings (DOMPurify, Sharp
and source-map-js). The integration install audits cleanly.

Change `upstream.lock.json` to a reviewed commit, run `prepare.mjs`, inspect the
upstream changelog, and rerun the tests/build/image/desktop/mobile QA. Acquisition
patches assert the expected upstream middleware markers and fail for review when
those change. No moving branch is used at build or deployment time.

Gateway tests cover plan checks, revoked/failed auth, cross-origin spending,
tenant/user isolation, cookie stripping, secret visibility, tenant-only fleet
scope and unavailable Containers. Browser checks must cover 1440px and 390px,
command execution, imports, layer controls and the fallback globe. Real microphone,
USB hardware and paid Google/AI/AIS connections need their corresponding device
or credentials; an absent connection is never reported as tested live.
