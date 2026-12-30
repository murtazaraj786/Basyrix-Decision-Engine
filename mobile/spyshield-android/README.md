# Basyrix Shield for Android

Kotlin app, platform APIs only (no AndroidX, no third-party libraries). It inspects installed apps
(package id, installer, signing certificates, APK hash for sideloaded apps, granted permissions,
launcher visibility), the three spyware capabilities (accessibility services, device admins,
notification listeners), system property names and security settings, then submits them to
`spyshield-api` and shows the verdict. See `services/spyshield-api/README.md`.

Sign in with a Basyrix Shield account, or enter a business enrollment code to report into a company's
SecOps console.

Personal accounts can open the native **Family safety** screen independently of spyware
scanning. This uses the real Family API for adult circle creation and invitation acceptance,
membership, visibility, pause/erase, location-free check-in/SOS and its activity feed.
It fails closed if the server lacks the versioned safety contract. It cannot be opened
with an enterprise enrollment code. The ordinary Family screen does not start GPS sharing or push SOS. A separate optional own-device offline GPS preview is described below; it never shares location. See `docs/family-shield.md` for the precise location release gate.

```bash
echo "sdk.dir=$ANDROID_HOME" > local.properties
./gradlew testDebugUnitTest assembleDebug          # app/build/outputs/apk/debug/app-debug.apk
# Release builds are signed in CI: .github/workflows/release-android.yml
# Locally: export SPYSHIELD_KEYSTORE / SPYSHIELD_KEYSTORE_PASSWORD / SPYSHIELD_KEY_ALIAS / SPYSHIELD_KEY_PASSWORD
./gradlew assembleRelease
```

## Own-device offline GPS preview

The My own offline GPS map screen uses Android GPS_PROVIDER only. Review permission is separate
from Start; approximate-only permission stays off. It accepts only fresh, non-mock fixes after
the explicit session starts, for at most five minutes. Stop, screen focus/background/lock,
stale/error/permission/provider loss clear the in-memory displayed position and unregister the
listener. No GPS history, storage, logging, upload, remote enrollment, other-person tracking,
background permission/service, geocoder or external map tiles. This foreground preview is not
an emergency or wandering safety solution.

The APK bundles a general whole-country Mauritius offline roads/coastline pack derived from the
public Geofabrik OSM extract, source replication 2026-12-23T21:21:27Z. © OpenStreetMap contributors,
Open Database License 1.0: https://opendatacommons.org/licenses/odbl/1-0/ and
https://www.openstreetmap.org/copyright. See `app/src/main/assets/maps/mauritius/metadata.json`
for provenance, hashes and coverage, and `tools/build-mauritius-road-pack.py` to reproduce the
redistributable derived database from the public PBF with osmium 4.2.0. No location of a user is
used to select or build the pack. Roads/coastlines only, not a complete map or routing engine.
Outside covered geometry the view explicitly shows a local coordinate/accuracy grid.

Physical release gates: install an isolated test build, confirm explicit OS permission and
separate Start, indoor/outdoor real GNSS, not cached or mock fixes, map accuracy/zoom on Android,
approximate/denied permission, GPS disabled, Stop, timeout, screen lock/app switch, resume not
auto-starting, no data transfer or persistence, and no GPS activation via a Family/server request.
Synthetic JVM tests do not prove physical device behavior. Real adult safety sharing remains a
separate reviewed feature.

### Offline map pack catalogue (own-device GPS)
GPS remains local and works globally where the device receives a fresh precise GNSS fix.
Manually select Mauritius road/coastline data, UK + Ireland generalized overview (GB and NI included),
a worldwide major-highway/coastline overview, or coordinate grid. Overviews use Natural Earth
1:10m data, deliberately limited zoom and no street-level/navigation claims. Coverage can be absent.
No private coordinates, viewport or telemetry are sent to map providers; no runtime tile API.
Catalogue entries are pinned in the signed app (fixed asset path, byte count, SHA-256, line count,
format and attribution). Optional one-time local document import only accepts the exact reviewed
pack for the selected entry; unknown, changed, truncated or oversized files fail closed to grid.
File import stops/clears GPS first, uses local document providers, never persists URI or position.
The generation tool and metadata preserve source archive SHA-256, version, license and bounds.
Future street-level country packs must be independently sourced, licensed, reviewed and pinned;
the global overview is not a substitute for full street data. Geofabrik UK high-detail PBF is >2 GB
and is not downloaded or bundled. Add smaller reviewed regions rather than runtime tile fetching.

APK/AAB packaging note: AAPT transparently decodes `roads.brm.gz` to `roads.brm` in the app assets.
The loader checks a separate pinned decoded size and SHA-256 before parsing; the original compressed
catalogue remains mandatory for file imports and the canonical source/web pack paths remain unchanged.
After assembleDebug, run `python3 tools/verify-packaged-road-packs.py app/build/outputs/apk/debug/app-debug.apk`.
CI checks actual debug APK contents, and the release workflow verifies both APK and AAB map bytes before
publication. A mismatch fails the build/release; it is never accepted as an unverified pack.

## Private installed-app check (basic on-demand AV)

Available before sign-in; adult owner explicitly starts. Reads visible non-system base/split APK
files and hashes locally against the existing bundled `local-file-indicators.txt` snapshot. No
account, server request, app-data access, network, durable report, automatic removal or background
scanner. Stop, leaving the screen or starting again clears the in-memory result; stale workers
cannot resume after a new scan. Reviews installer metadata, missing signing information and enabled accessibility,
device-admin/notification access separately from exact-file matches. Installer/package names do
not verify a publisher. Recognized stores do not exempt a package from hashing. Unknown source is
review-only; legitimate companion plugins can appear. App settings are opened only by user action.

Scope limits: 256 apps, 512 APK parts, 64 MiB/file, 512 MiB aggregate, 30-second scan deadline;
visible system apps excluded, missing/unreadable/changed files skipped and counted. No hash match
means no known match in inspected parts only, not safety. A partial app can still have a match.
The existing private chosen-file check and optional consented cloud app-inventory scan are separate.
The public snapshot is dated, not an up-to-the-minute general AV catalogue. Android package
visibility, provider/OS restrictions and physical-device behavior limit coverage; no real-time
protection, whole-device scan, child tracking or emergency reliability is claimed.

Exact installed-file and serious high-confidence IOC findings include optional owner-directed
connectivity guidance. The only network-related action is opening Android's system connectivity
settings on an explicit tap. No network state changes, session killing, root privileges or remote
containment are attempted. Disconnecting may interrupt emergency, family location and SOS services;
keep emergency access and alternative communications, preserve evidence and obtain expert advice.
No drastic isolation advice is shown for installation-source or permission review alone.
