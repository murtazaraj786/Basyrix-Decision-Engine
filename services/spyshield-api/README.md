# spyshield-api: Basyrix Shield detection backend

Basyrix Shield checks supported diagnostic artifacts, mobile app inventory and links for known
indicators and investigation-worthy behavior. It cannot prove a device is clean. Consumers sign in at
[Shield](https://spyshield.basyrix.com/); approved businesses enroll authorized company devices
and receive relevant detections in SecOps. The current Android signed app also offers private
selected-file and bounded visible APK/split hash checks that do **not** call this backend.
See [release and capability guide](../../README.md#shield-release-and-capability-guide).

```
 iPhone ── sysdiagnose ──┐                      ┌── spyshield-api (this) ──┐
                         ├─ parsed in browser ──┤   detect (IOC+heuristic) ├─► consumer result / history / alerts
 Android ─ bug report ───┘   (app/spyshield-web)│   plans, retro-hunt      ├─► SecOps situation queue (enterprise)
 Android ─ Basyrix Shield app ───────────────────────┘                   └─► signed webhooks (enterprise)
                                   ▲ daily cron: 19 STIX feeds from Amnesty / Citizen Lab / Kaspersky / ECHAP … (+3 bundled)
```

| Piece | Path |
|---|---|
| Detection API (Cloudflare Worker + D1) | `services/spyshield-api/` |
| Consumer web app / PWA | `app/spyshield.html`, `app/spyshield-web/`, `app/spyshield-sw.js` |
| Frontend Worker (`spyshield.basyrix.com`) | `frontends/spyshield/` |
| Android app (Kotlin, no third-party deps) | `mobile/spyshield-android/` |
| Enterprise protection and tenant-isolated company inventory readiness (no device positions) | `app/spyshield-protection.html`, `rust/spyshield-api/src/endpoint.rs` |
| Consumer accounts | `services/auth-api` `POST /auth/signup/spyshield`; `spyshield` surface in `services/shared/auth/permissions.ts` |

## Detection

**Known spyware.** Published indicators from the
[MVT indicators index](https://github.com/mvt-project/mvt-indicators), plus campaigns published only as
report tables (11,530 at snapshot time):
Pegasus (NSO), Predator (Intellexa), Hermit (RCS Lab), KingsPawn (QuaDream), DevilsTongue
(Candiru), Helios (Wintego), Operation Triangulation, WyrmSpy/DragonEgg (APT41), NoviSpy,
EagleMsgSpy, Cellebrite traces, ResidentBat, DarkSword, Coruna, Morpheus, Spyrtacus, BTMOB, and
ECHAP's stalkerware/watchware list, and **AdFection** (see below). Matched against domains (including subdomains), URLs, IPs, process
names, file paths (including directory indicators), APK hashes, app ids, signing certificates,
Android system properties and configuration profiles. New feeds MVT adds are picked up
automatically (`discoverFeeds`). A snapshot is bundled (`src/ioc-snapshot.json`, `npm run snapshot`)
so a fresh deploy detects from the first request; the cron refreshes into D1.

**AdFection: zero-click spyware through targeted ads (Citizen Lab + Confiant, 2026-10-15).**
Discover-Tech's Controlium platform bought ad placements in about 200,000 apps and websites,
screened each viewing device by advertising ID and IP, and handed the ones it picked to Candiru
for a zero-click infection (45 Al Jazeera devices confirmed). Neither report ships a STIX bundle,
so their indicator tables are transcribed verbatim into `feeds/adfection-*.stix2` (`bundled` in
`feed-catalog.ts`; they ship in the snapshot and the cron never tries to fetch them). Three feeds,
because the evidence means different things:

| Feed | What it is | Verdict on a hit |
|---|---|---|
| `adfection_candiru` | Candiru validator, profiling, C&C and CloudFront delivery hosts; Windows sample hash | compromised |
| `adfection_bindecy` | Bindecy (zero-click exploit vendor) infrastructure | compromised |
| `adfection_adtech` | Discover-Tech ad servers, cookie sync, SDK C2; Intelos profiling | suspicious only (`adtech` category) |

Discover-Tech served around 10 million ads a day, mostly to people nobody was targeting, so
seeing its ad servers alone never says "infected". Left out on purpose: shared or reassignable
hosts (`cloudflare-dns.com`, the S3 creative bucket, a rented Azure IP, a redacted partial IP) and
the advertised brand `akedo.gg`. To update, edit the bundle and run `npm run snapshot`.

**Unknown spyware.** Behavioural heuristics that don't depend on names (`src/detect/`):
- iOS: processes delaying shutdown from outside the sealed OS (Kaspersky's shutdown.log method),
  binaries running from `/private/var/db|tmp|root`, Apple-daemon look-alikes, and crash clusters
  in the zero-click attack surface (iMessage transcoder, BlastDoor, ImageIO, …).
- Android: review sensitive permissions and unverified installation provenance in context.
  Notification access and missing launcher icons may be normal companion functionality;
  they are not observed exploitation. No publisher is authenticated by a familiar app name,
  installer or reported signing digest. Strong reported accessibility/device-admin access
  combinations remain suspicious, while passive permission/source reviews are hygiene findings,
  not an infection diagnosis. Known indicators and staged-artifact detection remain independent.
  Permission/administrator review evidence and safe actions are visible on every plan.
- Exposure: iOS versions still open to FORCEDENTRY, Triangulation, BLASTPASS, the 2023 Predator
  chain, Graphite's iMessage zero-click (CVE-2025-43200), the Pegasus iMessage zero-click found in
  Serbia (fixed by 18.4.1), the WhatsApp-delivered ImageIO DNG chain (CVE-2025-43300) and the
  CoreGraphics zero-day (CVE-2026-86950, iOS 26.7.1) (Apple-advisory fixed versions only); iOS
  older than 18 flagged as unsupported; Android patch age; root / SELinux / bootloader / Play
  Protect / ADB.

**Retro-hunt.** Minimized artifacts are kept for 180 days. When feeds update, old scans are
re-checked and any new match raises an alert (in-app, SecOps, webhook).

## Anti-malware (`src/malware.ts`)

Beyond the spyware campaigns, scans are checked against known malware from three public abuse.ch
feeds (CC0, no API key), pulled by the daily cron:

| Feed | Kept | Matched against |
|---|---|---|
| MalwareBazaar recent CSV | Android APK sample SHA-256s | installed apps' APK hashes (sideloaded apps), file hashes |
| ThreatFox recent JSON | domains, URLs, IPs at confidence >= 75; Android sample hashes | reported domains/IPs/links, APK hashes |
| URLhaus online list | live malware URLs | pasted links (link checker), reported links |

They're far larger than the spyware feeds and grow daily, so they live in the `malware_iocs`
table (`PRIMARY KEY (type, value)`) and each scan looks up only its own values. Links, domains
and IPs age out after 30 days unlisted; hashes after two years. An installed app matching a known
sample makes the verdict `compromised`; contact with malware infrastructure alone is `suspicious`.
Free accounts see the verdict, which app to remove and the removal steps; Pro adds the family,
the matched indicators and their sources. Admins can force a pull with
`POST /spyshield/feeds/refresh?feed=malware`.

## Business protection and maps

The current protection console is [`/protection`](https://spyshield.basyrix.com/protection)
(approval and authentication required). It provides authorized business inventory, preview endpoint
enrollment and protection controls. `GET /spyshield/security/location-readiness` is served by the
endpoint Worker: an entitled fleet administrator can view eligible enrolled corporate equipment
within their own tenant, with location collection explicitly off. It does not return position data.
The old God's Eye product is retired; retained aggregate routes and legacy filenames are
compatibility surfaces, not a current live map, employee location or camera capability.

Family safety and the own-device map are separate. The native Family app uses real circles,
invitations, location-free check-ins/SOS and member visibility; its capability endpoint reports
GPS disabled. The [local web map](https://spyshield.basyrix.com/my-location) uses no account, upload
or external tile service and never sends the device position to the API. Existing legacy GPS
contracts are not a released recipient-sharing feature; see [Family consent boundaries](../../docs/family-shield.md).

## Plans (`src/entitlements.ts`)

Every scan runs every detector. Plans gate **detail, never the verdict**: a free user whose phone
matches Predator is told it's compromised and gets safety steps + the free Access Now helpline;
Pro shows which family, the evidence and full remediation.

| | Free (`spyshield`) | Pro (`spyshield_pro`) | Business (`customer`/`tenant_admin`) |
|---|---|---|---|
| Pegasus in full, iOS persistence checks, exposure, hygiene, link checks | ✓ | ✓ | ✓ |
| Other feed details and additional unknown-spyware heuristics | locked (still counted) | ✓ | ✓ |
| Contextual Android capability/access reviews | ✓ | ✓ | ✓ |
| History | last 3 | unlimited | fleet |
| Fleet enrollment codes, SecOps forwarding, signed webhooks, eligible corporate-device readiness | | | ✓ |

Upgrading = an admin adds `spyshield_pro` via `PATCH /auth/users/:id` (no payment provider is
wired yet; the Upgrade button mails `spyshield@basyrix.com`).

## Privacy, by construction

- The sysdiagnose / bug report is parsed **on the device**; only indicator-relevant fields are
  sent (`src/validate.ts` drops everything else and caps every list).
- Detection scans use Cloudflare country context for aggregate reporting, not precise GPS;
  rate limits key on a salted hash of the IP. No precise position is supplied by the private map.
  The legacy Family GPS data contract is separate; precise sharing remains unreleased.
- Company inventory is tenant-scoped; personal or browser devices are excluded from corporate
  location readiness. No company location collection is enabled.
- Personal sessions can select or bulk delete their own non-enrolled scan history via the
  same-origin Shield web controls. Artifacts expire after 180 days; fleet data is governed separately.

## Honest limits

- **No iPhone-wide scanner.** iOS sandboxing prevents ordinary apps from inspecting other
  applications' private data or system logs. Shield analyzes user-supplied diagnostics in its
  browser flow; the separate [iOS Swift package](../../agents/shield-ios/README.md) is a
  user-selected-file fingerprint foundation, not a signed distribution.
- A sysdiagnose doesn't contain network history, so Pegasus *domain* indicators can only fire on
  iOS via the link checker; MVT on an encrypted iTunes backup sees more (planned importer).
- The Android app can't list other apps' processes (Android 7+) or read `/data/local/tmp`; the
  bug-report path covers those.
- No scanner can prove a phone is clean. The UI says so.

## API

```
GET  /spyshield/health                       public
GET  /spyshield/public/status                public: feeds + indicator counts
POST /spyshield/public/check-link            public, rate-limited: {text|url}
GET  /spyshield/me                           plan + entitlements
POST /spyshield/scans                        session/API key, or X-SpyShield-Enrollment: <code>
GET  /spyshield/scans[/:id]
POST /spyshield/scans/delete {confirm:true, ids:[...]} or {confirm:true, all:true}
DELETE /spyshield/scans/:id (personal session, same Shield origin only)
GET  /spyshield/alerts        POST /spyshield/alerts/:id/read
GET|POST /spyshield/enrollments  DELETE /spyshield/enrollments/:id        business
POST /spyshield/enrollments/:id/test                                      business, 6/hour: checks SecOps (writes nothing), sends a signed spyshield.test webhook
GET  /spyshield/godseye?days=30[&scope=tenant]                            legacy aggregate compatibility
GET  /spyshield/security/location-readiness                              endpoint Worker; tenant fleet admins; no position
GET  /spyshield/feeds  POST /spyshield/feeds/refresh[?feed=id]  POST /spyshield/retrohunt   admin
```

Webhooks: `X-SpyShield-Signature: sha256=HMAC_SHA256(secret, X-SpyShield-Timestamp + "." + body)`.

Delivery health: every SecOps forward and webhook delivery (from a fleet scan, a retro-hunt or a test) is
recorded per enrollment and destination in `enrollment_deliveries`: last outcome, HTTP status, a plain
reason, last success and the run of consecutive failures. `GET /spyshield/enrollments` returns it as
`delivery.secops` / `delivery.webhook`, and the Business tab shows it, so a rejected ingest key or a dead
SIEM endpoint is visible instead of detections disappearing.

## Deploy

Production is owned by the scoped [Deploy platform workflow](../../.github/workflows/deploy-workers.yml)
and reusable Shield deployment, not ad hoc Wrangler secret writes. See
[Shield split](../../docs/shield-split.md) and
[CI and production deployments](../../docs/ci-and-deployments.md) for ownership, verification
and the current ML-DSA public-verifier/ingest-key process. Never copy the session issuer
private key or rotate unrelated credentials for a documentation or frontend-only change.

Android releases: run **Actions → Release Android app** (or push a tag `spyshield-android-v1.2.3`).
It tests, builds and signs the APK with the release key from GitHub secrets, refuses to publish
unless the signing certificate matches the pinned fingerprint
(`1d06a935…5d55`, CN=SpyShield by Basyrix), uploads it to the `spyshield-downloads` R2 bucket,
creates a GitHub release, and checks the live download's hash. `spyshield.basyrix.com` serves it
at `/downloads/spyshield.apk` with `/downloads/spyshield.apk.sha256` and
`/downloads/spyshield-release.json`, and the Android page shows the version and checksums. Secrets
needed: `SPYSHIELD_KEYSTORE_B64`, `SPYSHIELD_KEYSTORE_PASSWORD`, `SPYSHIELD_KEY_ALIAS`,
`SPYSHIELD_KEY_PASSWORD`. Losing the keystore means existing installs can't be updated, so keep
an offline backup.

## Tests

```bash
npm run typecheck && npm test   # detection, plans, synthetic routes and privacy contracts
cd ../../app && npx playwright test test/spyshield.spec.ts     # consumer flow end to end
cd ../mobile/spyshield-android && ./gradlew testDebugUnitTest assembleDebug
# Repository CI also runs the Rust parity vectors and disposable Worker HTTP contracts.
```

Personal scan deletion requires a signed-in personal cookie and the Shield same-origin request.
Selected IDs (1–200 distinct) must all exist and belong to that session's tenant/subject
with no enrollment ID; a missing/foreign ID fails the whole selection (404). Repeating a
completed selected deletion has no further effect; refresh history after a stale selection.
All-history deletion includes hidden older personal scans and is repeatable (zero on retry).
The scan-delete trigger deletes matching alerts in the same SQLite operation; retrohunt
alert inserts require an extant scan. Preexisting orphan alerts have no reliable enrollment provenance and are deliberately
retained until separately reviewed; the control never guesses their ownership.
No account, session, role, subscription, Family state, rate limit, fleet enrollment or
delivered SecOps/webhook data is deleted. Earlier location-free Family safety events
remain governed by their retention policy. Infrastructure backup retention is not changed.
Deploy both Worker implementations before the new web history controls; legacy API-key
DELETE requests now fail closed rather than inherit an enterprise read scope.
