# Basyrix / Shield engineering handoff, 24 December 2026

Read this alongside [CLAUDE.md](../../CLAUDE.md), the [root README](../../README.md),
and the [CI/deployment guide](../ci-and-deployments.md). This is an engineering snapshot, not
a credential store, marketing promise, or permission to activate unreleased functionality.
As of the handoff, the inspected `main` was
`8012e070b8f201c679e6493d242d8eb49087539c` (merged [#145](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/145)).
Check live main, GitHub release/workflow state and the public manifests on resuming; merging source,
passing tests, deploying a Worker and publishing a client binary are separate events.

## 1. Security and CI baseline

- 21 December: GitHub worm-exposure review found no known indicators in the observed repository/branch
  scope (25 repositories, 136 branches). It does not establish absence of deleted history, compromised
  local machines, unobserved credentials, or future attacks. Read-only Cloudflare account/Worker/DNS
  review found no confirmed compromise in the observed scope. No blanket clean bill of health.
- The dependency review examined 23 npm roots. Findings included Vite, semver, WebSocket tooling,
  cross-spawn, minimatch and terser; patched roots subsequently audited clean **at that check**.
  [#99](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/99) updated audited dependencies (including Rust serde JSON, URL parsing and SQLite) and
  hardened CI checkout. [#100](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/100) replaced Chrono with our narrow UTC timestamp adapter in the
  Worker SDK; 171 Rust tests and WASM workspace check passed. Keep the vendored SDK patch and
  adapter documented, no silent reintroduction of Chrono. [#113](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/113) patched Axios/Hono and
  [#133](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/133) corrected the SecOps sandbox Axios audit. Re-audit current lockfiles rather than
  assuming dated results still hold.
- Public repository CI uses scoped GitHub Actions jobs; do not remove security gates or hide
  failures to reduce costs. Use pinned CI toolchains, dependency lockfiles and the existing
  `Deploy platform` orchestration. Worker deployment is separate from Android or desktop release.

## 2. Current production and release evidence

| Component | Verified state | Evidence |
| --- | --- | --- |
| Android Shield | Signed APK 1.0.7, version code 107. Original signing identity recovered and restored through secure release settings (do not rotate casually). APK SHA-256 `4c4b3e2fd0863acafa4a1508c58169d8b8352d6752730b3decfa7abd7739a5bc`. | [download](https://spyshield.basyrix.com/downloads/spyshield.apk), [manifest](https://spyshield.basyrix.com/downloads/spyshield-release.json), [checksum](https://spyshield.basyrix.com/downloads/spyshield.apk.sha256); release workflow [51554400382](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51554400382) on `a26626c1ca4176f362ee0753c5d9e6e82a229dc3`. |
| Consumer and business API | Contextual permission review live; TS and Rust parity retained. Personal scan deletion and location-free native Family safety live. | [#118](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/118), [#138](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/138), [#142](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/142), [#146](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/146); platform runs [51542689952](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51542689952), [51558403787](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51558403787). |
| Local maps | Android built-in, foreground own-device GPS; web same-origin own-device map at [my-location](https://spyshield.basyrix.com/my-location). No cross-person sharing. | [#132](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/132), [#134](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/134), [#135](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/135), [#139](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/139), [#140](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/140), [#141](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/141). |
| Enterprise endpoint | Protected [console](https://spyshield.basyrix.com/protection), tenant-scoped corporate inventory and location readiness (collection off). Android company posture local only. | [#117](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/117), [#143](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/143); deploy [51552975805](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51552975805). |
| Public sites | Basyrix root, Shield, enterprise, standalone Shield, workspace and wearables refreshed; no retired God's Eye current-product claim. | [#114](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/114), [#115](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/115), [#116](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/116), [#147](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/147), [#149](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/149); successful deploys [51560377416](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51560377416), [51561110254](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51561110254); public pages independently checked. |
| Documentation | Root README and eight product/service documents updated; local links/anchors, CI/security and iOS package checks passed. | [#148](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/148); CI [51559722507](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51559722507), security [51559722459](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51559722459), package [51559722513](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51559722513). |
| Desktop/browser artifacts | 0.1.2 published gated unsigned Windows/browser preview, source [#145](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/145). Public manifest verified HTTP 200, signed:false, preview:true, published 2026-12-24T10:12:21Z. | [download page](https://spyshield.basyrix.com/protection#agents), [public manifest](https://spyshield.basyrix.com/downloads/agents/shield-agents-release.json), [0.1.2 release run 51562392053](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51562392053), [51561222009](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51561222009) CI, [51561222102](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51561222102) security, [51561775793](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51561775793) platform deploy. Release workflow and manifest verified; no independent gated binary install or real host test claimed. |

The signed Android release used the existing certificate, not a replacement/self-signed identity.
The release job passed tests, signed build, actual packaged APK/AAB road-map byte verification,
pinned certificate validation, authenticated R2 upload/readback byte equality and GitHub release
creation. The separate anonymous GitHub-hosted public HTTPS smoke failed with HTTP 403; an
independent normal public download returned HTTP 200 and matched the exact expected hash and
certificate. Record both outcomes, not a falsely green workflow. Never weaken WAF/zone protection
just to turn the runner's anonymous smoke green. Preserve original signing identity and keep
credentials out of source, logs and handoff docs. [#112](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/112) corrected certificate verifier;
[#140](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/140) fixes AAPT's decoded road asset packaging with pinned decoded SHA-256 and size;
[#141](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/141) distinguishes authenticated verified origin publication from anonymous edge verification.
Do not treat a runner 403 as proof that the published artifact is corrupt or absent.

Windows/browser 0.1.2 release run 51562392053 succeeded on exact main
`8012e070b8f201c679e6493d242d8eb49087539c`, including version, browser, Windows
and publish jobs and authenticated R2 manifest readback. The public manifest was fetched
independently and its two asset sizes and SHA-256 digests matched the official
[GitHub release](https://github.com/murtazaraj786/Basyrix-Decision-Engine/releases/tag/shield-agents-v0.1.2):

| Published artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Windows x64 EXE | 4302336 | `2758dfc265a9c99616f6021dc661a0d17bddc6d778a6363cc78b609ced391e1b` |
| Browser ZIP | 10291 | `7f85243bcacea622b47fcc971c2f43146e3ca967642f3bc9cc3b8549e3fe0ea6` |

Metadata/publication assurance is not an independent gated binary download or live host install.
The package is unsigned; trusted signing and physical host testing remain separate gates.

## 3. Android safety and protection

### Family safety

[#118](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/118) adds the real native Family screen for signed-in personal accounts: adult
self-consented circles and single-use invitations, membership/visibility, pause/erase,
location-free manual check-in/SOS, event acknowledgment and leaving. No push/emergency
dispatch or remote member GPS. Enterprise enrollment is separate. Native client checks
`GET /spyshield/family/location-capability` (disabled GPS, safetyVersion 1), uses safety-only
views and location-free SOS. Do not call retained legacy GPS routes to bypass that gate.

Own-device Android map [#132](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/132): separate deliberate Start, fresh non-mock GNSS, precise
OS permission, maximum five minutes, in-memory display/accuracy only; Stop, lock/background,
focus, expiry and provider/permission loss stop and clear. Mauritius public road/coastline
pack; [#134](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/134) adds UK/Ireland and world generalized Natural Earth overview (not worldwide
street mapping). Web [#135](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/135)/[#139](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/139) uses fixed first-party public asset bytes selected
locally, browser location permission/watch and equivalent foreground lifetime. No position
uploads, third-party tile requests, history, sharing, background tracking or emergency claim.
A physical handset/browser permission and GNSS test remains necessary.

### Local AV, detection and safety guidance

- [#110](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/110) provides user-selected-file local SHA-256 matching; [#144](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/144) adds explicit,
  owner-initiated bounded scan of visible non-system APK base/split parts against the bundled
  dated indicator snapshot. No account needed, uploads, app-data access, archive extraction,
  persistent report, real-time scanning, automatic quarantine or automatic remediation. Bounds:
  256 apps, 512 parts, 64 MiB/file, 512 MiB aggregate, 30 seconds. Missing/changed/unsupported
  files are counted/skipped; a non-match is not proof of safety.
- Keep optional authenticated cloud inventory/diagnostic and link scan separate from private
  local AV. [#142](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/142) corrected passive installer provenance findings; [#146](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/146) separates
  contextual permissions from threat verdicts across TypeScript and Rust. Notification access,
  a hidden plugin launcher and reported granted permissions do not authenticate a publisher
  or establish an infection. No wearable/installer/package-prefix exemptions or fabricated cert
  pins. Unverified ordinary capability combinations are reviewable hygiene, not spyware claims;
  significant accessibility/device-admin combinations and high-confidence known IOCs remain
  actionable. All plans see the actual permission-review guidance; known indicator containment
  remains guarded by high-confidence serious IOC. Exact regression and disposable Worker tests
  passed ([51557018275](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51557018275) CI and [51557018315](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51557018315) security). No automatic isolation for
  hygiene-only cases.
- Serious known results offer user-directed guidance: only opens Android system connectivity
  settings after a tap. No network change, remote isolation, termination, removal, arbitrary
  command, personal-content collection or full EDR. Avoid interfering with emergency communications.
- [#138](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/138) adds selectable/bulk history deletion through same-origin signed-in personal session:
  only own non-enrolled tenant/subject rows, mixed foreign or missing IDs fail atomically,
  associated alerts deleted; all-history includes hidden older personal records. No fleet,
  account, Family state or already-delivered third-party alert deletion. Deletion/API parity
  tested; no live customer records in tests.

### Enterprise posture and EDR

[#143](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/143) is actual local Android OS posture review (API/patch, lock, USB debugging, own
management context), explicitly authorized and started on the device, cleared when leaving.
It is not connected to the console; enrollment code alone is not corporate ownership or
entitlement. Isolated signed incident verification fixture tests distinct synthetic device key,
immutable challenge, tenant scope, expiry/replay/revocation; no mounted network route or real
hardware proof. No DPC/MDM provisioning, remote locate, remote lock/wipe or automatic isolation.
Future enterprise containment requires verified managed corporate-device authority, explicit
incident authorization, visible operator notice, audit, duration and rollback on a disposable
properly owned physical device. Separate employee/person data entirely.

## 4. Recipient consent and GPS: outstanding, do not activate

No remote family, child/dependent, wearable or corporate GPS tracking is released. The only
position feature is the local own-device map above. The tenant-scoped [#117](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/117) location
readiness endpoint is real enrolled-corporate inventory, not sample or live coordinates:
entitlement and tenant fleet-admin controls, no positions/history, collection disabled, no
remote activation. No user or admin setting can substitute for local consent.

Legacy Family routes use dynamic membership and could disclose a previously shared fix or
sensitive historical event to later-joined members. They remain in source; the native location
capability is deliberately false. Do not present the legacy API as an approved sharing product.
Do not enable it from a UI, watch bridge, old client, or direct API call.

| Draft work (not merged or deployed) | Scope |
| --- | --- |
| [#119](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/119), [#121](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/121) | Isolated revocable adult lease, immutable audience, disposable actual ML-DSA session verifier, expiry/revoke/churn. |
| [#125](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/125), [#130](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/130) | Fresh challenge, Android hardware attestation and exact-key possession/revocation rehearsals. Synthetic proofs are not actual non-exportable hardware authority. |
| [#131](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/131) | Named adult recipient consent and status authorization; synthetic only. |
| [#120](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/120) | Separate enterprise signed-device consent challenge proof; no GPS or production device identity. |
| [#127](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/127), [#128](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/128) | Synthetic legacy membership disclosure/receiver regression and separate guardian enrollment safeguard design. Not a child-tracking implementation. |
| [#129](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/129) | Temporary fail-closed legacy GPS pause, **not merged**; owner asked to fix underlying consent first. Preserve as reference, do not deploy it as the finished fix. |
| [#137](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/137) | Permanent membership review correction draft. Affected-circle membership/role/name epochs invalidate unbound legacy visibility, additive migration means old grants need fresh consent; explicit adult selected-recipient review rejects stale/foreign/duplicate audiences and does not issue a grant or coordinates. Safety check-ins/SOS and erase remain available. Exact CI [51543266548](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51543266548) and security [51543266565](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51543266565) passed at draft head `6a1c9346f94d55ba52a06741c3ed69fb1f2633b4`. No production migration, merge or live data. |

Next gate is an independently reviewed co-located/revocable session and Family authorization
boundary, fresh verified device identity, explicit local independent adult consent for selected
named recipients, immutable scoped audience and atomic revocation/expiry/membership changes,
safe retention/erase, actual hardware and lifecycle validation. Do not infer consent from past
membership, enrollment or role. Prepare a migration/compatibility review and synthetic
staging-only tests before production. First-party private map only: public tile/geocoding/
analytics services must never see real fix-derived map bounds/coordinates. Verify application
privacy, abuse-prevention controls, DPIA and legal/guardian authority independently. Guardian
or dependent tracking would require a separate lawful, accessible authority/assent/objection
design; not an extension of the adult route. Managed-company equipment requires separate
ownership and operator consent, not staff surveillance.

Wearable page [#122](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/122)/[#149](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/149) is a transparent proposed Bangle.js 2 path (a nearby paired
phone is needed for online delivery), not a shipped integration. Proposed £38/year software
and £340 upfront Pro Plus watch/tracker plus £38/year are illustrative offers, not accepted
orders or a working telemetry plan. No hardware shipping or live watch data; compatible
device/firmware, consent, battery, connectivity, reliability, security and physical validation
are outstanding. Do not claim standalone cellular watch capabilities.

## 5. Desktop, browser and iOS boundaries

- Windows/browser 0.1.2 release from [#145](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/145) is a narrowly scoped opt-in Chromium preview
  setup helper: normal read-only browser discovery, explicit per-browser staged local bundle,
  manual user Load unpacked. It does not silently install an extension, force-write browser
  profiles or autorun a remote tool. The 0.1.2 publication metadata and corresponding GitHub release asset digests were verified;
  0.1.1 is historical. A real approved-account gated download and physical install remain
  to be exercised. Trusted Windows signing and managed store publication are outstanding;
  never replace them with an untrusted cert.
- Existing Windows endpoint is a visible process/TCP evidence preview. Optional response and
  isolation modes remain preview-only on an authorized disposable VM with explicit local
  privileges, audit, rollback and independent verification; no arbitrary remote shell,
  process kill, covert operation or production EDR claim. Browser DLP is limited to supported
  composers and local patterns, not complete AI protection or semantic detection.
- [#109](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/109) is Defender-independent ClamAV one-file on-demand Windows/macOS prototype;
  engine/database separately installed by an administrator in verified protected paths.
  Actual protected installation, current official signatures, performance and release signing,
  update/quarantine/restore are gates. Not continuous AV; don't disable existing protection.
- [#111](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/111) is an iOS selected-file Swift package foundation, not a standalone signed app,
  production catalogue or whole-device AV. Windows customer-trusted Authenticode signing,
  Apple Developer ID/notarization and iOS signing/provisioning/store review remain outstanding.
  Keep official platform boundaries and costs separate from unrelated consumer subscriptions.

## 6. Public-site and documentation context

Public product pages now distinguish mobile diagnostics, local AV reviews, Family safety,
own-device maps, and premium EDR readiness from actual full AV/EDR or remote tracking.
Use [Basyrix](https://basyrix.com/), [Shield](https://basyrix.com/shield),
[enterprise](https://basyrix.com/enterprise), [standalone Shield](https://spyshield.basyrix.com/),
[workspace](https://basyrix.com/workspace), [wearables](https://basyrix.com/shield/wearables),
and [local web map](https://spyshield.basyrix.com/my-location).
Legacy God's Eye product is retired: retained filenames/routing are compatibility only;
no old captures or claims of surveillance. Public street-map showcase is synthetic,
not a private map. Update actual relevant product sections/screenshots with realistic
synthetic fixtures; don't use private records. Preserve the existing Basyrix design tokens,
responsive/layout, accessibility and motion rules in CLAUDE.md. Verify mobile, standard desktop
and widescreen, and honor reduced motion. [#147](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/147) CI [51559913502](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51559913502) and security
[51559913306](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51559913306), [#149](https://github.com/murtazaraj786/Basyrix-Decision-Engine/pull/149) CI [51560617823](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51560617823) and security [51560617865](https://github.com/murtazaraj786/Basyrix-Decision-Engine/actions/runs/51560617865) passed.

## 7. Pointers and checks for the next engineer

- Android source: [mobile README](../../mobile/spyshield-android/README.md);
  `mobile/spyshield-android/app/src/main/java/com/basyrix/spyshield/` includes
  `FamilyClient.kt`, `OwnLocationActivity.kt`, `OwnLocationSession.kt`,
  `LocalAvScan.kt`, `LocalFileScan.kt`, `ContainmentGuidance.kt`,
  `EnterprisePosture.kt` and respective Activities. Canonical public map provenance:
  [map attribution](../../mobile/spyshield-android/app/src/main/assets/maps/ATTRIBUTION.md).
- API: [detection backend](../../services/spyshield-api/README.md),
  [service split](../shield-split.md); `services/spyshield-api/src/detect/android.ts`,
  `rust/spyshield-api/src/detect/heuristics.rs`, entitlement shaping and Family implementation
  in both ports. Actual disposable HTTP suite in `services/contract-tests/spyshield/`;
  parity vectors generated from TypeScript. 
- [Family contract](../family-shield.md), [web local-map contract](../shield-own-location-web.md),
  [EDR design](../shield-edr.md), [endpoint preview](../shield-endpoint-preview.md),
  [standalone antivirus](../shield-standalone-antivirus.md),
  [local posture synthetic incident fixture](../../prototypes/android-enterprise-posture/README.md).
- [desktop README](../../agents/shield-desktop/README.md),
  [browser README](../../extensions/shield-browser/README.md),
  [iOS README](../../agents/shield-ios/README.md).
- [Android release workflow](../../.github/workflows/release-android.yml),
  [desktop/browser release workflow](../../.github/workflows/release-shield-agents.yml);
  [platform deploy workflow](../../.github/workflows/deploy-workers.yml).

Run selected exact-head CI before merging and verify live publication independently. Local
developer checks (using supported pinned toolchains, synthetic fixtures, disposable workerd/D1;
no production users or positions):

```bash
# From mobile/spyshield-android
./gradlew testDebugUnitTest assembleDebug
python3 tools/verify-packaged-road-packs.py app/build/outputs/apk/debug/app-debug.apk

# From services/spyshield-api (install lockfile deps first)
npm run typecheck && npm test

# From repository root
cargo test --manifest-path rust/Cargo.toml --workspace --locked
node --test prototypes/android-enterprise-posture/incident-boundary.test.mjs
node --test scripts/test/shield-protection-gate.test.mjs

# From services/contract-tests (install deps first)
node vectors/generate.mjs --check
node spyshield/run.mjs --target both

# From app (install deps first)
npx playwright test test/spyshield-own-location.spec.ts test/spyshield-protection.spec.ts
```

For UI work follow the existing design and generated-assets checks; use [marketing README](../../marketing/README.md).
Physical device, actual host security response, live vendor compatibility, and independent privacy
review are not implied by synthetic/unit/contract checks.

## 8. Next actions in priority order

1. 0.1.2 release publication and public manifest are verified. Next exercise approved-account
   gated download, compare bytes with the manifest, and test setup on an authorized disposable
   Windows host. Do not rerun the verified release just for a documentation update.
   No unsigned artifact represented as trusted production software.
2. Exercise released Android 1.0.7 on owner-controlled physical devices with benign fixtures:
   update app without changing signing identity, local AV permission and partial coverage, expected
   capability reviews, GNSS/lock/Stop and no transfer, native location-free Family workflows.
   Verify public manifest, signature and map assets; investigate anomalies without weakening WAF.
3. Complete production consent/identity design around the reviewed #137 draft with synthetic
   staging migration first. Independently prove named recipient authority, device/session and
   lifecycle revocation, data minimization, private map and physical tests; keep remote sharing off
   until reviewed. Separate guardian/wearable/corporate GPS implementations.
4. Finish verified managed-device local posture integration and standard authorized containment
   gates on disposable hardware; then design production AV signature distribution, update,
   scan performance and quarantine/restore, with desktop/Apple trusted signing and platform
   approval. Don't claim unsupported protection/response or remove existing controls.
5. Keep README, technical contracts, product sites and real release manifests synchronized.
   Re-run dependency audits and scoped tests, record actual main/release hashes and live verification.
