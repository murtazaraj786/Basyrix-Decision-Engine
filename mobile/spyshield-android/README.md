# Basyrix Shield for Android

Kotlin app, platform APIs only (no AndroidX, no third-party libraries). It inspects installed apps
(package id, installer, signing certificates, APK hash for sideloaded apps, granted permissions,
launcher visibility), the three spyware capabilities (accessibility services, device admins,
notification listeners), system property names and security settings, then submits them to
`spyshield-api` and shows the verdict. See `services/spyshield-api/README.md`.

Sign in with a Basyrix Shield account, or enter a business enrollment code to report into a company's
SecOps console.

```bash
echo "sdk.dir=$ANDROID_HOME" > local.properties
./gradlew testDebugUnitTest assembleDebug          # app/build/outputs/apk/debug/app-debug.apk
# Release builds are signed in CI: .github/workflows/release-android.yml
# Locally: export SPYSHIELD_KEYSTORE / SPYSHIELD_KEYSTORE_PASSWORD / SPYSHIELD_KEY_ALIAS / SPYSHIELD_KEY_PASSWORD
./gradlew assembleRelease
```

## Device protection (agent, `com.basyrix.spyshield.edr`)

The Android agent from `docs/shield-edr.md`. Status:

- **Built:** pairing with a personal token and enrolment with a company code (the notice is shown and
  accepted on the phone first); the token encrypted with an Android Keystore AES-256-GCM key; a foreground
  service that checks in and shows a persistent notification naming the latest command; `scream` (alarm
  stream at full volume, 30 seconds), `lock` (only after the person turns on device admin; an optional
  message as a notification), `locate` (one fix within 60 seconds, only with location permission), and
  `scan` (the same app inventory as the Scan button); a recent-activity log; "Remove this phone".
- **Not built:** `isolate` and `release` (the local VPN needs its own design review); the tray-free
  boot restart (the service is not restarted after reboot yet); FCM push (polling only).
- **Verified:** the pure logic (`EdrCore`, `EdrApi`) passes 12 JVM unit tests
  (`app/src/test/java/com/basyrix/spyshield/edr`), and the whole app's Kotlin compiles against the
  Android framework classes (android-all 14). **Not verified:** the APK build with the Android SDK,
  the manifest on a device, Keystore behaviour, and the Play Console declarations for
  `FOREGROUND_SERVICE`, `QUERY_ALL_PACKAGES` and device admin.
