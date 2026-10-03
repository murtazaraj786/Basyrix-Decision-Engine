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
