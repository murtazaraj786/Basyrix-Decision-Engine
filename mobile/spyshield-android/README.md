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
with an enterprise enrollment code. No GPS permission, tracking, push SOS, or real location
map is part of this change. See `docs/family-shield.md` for the precise location release gate.

```bash
echo "sdk.dir=$ANDROID_HOME" > local.properties
./gradlew testDebugUnitTest assembleDebug          # app/build/outputs/apk/debug/app-debug.apk
# Release builds are signed in CI: .github/workflows/release-android.yml
# Locally: export SPYSHIELD_KEYSTORE / SPYSHIELD_KEYSTORE_PASSWORD / SPYSHIELD_KEY_ALIAS / SPYSHIELD_KEY_PASSWORD
./gradlew assembleRelease
```

## Local device-confirmed consent receipts (unreleased rehearsal)

The Family circle screen offers a local rehearsal that displays the named adult audience,
one-shot-sharing purpose and two-minute expiry. The adult confirms both self-attestation
and consent, then Android 11+ asks for credential/strong-biometric confirmation bound to an
Android Keystore signing operation. An ephemeral per-receipt EC key signs the canonical
receipt binding the exact opaque circle/member IDs and displayed labels; the app locally verifies the signature, never exports the private key or sends the
receipt. The UI does not claim hardware backing, remote attestation or a production sharing
grant. Stop, expiry, navigation and backgrounding cancel the prompt and clear memory; key
deletion is attempted on the serialized worker, and orphan aliases are cleaned on next
Family startup. If confirmation or key creation fails, there is no fallback signing method.

Only the normal Android biometric permission is added. GPS permissions, collection,
coordinate transfer, background services, network grants and production authority activation
are absent. A release publisher signature and the local Keystore provider alone do not
establish physical hardware backing or verified device enrollment. Before any real location
integration, exercise the OS prompt, auth-per-use signing, cancellation/background races,
credential/biometric invalidation, deletion and key security level/attestation on actual
supported Android hardware. The JVM fixture validates canonical bytes, consent/expiry rules
and synthetic software ECDSA tamper rejection only; it is not hardware proof. The production
authority must independently verify any authorized signed client and the current membership
and session, with immutable audience and revocable bounded leases. No third-party maps.
