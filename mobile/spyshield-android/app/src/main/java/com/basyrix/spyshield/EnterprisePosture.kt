package com.basyrix.spyshield

import java.time.LocalDate
import java.time.temporal.ChronoUnit

/** Local, user-initiated posture assessment. No network, identifiers or management privileges. */
object EnterprisePosture {
    enum class State { OK, REVIEW, UNKNOWN }
    enum class Scope { APP_DEVICE_OWNER, APP_PROFILE_OWNER, MANAGED_PROFILE, UNVERIFIED }
    enum class PatchAge { RECENT, OLD, UNKNOWN }

    data class Snapshot(
        val sdk: Int?,
        val patchAge: PatchAge,
        val secureLock: Boolean?,
        val usbDebugging: Boolean?,
        val scope: Scope,
    )

    data class Finding(val title: String, val state: State, val explanation: String)

    fun patchAge(patch: String?, now: LocalDate): PatchAge {
        val parsed = runCatching { LocalDate.parse(patch ?: "") }.getOrNull() ?: return PatchAge.UNKNOWN
        val days = ChronoUnit.DAYS.between(parsed, now)
        return when {
            days < 0 -> PatchAge.UNKNOWN
            days > 90 -> PatchAge.OLD
            else -> PatchAge.RECENT
        }
    }

    fun scope(deviceOwner: Boolean?, profileOwner: Boolean?, managedProfile: Boolean?): Scope = when {
        deviceOwner == true && profileOwner != true -> Scope.APP_DEVICE_OWNER
        profileOwner == true && deviceOwner != true -> Scope.APP_PROFILE_OWNER
        deviceOwner == false && profileOwner == false && managedProfile == true -> Scope.MANAGED_PROFILE
        else -> Scope.UNVERIFIED
    }

    fun assess(snapshot: Snapshot): List<Finding> = listOf(
        Finding("Android platform", if (snapshot.sdk != null && snapshot.sdk >= 26) State.OK else State.UNKNOWN,
            snapshot.sdk?.let { "Reported Android API level: $it. This alone does not prove OS support." } ?: "API level unavailable."),
        when (snapshot.patchAge) {
            PatchAge.RECENT -> Finding("Security patch age", State.OK, "Reported patch date is within 90 days. This is not attestation or a current-patch guarantee.")
            PatchAge.OLD -> Finding("Security patch age", State.REVIEW, "Reported patch date is over 90 days old. Ask IT whether a supported update is available.")
            PatchAge.UNKNOWN -> Finding("Security patch age", State.UNKNOWN, "Patch date unavailable or inconsistent with this device's clock.")
        },
        when (snapshot.secureLock) {
            true -> Finding("Secure screen lock", State.OK, "Android reports a secure device credential.")
            false -> Finding("Secure screen lock", State.REVIEW, "Android does not report a secure device credential. Ask IT about an approved screen lock.")
            null -> Finding("Secure screen lock", State.UNKNOWN, "Could not read secure lock status.")
        },
        when (snapshot.usbDebugging) {
            true -> Finding("USB debugging", State.REVIEW, "Android reports USB debugging enabled. Ask IT whether it is required.")
            false -> Finding("USB debugging", State.OK, "Android reports USB debugging disabled.")
            null -> Finding("USB debugging", State.UNKNOWN, "Android did not expose this setting.")
        },
        Finding("Management context", State.UNKNOWN, when (snapshot.scope) {
            Scope.APP_DEVICE_OWNER -> "Android reports this app as device owner. Corporate ownership and entitlement still need server verification."
            Scope.APP_PROFILE_OWNER -> "Android reports this app as profile owner. Corporate ownership and entitlement still need server verification."
            Scope.MANAGED_PROFILE -> "Android reports a managed profile, but Shield is not its verified device policy controller."
            Scope.UNVERIFIED -> "Managed device ownership is not verified. The scan enrollment code does not establish device ownership."
        }),
    )
}
