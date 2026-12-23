package com.basyrix.spyshield

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

/** This is local evidence of a reviewed rehearsal, not an authorization token or tracking grant. */
internal class LocalConsentReceipt private constructor(
    val circleId: String, val circle: String, val audience: List<Recipient>, val id: String,
    val issuedWallMs: Long, val expiresWallMs: Long, private val issuedElapsedMs: Long, private val expiresElapsedMs: Long,
) {
    data class Recipient(val id: String, val label: String)

    companion object {
        const val DURATION_MS = 120_000L
        const val PURPOSE = "Local adult consent rehearsal for a future one-shot location share; GPS remains off."

        fun create(circleId: String, circle: String, recipients: List<Recipient>, id: String, wallMs: Long, elapsedMs: Long,
                   adult: Boolean, consent: Boolean): LocalConsentReceipt {
            require(adult && consent)
            fun valid(s: String) = s.isNotBlank() && s.length <= 40 && s.none(Char::isISOControl)
            val validId = Regex("[a-zA-Z0-9_-]{1,128}")
            require(validId.matches(circleId) && valid(circle) && recipients.size in 1..9 &&
                recipients.all { validId.matches(it.id) && valid(it.label) })
            // Bind opaque IDs as well as display labels, but decline an ambiguous on-screen audience.
            require(recipients.map { it.id }.distinct().size == recipients.size &&
                recipients.map { it.label.lowercase(java.util.Locale.ROOT) }.distinct().size == recipients.size)
            require(validId.matches(id))
            require(wallMs > 0 && elapsedMs >= 0 && wallMs <= Long.MAX_VALUE - DURATION_MS &&
                elapsedMs <= Long.MAX_VALUE - DURATION_MS)
            return LocalConsentReceipt(circleId, circle, recipients.toList(), id, wallMs, wallMs + DURATION_MS,
                elapsedMs, elapsedMs + DURATION_MS)
        }
    }

    fun active(wallMs: Long, elapsedMs: Long) =
        wallMs in issuedWallMs until expiresWallMs && elapsedMs in issuedElapsedMs until expiresElapsedMs

    /** Versioned, length-prefixed binary representation, with audience order and all consent
     * context covered by the signature. It is intentionally not a reusable network protocol. */
    fun bytes(): ByteArray = ByteArrayOutputStream().use { stream ->
        DataOutputStream(stream).use { out ->
            fun field(value: String) {
                val bytes = value.toByteArray(Charsets.UTF_8)
                out.writeInt(bytes.size); out.write(bytes)
            }
            field("Basyrix/Family/local-receipt/v1")
            field(PURPOSE); field(circleId); field(circle); field(id)
            out.writeLong(issuedWallMs); out.writeLong(expiresWallMs)
            out.writeBoolean(true); out.writeBoolean(true)
            out.writeInt(audience.size); audience.forEach { field(it.id); field(it.label) }
        }
        stream.toByteArray()
    }
}
