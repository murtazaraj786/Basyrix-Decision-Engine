package com.basyrix.spyshield

import kotlin.math.cos
import kotlin.math.PI

/** Pure policy state for one visible, explicitly started own-device GNSS view. No persistence,
 * transport, account, or platform location APIs. Time is Android's monotonic elapsed clock. */
internal class OwnLocationSession {
    companion object {
        const val DURATION_NS = 300_000_000_000L
        const val FRESH_NS = 15_000_000_000L
        const val WAIT_NS = 60_000_000_000L
    }
    data class Fix(val lat: Double, val lon: Double, val accuracyM: Float, val observedNs: Long, val mock: Boolean = false)
    private var startNs: Long? = null
    var fix: Fix? = null
        private set
    private var lastObservationNs: Long? = null

    fun start(now: Long, visible: Boolean, precise: Boolean, gpsEnabled: Boolean): Boolean {
        stop()
        if (!visible || !precise || !gpsEnabled || now < 0 || now > Long.MAX_VALUE - DURATION_NS) return false
        startNs = now
        return true
    }

    fun running(now: Long): Boolean = startNs?.let { now >= it && now - it < DURATION_NS } ?: false
    fun remainingSeconds(now: Long): Long = startNs?.let { ((DURATION_NS - (now - it)).coerceAtLeast(0) + 999_999_999L) / 1_000_000_000L } ?: 0

    /** Reject cached and stale callbacks, malformed fixes, and mocks, never displaying them as GPS. */
    fun accept(next: Fix, now: Long): Boolean {
        val start = startNs ?: return false
        if (!running(now)) { stop(); return false }
        if (next.mock || !next.lat.isFinite() || !next.lon.isFinite() || next.lat !in -90.0..90.0 ||
            next.lon !in -180.0..180.0 || !next.accuracyM.isFinite() || next.accuracyM !in 0f..10_000f ||
            next.observedNs < start || next.observedNs > now || now - next.observedNs > FRESH_NS ||
            next.observedNs <= (lastObservationNs ?: -1L)) return false
        fix = next
        lastObservationNs = next.observedNs
        return true
    }
    /** Recheck continuously without relying on callback arrival. */
    fun tick(now: Long, visible: Boolean, precise: Boolean, gpsEnabled: Boolean): Boolean {
        val start = startNs ?: return false
        if (!visible || !precise || !gpsEnabled || !running(now) || now - (lastObservationNs ?: start) >= WAIT_NS) {
            stop(); return false
        }
        if (fix?.let { now - it.observedNs > FRESH_NS } == true) fix = null
        return true
    }
    fun stop() { startNs = null; fix = null; lastObservationNs = null }
}

/** Local tangent-plane projection for a small offline map around the current device fix. */
internal object OwnLocationProjection {
    private const val METRES_PER_DEGREE = 111_195.0
    fun offset(lat: Double, lon: Double, centreLat: Double, centreLon: Double): Pair<Double, Double> {
        val dl = ((lon - centreLon + 540.0) % 360.0) - 180.0
        val x = dl * METRES_PER_DEGREE * cos(centreLat * PI / 180).coerceAtLeast(0.01)
        val y = (lat - centreLat) * METRES_PER_DEGREE
        return x to y
    }
}
