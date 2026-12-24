package com.basyrix.spyshield

import android.Manifest
import android.app.Activity
import android.app.KeyguardManager
import android.content.pm.PackageManager
import android.graphics.Color
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.Locale
import java.util.concurrent.Executors

/** This screen never uses Api, network transport, account, background service or cached locations. */
class OwnLocationActivity : Activity() {
    private val session = OwnLocationSession()
    private val main = Handler(Looper.getMainLooper())
    private val loader = Executors.newSingleThreadExecutor()
    private var resumed = false
    private var listener: LocationListener? = null
    private var manager: LocationManager? = null
    private lateinit var panel: LinearLayout
    private lateinit var status: TextView
    private lateinit var details: TextView
    private lateinit var map: OwnLocationMapView
    private lateinit var start: Button
    private lateinit var stop: Button
    private val bg = Color.parseColor("#0A0C10")
    private val ink = Color.parseColor("#E2E8F0")
    private val dim = Color.parseColor("#94A3B8")
    private val cyan = Color.parseColor("#37C3EC")
    private val permissionCode = 618

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        manager = getSystemService(LocationManager::class.java)
        panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(16), dp(16), dp(16)); setBackgroundColor(bg)
        }
        val scroll = ScrollView(this).apply { setBackgroundColor(bg); addView(panel) }
        setContentView(scroll)
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            scroll.setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom); WindowInsets.CONSUMED
            }
            scroll.requestApplyInsets()
        }
        text("Basyrix Shield · Own-device location", 14f, cyan)
        text("My location", 28f, ink)
        text("Optional local GPS view. Only your own phone is displayed, for up to five minutes while this screen is visible. No position is sent, stored, shared with family or collected in the background.", 15f, ink)
        text("Offline GPS needs precise location permission. Approximate-only permission is respected and the view stays off. Reviewing Android permission never starts it.", 14f, dim)
        button("Review Android location permission") { reviewPermission() }
        start = button("Start own-device GPS view") { startView() }
        stop = button("Stop and clear my location") { stopView("GPS stopped. Position cleared.") }
        stop.isEnabled = false
        status = text("GPS is off.", 16f, cyan).apply { accessibilityLiveRegion = TextView.ACCESSIBILITY_LIVE_REGION_POLITE }
        details = text("", 14f, ink)
        map = OwnLocationMapView(this)
        panel.addView(map, LinearLayout.LayoutParams(-1, dp(390)))
        val zoom = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val out = Button(this).apply { text = "Zoom out"; setOnClickListener { map.zoom(false) }; isAllCaps = false }
        val inside = Button(this).apply { text = "Zoom in"; setOnClickListener { map.zoom(true) }; isAllCaps = false }
        zoom.addView(out, LinearLayout.LayoutParams(0, dp(48), 1f))
        zoom.addView(inside, LinearLayout.LayoutParams(0, dp(48), 1f))
        panel.addView(zoom)
        text("Road data: © OpenStreetMap contributors · ODbL. Bundled offline Mauritius coverage; elsewhere the map shows an honest coordinate/accuracy grid without street data. Not navigation or emergency response.", 12f, dim)
        button("Back to Shield") { finish() }
        // Loading public bundled map data never reads device position.
        loader.execute {
            val roads = runCatching { OfflineRoadPack.load(assets) }.getOrNull()
            main.post { if (!isDestroyed && !isFinishing) map.setPack(roads) }
        }
    }

    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()
    private fun text(s: String, size: Float, colour: Int) = TextView(this).apply {
        text = s; textSize = size; setTextColor(colour); setPadding(0, dp(4), 0, dp(4)); panel.addView(this)
    }
    private fun button(label: String, act: () -> Unit) = Button(this).apply {
        text = label; isAllCaps = false; minHeight = dp(48); setOnClickListener { act() }
        panel.addView(this, LinearLayout.LayoutParams(-1, -2))
    }
    private fun precise() = checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
    private fun visible() = resumed && hasWindowFocus() && !isFinishing && !isDestroyed &&
        runCatching { getSystemService(PowerManager::class.java)?.isInteractive }.getOrNull() == true &&
        runCatching { getSystemService(KeyguardManager::class.java)?.isKeyguardLocked }.getOrNull() == false
    private fun gpsEnabled() = runCatching { manager?.isProviderEnabled(LocationManager.GPS_PROVIDER) == true }.getOrDefault(false)

    private fun reviewPermission() {
        stopView("GPS is off. Permission review does not start it.")
        if (precise()) { status.text = "Precise permission is available. Press Start if you choose."; return }
        requestPermissions(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION), permissionCode)
    }
    @Deprecated("Platform permission review; deliberately does not start GPS")
    override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, grants: IntArray) {
        super.onRequestPermissionsResult(code, permissions, grants)
        if (code == permissionCode) stopView(if (precise()) "Precise permission granted. Press Start if you choose." else "Precise permission not granted. GPS remains off.")
    }

    private fun startView() {
        val now = SystemClock.elapsedRealtimeNanos()
        if (listener != null) return
        if (!session.start(now, visible(), precise(), gpsEnabled())) {
            status.text = "GPS remains off. Keep the screen visible, enable device GPS and review precise permission."
            return
        }
        val callback = object : LocationListener {
            override fun onLocationChanged(location: Location) {
                if (listener !== this) return
                if (!visible() || !precise() || !gpsEnabled()) { stopView("GPS stopped because visibility or permission changed."); return }
                val mock = if (Build.VERSION.SDK_INT >= 31) location.isMock else @Suppress("DEPRECATION") location.isFromMockProvider
                val next = OwnLocationSession.Fix(location.latitude, location.longitude,
                    if (location.hasAccuracy()) location.accuracy else Float.NaN, location.elapsedRealtimeNanos, mock)
                if (mock || !next.lat.isFinite() || !next.lon.isFinite() || !next.accuracyM.isFinite() ||
                    next.lat !in -90.0..90.0 || next.lon !in -180.0..180.0 || next.accuracyM !in 0f..10_000f) {
                    stopView("Invalid or simulated GPS fix. Position cleared."); return
                }
                val at = SystemClock.elapsedRealtimeNanos()
                if (!session.running(at)) { stopView("GPS session expired. Position cleared."); return }
                if (session.accept(next, at)) redraw()
            }
            override fun onProviderDisabled(provider: String) {
                if (listener === this) stopView("GPS provider disabled. Position cleared.")
            }
            override fun onProviderEnabled(provider: String) {}
            @Deprecated("Legacy listener status callback") override fun onStatusChanged(provider: String?, status: Int, extras: Bundle?) {}
        }
        listener = callback
        try {
            // GNSS only: no fused/network provider and no last-known or cached location request.
            manager?.requestLocationUpdates(LocationManager.GPS_PROVIDER, 1000L, 0f, callback, Looper.getMainLooper())
                ?: throw IllegalStateException()
            start.isEnabled = false; stop.isEnabled = true
            redraw(); main.post(tick)
        } catch (_: Exception) { stopView("Could not start GPS. Position cleared.") }
    }

    private val tick = object : Runnable {
        override fun run() {
            if (listener == null) return
            if (!session.tick(SystemClock.elapsedRealtimeNanos(), visible(), precise(), gpsEnabled())) {
                stopView("GPS stopped: session expired, no fresh fix, or visibility/permission changed.")
                return
            }
            redraw()
            main.postDelayed(this, 500L)
        }
    }

    private fun redraw() {
        val fix = session.fix
        val seconds = session.remainingSeconds(SystemClock.elapsedRealtimeNanos())
        status.text = "GPS ACTIVE · ${seconds}s remaining" + if (fix == null) " · waiting for fresh fix" else ""
        details.text = fix?.let { String.format(Locale.ROOT, "Your own position: %.5f°, %.5f° · accuracy ±%.0f m", it.lat, it.lon, it.accuracyM) } ?: ""
        map.setFix(fix)
    }

    private fun stopView(message: String) {
        val old = listener; listener = null
        session.stop()
        main.removeCallbacks(tick)
        if (old != null) runCatching { manager?.removeUpdates(old) }
        if (::map.isInitialized) map.setFix(null)
        if (::details.isInitialized) details.text = ""
        if (::status.isInitialized) status.text = message
        if (::start.isInitialized) start.isEnabled = true
        if (::stop.isInitialized) stop.isEnabled = false
    }
    override fun onResume() { super.onResume(); resumed = true }
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus && listener != null) stopView("GPS stopped when the screen lost focus.")
    }
    override fun onPause() { resumed = false; stopView("GPS stopped when leaving the screen."); super.onPause() }
    override fun onStop() { stopView("GPS stopped. Position cleared."); super.onStop() }
    override fun onDestroy() { stopView("GPS stopped. Position cleared."); loader.shutdownNow(); super.onDestroy() }
}
