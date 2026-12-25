package com.basyrix.spyshield

import android.Manifest
import android.app.Activity
import android.app.KeyguardManager
import android.content.pm.PackageManager
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract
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
import java.util.concurrent.Future

/** This screen never uses Api, network transport, account, background service or cached locations. */
class OwnLocationActivity : Activity() {
    private val session = OwnLocationSession()
    private val main = Handler(Looper.getMainLooper())
    private val loader = Executors.newSingleThreadExecutor()
    private var resumed = false
    private var selectedRegion: OfflineRoadPack.Region? = OfflineRoadPack.Region.MAURITIUS
    private var importRegion: OfflineRoadPack.Region? = null
    private var packTask: Future<*>? = null
    private var packGeneration = 0
    private lateinit var packStatus: TextView
    private val importRequestCode = 619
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
        val scroll = ScrollView(this).apply { setBackgroundColor(bg); addView(panel); isFillViewport = true }
        // Keep Start and Stop in view while scrolling map packs, map geometry or instructions.
        val shell = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setBackgroundColor(bg)
            addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        }
        val controls = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL; setPadding(dp(12), dp(4), dp(12), dp(8))
        }
        shell.addView(controls, LinearLayout.LayoutParams(-1, -2))
        setContentView(shell)
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            shell.setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom); WindowInsets.CONSUMED
            }
            shell.requestApplyInsets()
        }
        text("Basyrix Shield · Own-device location", 14f, cyan)
        text("My private GPS map", 28f, ink)
        button("Back to previous screen") { finish() }
        text("Local map only · not sharing with family", 16f, cyan)
        text("Tap Start private GPS below to see your own phone for up to five minutes while this screen is visible. Stop & clear erases the on-screen position. No position is sent, stored, shared with family or collected in the background.", 15f, ink)
        text("Offline GPS needs precise location permission. Approximate-only permission is respected and the view stays off. Reviewing Android permission never starts it.", 14f, dim)
        button("Review Android location permission") { reviewPermission() }
        start = Button(this).apply {
            text = "Start private GPS"; isAllCaps = false; minHeight = dp(48)
            setOnClickListener { startView() }
        }
        stop = Button(this).apply {
            text = "Stop & clear"; isAllCaps = false; minHeight = dp(48)
            contentDescription = "Stop private GPS and clear my location"
            isEnabled = false
            setOnClickListener { stopView("GPS stopped. Position cleared.") }
        }
        controls.addView(start, LinearLayout.LayoutParams(0, -2, 1f))
        controls.addView(stop, LinearLayout.LayoutParams(0, -2, 1f))
        status = text("GPS is off.", 16f, cyan).apply { accessibilityLiveRegion = TextView.ACCESSIBILITY_LIVE_REGION_POLITE }
        details = text("", 14f, ink)
        map = OwnLocationMapView(this)
        panel.addView(map, LinearLayout.LayoutParams(-1, dp(390)))
        text("Offline map coverage · choose manually", 18f, ink)
        text("GPS works globally. Street geometry is available in the Mauritius pack; UK and world atlases show generalized roads and coastlines at overview scale. No map selection or download is based on your position.", 14f, dim)
        packStatus = text("Loading bundled Mauritius roads…", 14f, cyan)
        for (region in OfflineRoadPack.Region.entries) button(region.title) { selectPack(region) }
        button("Worldwide coordinate grid only") { selectPack(null) }
        button("Import selected verified map pack file") { chooseFile() }
        val zoom = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val out = Button(this).apply { text = "Zoom out"; setOnClickListener { map.zoom(false) }; isAllCaps = false }
        val inside = Button(this).apply { text = "Zoom in"; setOnClickListener { map.zoom(true) }; isAllCaps = false }
        zoom.addView(out, LinearLayout.LayoutParams(0, dp(48), 1f))
        zoom.addView(inside, LinearLayout.LayoutParams(0, dp(48), 1f))
        panel.addView(zoom)
        text("Mauritius: © OpenStreetMap contributors · ODbL. UK and world atlases: Made with Natural Earth · public domain. The UK overview includes Great Britain, Northern Ireland, Ireland and nearby coast. Overview geometry is not street-level, not navigation or emergency response.", 12f, dim)
        selectPack(OfflineRoadPack.Region.MAURITIUS)
    }

    private fun selectPack(region: OfflineRoadPack.Region?) {
        stopView("GPS is off. Press Start if you choose.")
        selectedRegion = region
        loadPack(region, null)
    }

    /** No dynamically computed URLs; only an explicitly selected catalogue entry. */
    private fun loadPack(region: OfflineRoadPack.Region?, file: Uri?) {
        val generation = ++packGeneration
        packTask?.cancel(true)
        map.setPack(null, region)
        if (region == null) {
            packStatus.text = "Worldwide coordinate grid selected. No road geometry."
            return
        }
        packStatus.text = "Verifying ${region.title}…"
        packTask = loader.submit {
            val roads = runCatching {
                if (file == null) OfflineRoadPack.load(assets, region)
                else contentResolver.openInputStream(file)?.use { OfflineRoadPack.verified(it, region) }
                    ?: error("Unavailable document")
            }.getOrNull()
            main.post {
                if (!isDestroyed && !isFinishing && generation == packGeneration) {
                    map.setPack(roads, region)
                    packStatus.text = if (roads != null) "${region.title} · verified on this device" else
                        "Map verification failed. Coordinate grid only. Select a bundled pack to restore it."
                }
            }
        }
    }

    private fun chooseFile() {
        stopView("GPS is off while choosing a map file.")
        val region = selectedRegion
        if (region == null) {
            packStatus.text = "Select a reviewed map catalogue entry before importing."
            return
        }
        importRegion = region
        try {
            // Read-only, one-time selected document; never persist a URI grant or private map fix.
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*" // file suffix and MIME are not trusted; verify exact bytes
                putExtra(Intent.EXTRA_LOCAL_ONLY, true)
            }, importRequestCode)
        } catch (_: Exception) {
            importRegion = null; packStatus.text = "File chooser unavailable. Bundled map packs still work."
        }
    }

    @Deprecated("Local map asset document picker")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != importRequestCode) return
        val region = importRegion
        importRegion = null
        if (resultCode != RESULT_OK || region == null || region != selectedRegion) return
        val uri = data?.data
        // Restrict local document providers. No arbitrary URLs, cloud provider or custom URI.
        if (uri == null || uri.scheme != "content" || uri.authority !in setOf(
                "com.android.externalstorage.documents", "com.android.providers.downloads.documents",
                "com.android.providers.media.documents") || !DocumentsContract.isDocumentUri(this, uri)) {
            packStatus.text = "Choose a local document from device storage. No remote map providers."
            return
        }
        loadPack(region, uri)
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
            status.text = "GPS remains off. Keep this screen visible, enable device GPS, use Review Android location permission, then tap Start private GPS again."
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
            start.text = "Private GPS active"; start.isEnabled = false; stop.isEnabled = true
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
        status.text = "PRIVATE GPS ACTIVE · NOT SHARING · ${seconds}s remaining" + if (fix == null) " · waiting for fresh fix" else ""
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
        if (::start.isInitialized) {
            start.text = "Start private GPS"; start.isEnabled = true
        }
        if (::stop.isInitialized) stop.isEnabled = false
    }
    override fun onResume() { super.onResume(); resumed = true }
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus && listener != null) stopView("GPS stopped when the screen lost focus.")
    }
    override fun onPause() { resumed = false; stopView("GPS stopped when leaving the screen."); super.onPause() }
    override fun onStop() { stopView("GPS stopped. Position cleared."); super.onStop() }
    override fun onDestroy() { stopView("GPS stopped. Position cleared."); packGeneration++; packTask?.cancel(true); loader.shutdownNow(); super.onDestroy() }
}
