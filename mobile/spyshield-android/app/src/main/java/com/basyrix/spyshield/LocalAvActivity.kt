package com.basyrix.spyshield

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.Future

/** Adult, user-started security inspection. No network, account, persistent report or remover. */
class LocalAvActivity : Activity() {
    private val executor = Executors.newSingleThreadExecutor()
    private var future: Future<*>? = null
    private val session = LocalAvScan.Session()
    @Volatile private var active = false
    private lateinit var body: LinearLayout
    private lateinit var start: Button
    private lateinit var stop: Button
    private lateinit var status: TextView
    private lateinit var results: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(24, 28, 24, 28)
        }
        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0A0C10"))
            addView(body)
        }
        val frame = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0A0C10"))
            addView(Button(this@LocalAvActivity).apply {
                text = "Back to Shield"
                isAllCaps = false
                minHeight = (48 * resources.displayMetrics.density).toInt()
                setOnClickListener { finish() }
            }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
            addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        }
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            frame.setOnApplyWindowInsetsListener { view, insets ->
                val b = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(b.left, b.top, b.right, b.bottom)
                WindowInsets.CONSUMED
            }
        }
        setContentView(frame)
        frame.requestApplyInsets()
        text(body, "Private installed-app check", 24f)
        text(body, "Checks visible non-system base APKs and split APK files against the bundled exact SHA-256 list. No account or internet needed. Reads only APK bytes, app labels, reported installer and security-access metadata on this phone. It never reads private app data or sends anything.")
        text(body, "For adults checking their own phone. This is an on-demand review, not complete antivirus, real-time protection, parental monitoring or proof an app is safe. System apps, inaccessible files and packages outside the scan limits are not covered. App names and reported installers do not establish publisher identity.")
        start = Button(this).apply { text = "Start private check"; setOnClickListener { scan() } }
        stop = Button(this).apply { text = "Stop check"; isEnabled = false; setOnClickListener { cancelCheck() } }
        body.addView(start)
        body.addView(stop)
        status = text(body, "No scan started.")
        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        body.addView(results)
        body.addView(Button(this).apply { text = "Back to Shield"; setOnClickListener { finish() } })
    }

    private fun text(parent: LinearLayout, value: String, size: Float = 15f): TextView = TextView(this).apply {
        text = value
        textSize = size
        setTextColor(Color.parseColor("#E2E8F0"))
        setPadding(0, 8, 0, 8)
        parent.addView(this)
    }

    private fun scan() {
        if (active) return
        results.removeAllViews()
        val token = session.begin()
        active = true
        start.isEnabled = false
        stop.isEnabled = true
        stop.text = "Stop check"
        status.text = "Preparing installed-app check…"
        val deadline = SystemClock.elapsedRealtime() + LocalAvScan.MAX_SECONDS * 1000
        future = executor.submit {
            val keepGoing = { active && session.isCurrent(token) && !Thread.currentThread().isInterrupted && SystemClock.elapsedRealtime() < deadline }
            val report = runCatching {
                val lines = assets.open("local-file-indicators.txt").bufferedReader().use { it.readLines() }
                val source = lines.firstOrNull()?.takeIf { it.startsWith("# Shield source snapshot ") }
                    ?: error("Missing catalogue provenance")
                val catalog = LocalFileScan.catalog(lines.asSequence())
                val inventory = inventory(keepGoing)
                val result = LocalAvScan.scan(inventory.apps, catalog,
                    keepGoing = keepGoing,
                    progress = { done, _ -> runOnUiThread {
                        if (active && session.isCurrent(token)) status.text = "Reviewing visible non-system apps: $done of ${inventory.totalNonSystem}"
                    } })
                Triple(result.copy(totalApps = inventory.totalNonSystem, stopped = result.stopped || inventory.apps.size < inventory.totalNonSystem), inventory.systemExcluded, "$source · ${catalog.size} exact hashes")
            }
            runOnUiThread {
                if (!session.isCurrent(token) || !active || isFinishing || isDestroyed) return@runOnUiThread
                active = false
                start.isEnabled = true
                stop.isEnabled = false
                report.onSuccess { (result, excluded, source) ->
                    showReport(result, excluded, source)
                    stop.text = "Clear result"
                    stop.isEnabled = true
                }
                    .onFailure { status.text = "Check unavailable. No result or safety claim was made." }
            }
        }
    }

    private fun cancelCheck() {
        session.cancel()
        active = false
        future?.cancel(true)
        future = null
        if (::start.isInitialized) {
            start.isEnabled = true
            stop.isEnabled = false
            stop.text = "Stop check"
            results.removeAllViews()
            status.text = "Check stopped; results cleared."
        }
    }

    override fun onPause() {
        if (active || (::results.isInitialized && results.childCount > 0)) cancelCheck()
        super.onPause()
    }

    override fun onDestroy() {
        cancelCheck()
        executor.shutdownNow()
        super.onDestroy()
    }

    private data class Inventory(val apps: List<LocalAvScan.App>, val totalNonSystem: Int, val systemExcluded: Int)

    @Suppress("DEPRECATION")
    private fun inventory(keepGoing: () -> Boolean): Inventory {
        check(keepGoing())
        val pm = packageManager
        val signingFlag = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val installed = if (Build.VERSION.SDK_INT >= 33) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(signingFlag.toLong()))
            else pm.getInstalledPackages(signingFlag)
        fun components(raw: String?) = raw?.split(':')?.filter { it.contains('/') }?.map { it.substringBefore('/') }?.toSet() ?: emptySet()
        val access = if (!keepGoing()) emptySet() else runCatching { components(Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)) }.getOrDefault(emptySet())
        val listeners = if (!keepGoing()) emptySet() else runCatching { components(Settings.Secure.getString(contentResolver, "enabled_notification_listeners")) }.getOrDefault(emptySet())
        val admins = if (!keepGoing()) emptySet() else runCatching { (getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager)?.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet() }.getOrDefault(emptySet())
        fun systemApp(info: android.content.pm.PackageInfo): Boolean = info.applicationInfo?.let {
            it.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        } ?: false
        val excluded = installed.count(::systemApp)
        val totalNonSystem = installed.size - excluded
        val apps = mutableListOf<LocalAvScan.App>()
        for (info in installed) {
            if (!keepGoing()) break
            val app = info.applicationInfo
            if (systemApp(info)) continue
            val id = info.packageName
            val label = app?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrDefault(id) } ?: id
            val installer = runCatching { if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(id).let { it.initiatingPackageName ?: it.installingPackageName } else pm.getInstallerPackageName(id) }.getOrNull()
            val certPresent = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners?.isNotEmpty() == true else info.signatures?.isNotEmpty() == true
            val reviews = mutableListOf<String>()
            if (installer !in Hashing.TRUSTED_INSTALLERS) reviews += "Installation source not verified (reported: ${installer ?: "unknown"}). Legitimate companion plugins can appear here."
            if (!certPresent) reviews += "Signing information unavailable; publisher identity not verified."
            if (id in access) reviews += "Accessibility service enabled; review if unexpected."
            if (id in admins) reviews += "Device administrator active; review if unexpected."
            if (id in listeners) reviews += "Notification access enabled; review if unexpected."
            val paths = listOf(app?.sourceDir) + (app?.splitSourceDirs?.toList() ?: emptyList())
            val parts = paths.distinct().mapIndexed { i, path ->
                if (path == null) return@mapIndexed LocalAvScan.Part("base", null) { error("Base APK path unavailable") }
                if (!keepGoing()) return@mapIndexed LocalAvScan.Part("unread", null) { error("Scan cancelled") }
                val file = File(path)
                val length = runCatching { file.length().takeIf { file.isFile && file.canRead() } }.getOrNull()
                LocalAvScan.Part(if (i == 0) "base" else "split", length) { file.inputStream() }
            }
            apps += LocalAvScan.App(id, label, parts, reviews)
        }
        // Review unusual source/capabilities first; no recognized-store exemption from hash checks.
        return Inventory(apps.sortedWith(compareByDescending<LocalAvScan.App> { it.reviews.isNotEmpty() }.thenBy { it.id }), totalNonSystem, excluded)
    }

    private fun showReport(report: LocalAvScan.Result, excluded: Int, source: String) {
        status.text = if (report.matchedApps == 0) "No known SHA-256 match in the APK parts actually checked. This is not a clean-device verdict."
            else "${report.matchedApps} app(s) have an exact match in the bundled indicator list. Review before using the app."
        text(results, "${report.fullyCheckedApps}/${report.totalApps} visible non-system apps fully checked, ${report.checkedParts} APK part(s) read, ${report.skippedApps} apps incomplete/unscanned, ${report.unreadParts} enumerated APK part(s) unread or skipped. ${excluded} visible system apps excluded.")
        if (report.stopped) text(results, "Time limit reached; scan is incomplete.")
        text(results, "${source.removePrefix("# ")}. Limits: ${LocalAvScan.MAX_APPS} apps, ${LocalAvScan.MAX_PARTS} parts, 64 MiB per file, 512 MiB total, 30 seconds. Device visibility limits may hide other apps.")
        if (report.matchedApps > 0) {
            text(results, "Optional owner-directed containment", 18f)
            text(results, ContainmentGuidance.TEXT)
            results.addView(Button(this).apply {
                text = "Open Android connectivity settings"
                setOnClickListener { runCatching { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) } }
            })
        }
        report.results.filter { it.matchedFeeds.isNotEmpty() || it.reviews.isNotEmpty() }.forEach { app ->
            text(results, "${app.label} (${app.id})", 17f)
            if (app.matchedFeeds.isNotEmpty()) text(results, "Exact known-file match: ${app.matchedFeeds.joinToString()}. Do not automatically delete; verify the result and use Android settings to review.")
            app.reviews.forEach { text(results, "Review only: $it") }
            results.addView(Button(this).apply {
                text = "Review in Android settings"
                setOnClickListener { runCatching { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", app.id, null))) } }
            })
        }
    }
}
