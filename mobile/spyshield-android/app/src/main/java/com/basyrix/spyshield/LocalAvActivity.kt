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
    private var generation = 0L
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
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            scroll.setOnApplyWindowInsetsListener { view, insets ->
                val b = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(b.left, b.top, b.right, b.bottom)
                WindowInsets.CONSUMED
            }
        }
        setContentView(scroll)
        scroll.requestApplyInsets()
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
        body.addView(Button(this).apply { text = "Back"; setOnClickListener { finish() } })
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
        active = true
        val token = ++generation
        start.isEnabled = false
        stop.isEnabled = true
        status.text = "Preparing installed-app check…"
        val deadline = SystemClock.elapsedRealtime() + LocalAvScan.MAX_SECONDS * 1000
        future = executor.submit {
            val report = runCatching {
                val lines = assets.open("local-file-indicators.txt").bufferedReader().use { it.readLines() }
                val source = lines.firstOrNull()?.takeIf { it.startsWith("# Shield source snapshot ") }
                    ?: error("Missing catalogue provenance")
                val catalog = LocalFileScan.catalog(lines.asSequence())
                val (apps, systemExcluded) = inventory()
                val result = LocalAvScan.scan(apps, catalog,
                    keepGoing = { active && SystemClock.elapsedRealtime() < deadline },
                    progress = { done, total -> runOnUiThread {
                        if (active && generation == token) status.text = "Reviewing visible non-system apps: $done of $total"
                    } })
                Triple(result, systemExcluded, "$source · ${catalog.size} exact hashes")
            }
            runOnUiThread {
                if (generation != token || !active || isFinishing || isDestroyed) return@runOnUiThread
                active = false
                start.isEnabled = true
                stop.isEnabled = false
                report.onSuccess { (result, excluded, source) -> showReport(result, excluded, source) }
                    .onFailure { status.text = "Check unavailable. No result or safety claim was made." }
            }
        }
    }

    private fun cancelCheck() {
        generation++
        active = false
        future?.cancel(true)
        future = null
        if (::start.isInitialized) {
            start.isEnabled = true
            stop.isEnabled = false
            results.removeAllViews()
            status.text = "Check stopped; results cleared."
        }
    }

    override fun onPause() {
        if (active) cancelCheck()
        super.onPause()
    }

    override fun onDestroy() {
        cancelCheck()
        executor.shutdownNow()
        super.onDestroy()
    }

    @Suppress("DEPRECATION")
    private fun inventory(): Pair<List<LocalAvScan.App>, Int> {
        val pm = packageManager
        val signingFlag = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        val installed = if (Build.VERSION.SDK_INT >= 33) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(signingFlag.toLong()))
            else pm.getInstalledPackages(signingFlag)
        fun components(raw: String?) = raw?.split(':')?.filter { it.contains('/') }?.map { it.substringBefore('/') }?.toSet() ?: emptySet()
        val access = runCatching { components(Settings.Secure.getString(contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)) }.getOrDefault(emptySet())
        val listeners = runCatching { components(Settings.Secure.getString(contentResolver, "enabled_notification_listeners")) }.getOrDefault(emptySet())
        val admins = runCatching { (getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager)?.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet() }.getOrDefault(emptySet())
        var excluded = 0
        val apps = mutableListOf<LocalAvScan.App>()
        for (info in installed) {
            val app = info.applicationInfo
            if (app != null && app.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0) { excluded++; continue }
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
            val paths = listOfNotNull(app?.sourceDir) + (app?.splitSourceDirs?.toList() ?: emptyList())
            val parts = paths.distinct().mapIndexed { i, path ->
                val file = File(path)
                val length = runCatching { file.length().takeIf { file.isFile && file.canRead() } }.getOrNull()
                LocalAvScan.Part(if (i == 0) "base" else "split", length) { file.inputStream() }
            }
            apps += LocalAvScan.App(id, label, parts, reviews)
        }
        // Review unusual source/capabilities first; no recognized-store exemption from hash checks.
        return apps.sortedWith(compareByDescending<LocalAvScan.App> { it.reviews.isNotEmpty() }.thenBy { it.id }) to excluded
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
