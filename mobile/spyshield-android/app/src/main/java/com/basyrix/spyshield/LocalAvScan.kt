package com.basyrix.spyshield

import java.io.InputStream

/** Bounded, offline exact-file indicators. APK bytes are read solely for SHA-256. */
internal object LocalAvScan {
    const val MAX_APPS = 256
    const val MAX_PARTS = 512
    const val MAX_TOTAL_BYTES = 512L * 1024 * 1024
    const val MAX_SECONDS = 30L

    /** Activity changes this on the UI thread; stale workers cannot regain permission on restart. */
    internal class Session {
        @Volatile private var token = 0L
        @Synchronized fun begin(): Long = ++token
        @Synchronized fun cancel() { token++ }
        fun isCurrent(expected: Long): Boolean = token == expected
    }

    data class Part(val name: String, val bytes: Long?, val open: () -> InputStream)
    data class App(val id: String, val label: String, val parts: List<Part>, val reviews: List<String> = emptyList())
    data class AppResult(val id: String, val label: String, val matchedFeeds: Set<String>, val checkedParts: Int,
                         val skippedParts: Int, val reviews: List<String>)
    data class Result(val totalApps: Int, val results: List<AppResult>, val stopped: Boolean) {
        val matchedApps get() = results.count { it.matchedFeeds.isNotEmpty() }
        val fullyCheckedApps get() = results.count { it.checkedParts > 0 && it.skippedParts == 0 }
        val checkedParts get() = results.sumOf { it.checkedParts }
        val skippedApps get() = totalApps - fullyCheckedApps
        val unreadParts get() = results.sumOf { it.skippedParts }
    }

    fun scan(apps: List<App>, catalog: Map<String, String>, keepGoing: () -> Boolean = { true },
             progress: (Int, Int) -> Unit = { _, _ -> }): Result {
        require(catalog.isNotEmpty())
        var remaining = MAX_TOTAL_BYTES
        var parts = 0
        val output = mutableListOf<AppResult>()
        var stopped = false
        for ((i, app) in apps.take(MAX_APPS).withIndex()) {
            if (!keepGoing() || Thread.currentThread().isInterrupted) { stopped = true; break }
            val feeds = linkedSetOf<String>()
            var checked = 0
            // No base APK path is itself incomplete coverage.
            var skipped = if (app.parts.isEmpty()) 1 else 0
            for (part in app.parts) {
                if (!keepGoing() || Thread.currentThread().isInterrupted) {
                    stopped = true
                    skipped++
                    continue
                }
                val length = part.bytes
                // Reserve the exact advertised length plus the one-byte overflow probe.
                // A changing file cannot cause unbounded reads or a partial hash match.
                if (length == null || length <= 0 || length > LocalFileScan.MAX_BYTES ||
                    length >= remaining || parts >= MAX_PARTS) {
                    skipped++
                    continue
                }
                remaining -= length + 1
                parts++
                val verdict = try { part.open().use { LocalFileScan.scan(it, catalog, length, keepGoing, expectedBytes = length) } }
                    catch (_: Exception) { LocalFileScan.Verdict.Unreadable }
                when (verdict) {
                    is LocalFileScan.Verdict.Match -> { checked++; feeds.add(verdict.feed) }
                    LocalFileScan.Verdict.NoKnownMatch -> checked++
                    else -> skipped++
                }
            }
            output.add(AppResult(app.id, app.label, feeds, checked, skipped, app.reviews))
            progress(i + 1, apps.size)
            if (stopped) break
        }
        return Result(apps.size, output, stopped || !keepGoing() || Thread.currentThread().isInterrupted)
    }
}
