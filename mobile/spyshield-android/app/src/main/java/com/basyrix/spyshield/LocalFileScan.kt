package com.basyrix.spyshield

import java.io.InputStream
import java.security.MessageDigest

/** Exact SHA-256 indicators only; a miss does not establish safety. */
internal object LocalFileScan {
    const val MAX_BYTES = 64L * 1024 * 1024
    private val hashPattern = Regex("[a-f0-9]{64}")
    private val namePattern = Regex("[a-z0-9_]{1,64}")
    sealed interface Verdict {
        data class Match(val feed: String) : Verdict
        data object NoKnownMatch : Verdict
        data object TooLarge : Verdict
        data object Empty : Verdict
        data object Unreadable : Verdict
    }

    /** The asset is bundled with the app; reject malformed, conflicting or empty catalogs. */
    fun catalog(lines: Sequence<String>): Map<String, String> {
        val entries = linkedMapOf<String, String>()
        lines.filterNot { it.startsWith("#") }.forEach { line ->
            val fields = line.split(' ')
            require(fields.size == 2 && hashPattern.matches(fields[0]) && namePattern.matches(fields[1]))
            require(entries.putIfAbsent(fields[0], fields[1]) == null)
        }
        require(entries.isNotEmpty())
        return entries
    }

    fun scan(input: InputStream, indicators: Map<String, String>, limit: Long = MAX_BYTES,
             keepGoing: () -> Boolean = { true }, expectedBytes: Long? = null): Verdict {
        require(limit in 1..MAX_BYTES)
        if (indicators.isEmpty()) return Verdict.Unreadable
        val sha256 = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(16 * 1024)
        var bytes = 0L
        while (true) {
            if (Thread.currentThread().isInterrupted || !keepGoing()) return Verdict.Unreadable
            val size = input.read(buf, 0, minOf(buf.size.toLong(), limit - bytes + 1L).toInt())
            if (size == -1) break
            if (size == 0) return Verdict.Unreadable
            bytes += size
            if (bytes > limit) return Verdict.TooLarge
            sha256.update(buf, 0, size)
        }
        if (!keepGoing() || Thread.currentThread().isInterrupted || (expectedBytes != null && bytes != expectedBytes)) return Verdict.Unreadable
        if (bytes == 0L) return Verdict.Empty
        val hash = sha256.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
        val feed = indicators[hash]
        return if (feed == null) Verdict.NoKnownMatch else Verdict.Match(feed)
    }
}
