package com.basyrix.spyshield

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.security.MessageDigest

class LocalAvScanTest {
    private val fixture = "Harmless synthetic APK fixture".toByteArray()
    private val digest = MessageDigest.getInstance("SHA-256").digest(fixture).joinToString("") { "%02x".format(it.toInt() and 0xff) }
    private val catalog = LocalFileScan.catalog(sequenceOf("$digest synthetic_test"))
    private fun part(bytes: ByteArray = fixture, length: Long = bytes.size.toLong()) =
        LocalAvScan.Part("base", length) { ByteArrayInputStream(bytes) }
    private fun app(vararg parts: LocalAvScan.Part) =
        LocalAvScan.App("com.samsung.android.synthetic", "Galaxy Watch5 Manager", parts.toList(), listOf("Unverified provenance"))

    @Test fun exactHashNotLabelDeterminesMatch() {
        val match = LocalAvScan.scan(listOf(app(part())), catalog)
        assertEquals(1, match.matchedApps)
        assertEquals(1, match.fullyCheckedApps)
        assertEquals(setOf("synthetic_test"), match.results.first().matchedFeeds)
        val different = LocalAvScan.scan(listOf(app(part("different".toByteArray()))), catalog)
        assertEquals(0, different.matchedApps)
        assertEquals(1, different.fullyCheckedApps)
        assertEquals(1, different.results.first().reviews.size)
    }

    @Test fun splitMatchAndIncompleteAreBothReported() {
        val denied = LocalAvScan.Part("split", 32) { throw IOException("denied") }
        val r = LocalAvScan.scan(listOf(app(part(), denied)), catalog)
        assertEquals(1, r.matchedApps)
        assertEquals(0, r.fullyCheckedApps)
        assertEquals(1, r.skippedApps)
        assertEquals(1, r.unreadParts)
    }

    @Test fun tooLargeMissingAndChangedInputNeverBecomeClean() {
        var opens = 0
        val tooLarge = LocalAvScan.Part("split", LocalFileScan.MAX_BYTES + 1) { opens++; ByteArrayInputStream(fixture) }
        val unknown = LocalAvScan.Part("split", null) { opens++; ByteArrayInputStream(fixture) }
        val changed = part(fixture, fixture.size.toLong() + 1)
        val r = LocalAvScan.scan(listOf(app(tooLarge, unknown, changed), app()), catalog)
        assertEquals(0, opens)
        assertEquals(0, r.matchedApps)
        assertEquals(0, r.fullyCheckedApps)
        assertEquals(2, r.skippedApps)
        assertEquals(4, r.unreadParts)
    }

    @Test fun appAndPartCapsDoNotClaimCoverage() {
        val many = List(LocalAvScan.MAX_APPS + 1) { app(part()) }
        val r = LocalAvScan.scan(many, catalog)
        assertEquals(LocalAvScan.MAX_APPS, r.fullyCheckedApps)
        assertEquals(1, r.skippedApps)
        val manyParts = List(LocalAvScan.MAX_PARTS + 1) { part() }
        val capped = LocalAvScan.scan(listOf(app(*manyParts.toTypedArray())), catalog)
        assertEquals(LocalAvScan.MAX_PARTS, capped.checkedParts)
        assertEquals(1, capped.unreadParts)
        assertEquals(0, capped.fullyCheckedApps)
    }

    @Test fun aggregateReservationCannotBeBypassedByShortStreams() {
        var opens = 0
        val large = LocalAvScan.Part("split", LocalFileScan.MAX_BYTES) { opens++; ByteArrayInputStream(fixture) }
        val r = LocalAvScan.scan(listOf(app(*List(9) { large }.toTypedArray())), catalog)
        assertEquals(7, opens)
        assertEquals(0, r.fullyCheckedApps)
        assertEquals(9, r.unreadParts)
        assertEquals(0, r.matchedApps)
    }

    @Test fun oldSessionCannotResumeAfterCancelAndRestart() {
        val session = LocalAvScan.Session()
        val old = session.begin()
        assertTrue(session.isCurrent(old))
        session.cancel()
        val fresh = session.begin()
        assertFalse(session.isCurrent(old))
        assertTrue(session.isCurrent(fresh))
        val report = LocalAvScan.scan(listOf(app(part())), catalog, keepGoing = { session.isCurrent(old) })
        assertTrue(report.stopped)
        assertEquals(0, report.checkedParts)
    }

    @Test fun cancelledScanHasNoFalseCleanResult() {
        val r = LocalAvScan.scan(listOf(app(part())), catalog, keepGoing = { false })
        assertTrue(r.stopped)
        assertEquals(0, r.fullyCheckedApps)
        assertEquals(1, r.skippedApps)
    }
}
