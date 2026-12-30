package com.basyrix.spyshield

import org.junit.Assert.*
import org.junit.Test

class ReportNavigationTest {
    @Test fun backOnlyHandlesReport() {
        val nav = ReportNavigation<String>()
        assertFalse(nav.leave())
        nav.show("first", "session-a", null)
        assertTrue(nav.showing)
        assertTrue(nav.leave())
        assertFalse(nav.showing)
        assertFalse(nav.leave())
        assertEquals("first", nav.latest)
    }

    @Test fun lastReportCanBeReopenedWithoutAnotherScan() {
        val report = Any()
        val nav = ReportNavigation<Any>()
        nav.show(report, "session-a", null)
        nav.leave()
        nav.show(nav.latest!!, "session-a", null)
        assertTrue(nav.showing)
        assertSame(report, nav.latest)
    }

    @Test fun newScanReplacesPreviousReport() {
        val nav = ReportNavigation<String>()
        nav.show("old", "session-a", null)
        nav.leave()
        nav.show("new", "session-a", null)
        assertEquals("new", nav.latest)
        assertTrue(nav.showing)
    }

    @Test fun signOutClearsReportEvenIfAlreadyOnScanScreen() {
        val nav = ReportNavigation<String>()
        nav.show("private", "session-a", null)
        nav.leave()
        nav.clear()
        assertNull(nav.latest)
        assertFalse(nav.showing)
        assertFalse(nav.leave())
    }

    @Test fun signOutClearsOpenReport() {
        val nav = ReportNavigation<String>()
        nav.show("private", "session-a", null)
        nav.clear()
        assertNull(nav.latest)
        assertFalse(nav.showing)
    }
    @Test fun rotationOrResumeUnderSameSessionRetainsReportWithoutChangingScreen() {
        val report = Any()
        val nav = ReportNavigation<Any>()
        nav.show(report, "session-a", null)
        assertTrue(nav.reconcile("session-a", null))
        assertTrue(nav.showing)
        assertSame(report, nav.latest)
        nav.leave()
        assertTrue(nav.reconcile("session-a", null))
        assertFalse(nav.showing)
    }

    @Test fun differentPersonalSessionCannotReopenReport() {
        val nav = ReportNavigation<String>()
        nav.show("private", "session-a", null)
        assertFalse(nav.reconcile("session-b", null))
        assertNull(nav.latest)
        assertFalse(nav.showing)
        assertFalse(nav.reconcile("session-a", null))
    }

    @Test fun enrollmentOrModeChangeClearsReport() {
        val nav = ReportNavigation<String>()
        nav.show("private", null, "enrollment-a")
        assertFalse(nav.reconcile(null, "enrollment-b"))
        assertNull(nav.latest)
        nav.show("private", null, "enrollment-a")
        assertFalse(nav.reconcile("session-a", null))
        nav.show("private", "session-a", "enrollment-a")
        assertFalse(nav.reconcile("session-a", null))
    }

    @Test fun logoutClearsReportInsteadOfKeepingItAcrossRotation() {
        val nav = ReportNavigation<String>()
        nav.show("private", "session-a", null)
        assertFalse(nav.reconcile(null, null))
        assertNull(nav.latest)
    }

    @Test(expected = IllegalArgumentException::class)
    fun reportCannotBeAttachedToAnonymousSession() {
        ReportNavigation<String>().show("private", null, null)
    }
}
