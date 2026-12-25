package com.basyrix.spyshield

import org.junit.Assert.*
import org.junit.Test

class ReportNavigationTest {
    @Test fun backOnlyHandlesReport() {
        val nav = ReportNavigation<String>()
        assertFalse(nav.leave())
        nav.show("first")
        assertTrue(nav.showing)
        assertTrue(nav.leave())
        assertFalse(nav.showing)
        assertFalse(nav.leave())
        assertEquals("first", nav.latest)
    }

    @Test fun lastReportCanBeReopenedWithoutAnotherScan() {
        val report = Any()
        val nav = ReportNavigation<Any>()
        nav.show(report)
        nav.leave()
        nav.show(nav.latest!!)
        assertTrue(nav.showing)
        assertSame(report, nav.latest)
    }

    @Test fun newScanReplacesPreviousReport() {
        val nav = ReportNavigation<String>()
        nav.show("old")
        nav.leave()
        nav.show("new")
        assertEquals("new", nav.latest)
        assertTrue(nav.showing)
    }

    @Test fun signOutClearsReportEvenIfAlreadyOnScanScreen() {
        val nav = ReportNavigation<String>()
        nav.show("private")
        nav.leave()
        nav.clear()
        assertNull(nav.latest)
        assertFalse(nav.showing)
        assertFalse(nav.leave())
    }

    @Test fun signOutClearsOpenReport() {
        val nav = ReportNavigation<String>()
        nav.show("private")
        nav.clear()
        assertNull(nav.latest)
        assertFalse(nav.showing)
    }
}
