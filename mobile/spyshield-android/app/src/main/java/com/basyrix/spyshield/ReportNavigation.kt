package com.basyrix.spyshield

/** In-memory navigation state only. Leaving a cloud-backed scan report is not deletion. */
internal class ReportNavigation<T : Any> {
    var latest: T? = null
        private set
    var showing = false
        private set

    fun show(report: T) {
        latest = report
        showing = true
    }

    /** Both the visible control and system Back use this transition. */
    fun leave(): Boolean {
        if (!showing) return false
        showing = false
        return true
    }

    /** Never retain reports after leaving an authenticated session. */
    fun clear() {
        latest = null
        showing = false
    }
}
