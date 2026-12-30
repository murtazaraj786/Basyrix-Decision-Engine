package com.basyrix.spyshield

/** In-memory navigation state only. Leaving a cloud-backed scan report is not deletion. */
internal class ReportNavigation<T : Any> {
    var latest: T? = null
        private set
    var showing = false
        private set
    // Match the exact in-memory authentication context, not just a signed-in flag. Neither
    // credential nor report is put in saved-instance state, logs, or any new persistent store.
    private var reportSession: String? = null
    private var reportEnrollment: String? = null

    fun show(report: T, session: String?, enrollment: String?) {
        require(session != null || enrollment != null)
        latest = report
        showing = true
        reportSession = session
        reportEnrollment = enrollment
    }

    /** On rotation, resume, or reopen, forget any report belonging to a changed session. */
    fun reconcile(session: String?, enrollment: String?): Boolean {
        if (latest == null || (session == null && enrollment == null)) {
            clear()
            return false
        }
        if (session != reportSession || enrollment != reportEnrollment) {
            clear()
            return false
        }
        return true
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
        reportSession = null
        reportEnrollment = null
    }
}
