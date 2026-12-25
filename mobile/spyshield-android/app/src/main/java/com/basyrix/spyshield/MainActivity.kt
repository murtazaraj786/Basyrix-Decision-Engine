package com.basyrix.spyshield

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Rect
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * Three screens, built in code to keep the app dependency-free: sign in, scan, result.
 * All network and collection work runs off the main thread on a single worker.
 */
class MainActivity : Activity() {
    private lateinit var api: Api
    private lateinit var root: LinearLayout
    private lateinit var scroll: ScrollView
    private lateinit var reportBack: Button
    private var reportNavigation = ReportNavigation<JSONObject>()
    private var unregisterReportBack: (() -> Unit)? = null
    private var screenEpoch = 0
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())

    private val cBg = Color.parseColor("#0A0C10")
    private val cSurface = Color.parseColor("#161B26")
    private val cBorder = Color.parseColor("#1E2D40")
    private val cCyan = Color.parseColor("#00D9FF")
    private val cText = Color.parseColor("#E2E8F0")
    private val cDim = Color.parseColor("#94A3B8")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        api = Api(this)
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(28), dp(20), dp(28))
        }
        scroll = ScrollView(this).apply { setBackgroundColor(cBg); addView(root) }
        // Keep the report's exit visible even at the bottom of a long findings list.
        reportBack = Button(this).apply {
            text = "Back to scan"
            isAllCaps = false
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            minHeight = dp(48)
            setTextColor(cText)
            background = rounded(cSurface, cBorder)
            visibility = View.GONE
            setOnClickListener { leaveReport() }
        }
        val frame = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(cBg)
            addView(reportBack, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                setMargins(dp(20), dp(8), dp(20), dp(4))
            })
            addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        }
        setContentView(frame)
        fitSystemBars(frame)
        // Retain only in-memory state during rotation, never put private report details in a Bundle.
        @Suppress("UNCHECKED_CAST")
        if (api.signedIn) (lastNonConfigurationInstance as? ReportNavigation<JSONObject>)?.let { reportNavigation = it }
        val session = api.session
        val enrollment = api.enrollment
        reportNavigation.reconcile(session, enrollment)
        val report = reportNavigation.latest
        if (!api.signedIn) showAuth()
        else if (reportNavigation.showing && report != null) showResult(report, session, enrollment)
        else showHome()
    }

    /**
     * Targeting SDK 36+ makes every window edge-to-edge with no opt-out: content draws under the
     * status bar, navigation bar, display cutout and keyboard, and adjustResize no longer shrinks
     * the window. Pad the scroll view by those insets so nothing is hidden and the focused field
     * stays above the keyboard. API 30-34 opt in to the same layout so every version behaves alike;
     * below 30 the system still fits the window around its bars itself.
     */
    private fun fitSystemBars(view: View) {
        if (Build.VERSION.SDK_INT < 30) return
        window.setDecorFitsSystemWindows(false)
        view.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            // The keyboard just opened: bring the field being typed into back into view.
            if (insets.isVisible(WindowInsets.Type.ime())) currentFocus?.let { f -> v.post { f.requestRectangleOnScreen(Rect(0, 0, f.width, f.height)) } }
            WindowInsets.CONSUMED
        }
        view.requestApplyInsets()
    }

    // Android 13+ uses the predictive/system back dispatcher; older Android uses onBackPressed.
    private fun setReportBack(visible: Boolean) {
        reportBack.visibility = if (visible) View.VISIBLE else View.GONE
        if (Build.VERSION.SDK_INT >= 33) {
            if (visible && unregisterReportBack == null) {
                val callback = OnBackInvokedCallback { leaveReport() }
                val dispatcher = onBackInvokedDispatcher
                dispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback)
                unregisterReportBack = { dispatcher.unregisterOnBackInvokedCallback(callback) }
            } else if (!visible) {
                unregisterReportBack?.invoke()
                unregisterReportBack = null
            }
        }
    }

    @Deprecated("Use the system back dispatcher on Android 13+")
    override fun onBackPressed() {
        if (!leaveReport()) super.onBackPressed()
    }

    private fun leaveReport(): Boolean {
        if (!reportNavigation.leave()) return false
        if (!api.signedIn) showAuth("login") else showHome()
        return true
    }

    private fun resetScreen(report: Boolean = false) {
        screenEpoch++
        root.removeAllViews()
        setReportBack(report)
        scroll.scrollTo(0, 0)
        val epoch = screenEpoch
        scroll.post { if (epoch == screenEpoch) scroll.scrollTo(0, 0) }
    }

    override fun onRetainNonConfigurationInstance(): Any? =
        reportNavigation.takeIf { it.reconcile(api.session, api.enrollment) }

    override fun onResume() {
        super.onResume()
        val hadReport = reportNavigation.latest != null
        if (hadReport && !reportNavigation.reconcile(api.session, api.enrollment)) showHome()
    }

    override fun onDestroy() {
        setReportBack(false)
        worker.shutdownNow()
        main.removeCallbacksAndMessages(null)
        super.onDestroy()
    }


    private fun chooseLocalFile() {
        try {
            startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
                // Ask providers for local content; the provider ultimately decides availability.
                putExtra(Intent.EXTRA_LOCAL_ONLY, true)
            }, 411)
        } catch (_: android.content.ActivityNotFoundException) {
            android.app.AlertDialog.Builder(this).setMessage("No document picker is available.")
                .setPositiveButton("Close", null).show()
        }
    }

    @Deprecated("Uses the platform document picker without additional app dependencies")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != 411 || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        if (uri.scheme != "content") return
        worker.execute {
            val message = try {
                val indicators = assets.open("local-file-indicators.txt").bufferedReader().use {
                    LocalFileScan.catalog(it.lineSequence())
                }
                val result = contentResolver.openInputStream(uri)?.use { LocalFileScan.scan(it, indicators) }
                when (result) {
                    is LocalFileScan.Verdict.Match ->
                        "This file matched a known SHA-256 indicator from the ${result.feed} feed. Do not open it until you have reviewed the result."
                    LocalFileScan.Verdict.NoKnownMatch ->
                        "No match in the bundled known-file list. This does not mean the file is safe."
                    LocalFileScan.Verdict.TooLarge -> "Not scanned: this file is larger than 64 MiB."
                    LocalFileScan.Verdict.Empty -> "Not scanned: this file is empty."
                    else -> "Not scanned: the file could not be read."
                }
            } catch (_: Exception) {
                "Not scanned: the file or indicator list could not be read."
            }
            main.post {
                if (!isFinishing && !isDestroyed) {
                    android.app.AlertDialog.Builder(this)
                        .setTitle("Private file check").setMessage(message)
                        .setPositiveButton("Close", null).show()
                }
            }
        }
    }

    // ---- screens --------------------------------------------------------------------------------

    private fun showAuth(mode: String = "signup", mfaToken: String? = null) {
        reportNavigation.clear()
        resetScreen()
        header("Is someone watching your phone?", "Basyrix Shield checks for known indicators and suspicious behaviour linked to Pegasus, Predator and other spyware. The Pegasus check is free.")
        val email = input("Email", InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS)
        val pass = input("Password (8+ characters)", InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD)
        val code = input("Authenticator code", InputType.TYPE_CLASS_NUMBER).apply { visibility = if (mfaToken != null) View.VISIBLE else View.GONE }
        val msg = text("", 14f, cDim)
        if (mode == "signup" && mfaToken == null) {
            // Accounts are created on the web: the CAPTCHA and the emailed confirmation link live there.
            email.visibility = View.GONE
            pass.visibility = View.GONE
            text("Create your free account in the browser, confirm the link we email you, then come back here and sign in.", 14f, cDim)
            primary("Create free account") {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(api.signupUrl)))
                showAuth("login")
            }
        } else primary(if (mfaToken != null) "Verify" else "Sign in") {
            msg.text = "Please wait…"
            background(msg, {
                when {
                    mfaToken != null -> { api.loginMfa(mfaToken, code.text.toString().trim()); null }
                    else -> api.login(email.text.toString().trim(), pass.text.toString())
                }
            }) { token -> if (token != null) showAuth("login", token) else showHome() }
        }
        secondary(if (mode == "signup") "I already have an account" else "Create a free account instead") { showAuth(if (mode == "signup") "login" else "signup") }
        spacer(18)
        text("Company phone?", 15f, cText, bold = true)
        val enr = input("Enrollment code from your IT/security team", InputType.TYPE_CLASS_TEXT)
        secondary("Use enrollment code") {
            val c = enr.text.toString().trim()
            if (!c.startsWith("ss_enr_")) { msg.text = "That doesn't look like a Basyrix Shield enrollment code."; return@secondary }
            api.enrollment = c
            showHome()
        }
        secondary("Check a file privately") { chooseLocalFile() }
        if (api.enrollment == null) secondary("Private installed-app check") { startActivity(Intent(this, LocalAvActivity::class.java)) }
        footer()
    }

    /** Shown once, before the first scan reads anything (Google Play prominent disclosure). */
    private fun showDisclosure() {
        reportNavigation.leave()
        resetScreen()
        header("Before your first scan", "To look for spyware, Basyrix Shield needs to check the apps installed on this phone.")
        card(cBorder) {
            text("What Basyrix Shield reads", 15f, cText, bold = true, into = it)
            text("• The name, installer and signing certificate of every installed app\n• Which permissions each app has, and whether it can read your screen, manage the device or read notifications\n• A fingerprint of apps that didn't come from an app store\n• Your Android version, security patch and security settings", 14f, cDim, into = it)
            text("What Basyrix Shield never reads", 15f, cText, bold = true, into = it)
            text("This spyware check does not read your messages, photos, files, contacts, calls, browsing or location.", 14f, cDim, into = it)
            text("Why", 15f, cText, bold = true, into = it)
            text("These details are sent to Basyrix Shield and compared with published evidence of Pegasus, Predator, stalkerware and other spyware, then saved to your private scan history.", 14f, cDim, into = it)
        }
        primary("Agree and continue") { api.inventoryConsent = true; showHome() }
        if (api.enrollment == null) secondary("Private installed-app check (no upload)") { startActivity(Intent(this, LocalAvActivity::class.java)) }
        if (api.session != null && api.enrollment == null) secondary("Family safety") { openFamily() }
        if (api.enrollment != null && api.session == null) secondary("Company device posture preview") { startActivity(Intent(this, EnterprisePostureActivity::class.java)) }
        secondary("Read the privacy policy") { open("/spyshield-privacy") }
        secondary("Not now") { showAuth() }
        footer()
    }

    private fun openFamily() = startActivity(Intent(this, FamilyActivity::class.java))

    private fun open(path: String) = startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(BuildConfig.BASE_URL + path)))

    private fun showHome() {
        if (!api.signedIn) return showAuth("login")
        reportNavigation.reconcile(api.session, api.enrollment)
        reportNavigation.leave()
        if (!api.inventoryConsent) return showDisclosure()
        resetScreen()
        header("Ready to scan", "Basyrix Shield will check every app on this phone, its signing certificate and what it's allowed to do, plus your security settings. Takes under a minute.")
        val status = text(if (api.enrollment != null) "Reporting to your company's security team." else "Signed in.", 14f, cDim)
        if (api.enrollment != null && api.session == null) secondary("Company device posture preview") { startActivity(Intent(this, EnterprisePostureActivity::class.java)) }
        val progress = ProgressBar(this).apply { visibility = View.GONE; isIndeterminate = true }
        root.addView(progress)
        var previousReportButton: Button? = null
        primary("Scan this phone") { v ->
            v.isEnabled = false
            previousReportButton?.isEnabled = false
            progress.visibility = View.VISIBLE
            val epoch = screenEpoch
            fun currentScreen() = epoch == screenEpoch && !isFinishing && !isDestroyed
            val session = api.session
            val enrollment = api.enrollment
            worker.execute {
                try {
                    val snapshot = Collector(this).collect { p -> main.post { if (currentScreen()) status.text = p } }
                    // Guard against known account changes; an already in-flight request is not
                    // atomically cancelled by screen navigation or sign-out.
                    if (api.session != session || api.enrollment != enrollment) {
                        main.post { if (currentScreen()) { reportNavigation.clear(); showHome() } }
                        return@execute
                    }
                    main.post { if (currentScreen()) status.text = "Checking against every known spyware family…" }
                    val result = api.submit(Payload.build(snapshot))
                    main.post {
                        if (currentScreen()) {
                            if (api.session == session && api.enrollment == enrollment) showResult(result, session, enrollment)
                            else { reportNavigation.clear(); showHome() }
                        }
                    }
                } catch (e: Api.ApiError) {
                    main.post {
                        if (!currentScreen()) return@post
                        progress.visibility = View.GONE; v.isEnabled = true
                        previousReportButton?.isEnabled = true
                        if (e.status == 401) { api.signOut(); showAuth("login") } else status.text = e.message
                    }
                } catch (e: Exception) {
                    main.post {
                        if (currentScreen()) {
                            progress.visibility = View.GONE; v.isEnabled = true
                            previousReportButton?.isEnabled = true
                            status.text = "Scan failed: ${e.message}"
                        }
                    }
                }
            }
        }
        if (reportNavigation.latest != null) previousReportButton = secondary("View last scan report") {
            val session = api.session
            val enrollment = api.enrollment
            if (reportNavigation.reconcile(session, enrollment)) {
                reportNavigation.latest?.let { showResult(it, session, enrollment) }
            } else showHome()
        }
        secondary("Check a file privately") { chooseLocalFile() }
        if (api.enrollment == null) secondary("Private installed-app check") { startActivity(Intent(this, LocalAvActivity::class.java)) }
        if (api.session != null && api.enrollment == null) {
            secondary("Open map · Start private GPS") { startActivity(Intent(this, OwnLocationActivity::class.java)) }
            text("Your own location only; nothing is shared or uploaded.", 13f, cDim)
        }
        if (api.session != null && api.enrollment == null) secondary("Family safety") { openFamily() }
        if (api.session != null && api.enrollment == null) secondary("Manage my scan history on web") { open("/#history") }
        secondary("Sign out") { api.signOut(); showAuth() }
        if (api.enrollment == null) secondary("Delete my account and data") { open("/spyshield-delete-account") }
        secondary("Privacy policy") { open("/spyshield-privacy") }
        footer()
    }

    private fun showResult(r: JSONObject, session: String?, enrollment: String?) {
        if (session == null && enrollment == null || api.session != session || api.enrollment != enrollment) {
            reportNavigation.clear()
            return showHome()
        }
        reportNavigation.show(r, session, enrollment)
        resetScreen(report = true)
        val verdict = r.optString("verdict")
        val (title, colour) = when (verdict) {
            "compromised" -> "Spyware found on this phone" to "#EF4444"
            "suspicious" -> "Something needs a closer look" to "#F97316"
            "at_risk" -> "No known spyware, but your phone is exposed" to "#F59E0B"
            else -> "No known spyware found" to "#10B981"
        }
        card(Color.parseColor(colour)) {
            text(title, 24f, Color.parseColor(colour), bold = true, into = it)
            text(r.optString("summary"), 15f, cDim, into = it)
        }
        val locked = r.optInt("locked_count")
        if (locked > 0) {
            card(Color.parseColor("#8B7FFF")) {
                text("$locked finding${if (locked == 1) "" else "s"} need Pro to see in full", 16f, cText, bold = true, into = it)
                text("Your verdict already counts them. Pro shows which spyware or malware it is, the evidence, and how to remove it.", 14f, cDim, into = it)
            }
        }
        val findings = r.optJSONArray("findings")
        val strongKnownIndicator = (0 until (findings?.length() ?: 0)).any { i ->
            val f = findings!!.getJSONObject(i)
            ContainmentGuidance.strongKnownIndicator(f.optString("kind"), f.optString("severity"), f.optString("confidence"), f.optString("category"))
        }
        if (verdict == "compromised" && strongKnownIndicator) {
            card(cBorder) {
                text("Optional owner-directed containment", 16f, cText, bold = true, into = it)
                text(ContainmentGuidance.TEXT, 14f, cDim, into = it)
            }
            secondary("Open Android connectivity settings") {
                runCatching { startActivity(Intent(android.provider.Settings.ACTION_WIRELESS_SETTINGS)) }
            }
        }
        for (i in 0 until (findings?.length() ?: 0)) {
            val f = findings!!.getJSONObject(i)
            val sev = f.optString("severity")
            card(Color.parseColor(when (sev) { "critical" -> "#EF4444"; "high" -> "#F97316"; "medium" -> "#F59E0B"; else -> "#64748B" })) {
                text("${sev.uppercase()} · ${if (f.optBoolean("locked")) "🔒 " else ""}${f.optString("title")}", 15f, cText, bold = true, into = it)
                text(f.optString("detail"), 14f, cDim, into = it)
                val steps = f.optJSONArray("remediation")
                for (j in 0 until (steps?.length() ?: 0)) text("• ${steps!!.getString(j)}", 14f, cText, into = it)
            }
        }
        val id = r.optString("id")
        if (id.isNotEmpty() && api.enrollment == null) {
            primary("Open full report") { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("${BuildConfig.BASE_URL}/#result/$id"))) }
        }
        secondary("Back to scan screen") { leaveReport() }
        footer()
    }

    // ---- view helpers ---------------------------------------------------------------------------

    private fun dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

    private fun header(title: String, sub: String) {
        text("Basyrix Shield", 13f, cCyan, bold = true)
        spacer(10)
        text(title, 28f, cText, bold = true)
        spacer(6)
        text(sub, 15f, cDim)
        spacer(18)
    }

    private fun footer() {
        spacer(24)
        text("In danger? Free help: accessnow.org/help · stopstalkerware.org", 12f, Color.parseColor("#64748B"))
        text("Privacy: spyshield.basyrix.com/privacy", 12f, Color.parseColor("#64748B"))
    }

    private fun spacer(h: Int) = root.addView(View(this), LinearLayout.LayoutParams(1, dp(h)))

    private fun text(s: String, size: Float, colour: Int, bold: Boolean = false, into: LinearLayout = root): TextView =
        TextView(this).apply {
            text = s
            setTextColor(colour)
            textSize = size
            if (bold) typeface = Typeface.DEFAULT_BOLD
            setPadding(0, dp(2), 0, dp(2))
            into.addView(this)
        }

    private fun input(hint: String, type: Int): EditText = EditText(this).apply {
        this.hint = hint
        inputType = type
        setTextColor(cText)
        setHintTextColor(Color.parseColor("#64748B"))
        background = rounded(cSurface, cBorder)
        setPadding(dp(14), dp(12), dp(14), dp(12))
        root.addView(this, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(10) })
    }

    private fun button(label: String, fill: Int, fg: Int, onClick: (View) -> Unit) = Button(this).apply {
        text = label
        isAllCaps = false
        setTextColor(fg)
        textSize = 16f
        typeface = Typeface.DEFAULT_BOLD
        background = rounded(fill, if (fill == Color.TRANSPARENT) cBorder else fill)
        setOnClickListener(onClick)
        root.addView(this, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(52)).apply { topMargin = dp(12) })
    }

    private fun primary(label: String, onClick: (View) -> Unit) = button(label, cCyan, Color.BLACK, onClick)
    private fun secondary(label: String, onClick: (View) -> Unit) = button(label, Color.TRANSPARENT, cText, onClick)

    private fun card(accent: Int, body: (LinearLayout) -> Unit) {
        val c = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(cSurface, accent)
            setPadding(dp(16), dp(14), dp(16), dp(14))
            gravity = Gravity.START
        }
        body(c)
        root.addView(c, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(12) })
    }

    private fun rounded(fill: Int, stroke: Int) = GradientDrawable().apply {
        setColor(fill)
        cornerRadius = dp(12).toFloat()
        setStroke(dp(1), stroke)
    }

    private fun <T> background(msg: TextView, work: () -> T, done: (T) -> Unit) {
        worker.execute {
            try {
                val r = work()
                main.post { done(r) }
            } catch (e: Exception) {
                main.post { msg.text = e.message ?: "Something went wrong" }
            }
        }
    }
}
