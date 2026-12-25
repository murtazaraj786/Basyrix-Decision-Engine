package com.basyrix.spyshield

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.graphics.Color
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.Executors

/** Personal Family safety, reached only from inside Shield after personal sign-in.
 * Family sharing has no GPS capture. A separate optional own-device local map is available.
 * All circle details are memory-only and cleared when the activity backgrounds. */
class FamilyActivity : Activity() {
    private lateinit var api: Api
    private lateinit var client: FamilyClient
    private lateinit var root: LinearLayout
    private val worker = Executors.newSingleThreadExecutor()
    private var generation = 0
    private var resumed = false
    private var busy = false
    private var activeDialog: AlertDialog? = null
    private val bg = Color.parseColor("#0A0C10")
    private val ink = Color.parseColor("#E2E8F0")
    private val muted = Color.parseColor("#94A3B8")
    private val cyan = Color.parseColor("#00D9FF")

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        api = Api(this)
        if (api.session == null || api.enrollment != null) { finish(); return }
        client = api.family()
        root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(18), dp(20), dp(20)); setBackgroundColor(bg) }
        val scroll = ScrollView(this).apply { setBackgroundColor(bg); addView(root); isFillViewport = true }
        setContentView(scroll)
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            scroll.setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                WindowInsets.CONSUMED
            }
            scroll.requestApplyInsets()
        }
    }

    override fun onResume() {
        super.onResume()
        if (!::root.isInitialized || api.session == null || api.enrollment != null) { finish(); return }
        resumed = true
        // Always re-authorize before rendering a family view after resuming.
        load(null)
    }

    override fun onPause() {
        super.onPause()
        resumed = false
        generation++
        busy = false
        activeDialog?.dismiss()
        activeDialog = null
        if (::root.isInitialized) root.removeAllViews()
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()
    private fun text(value: String, size: Float = 15f, colour: Int = ink) = TextView(this).apply {
        text = value; textSize = size; setTextColor(colour); setPadding(0, dp(4), 0, dp(4))
        root.addView(this)
    }
    private fun button(label: String, navigation: Boolean = false, act: () -> Unit) = Button(this).apply {
        text = label; isAllCaps = false; minHeight = dp(48); setOnClickListener { if (resumed && (navigation || !busy)) act() }
        root.addView(this, LinearLayout.LayoutParams(-1, -2))
    }

    private fun base(title: String) {
        root.removeAllViews()
        text("Basyrix Shield · Family", 14f, cyan)
        text(title, 28f)
        button("Back to Shield", navigation = true) { finish() }
        text("My private GPS map", 20f)
        text("Tap below, then Start private GPS on the map. Your own phone's position stays on this device; nobody else can see it.", 14f, muted)
        button("Open map · Start private GPS", navigation = true) {
            startActivity(Intent(this, OwnLocationActivity::class.java))
        }
        text("Family safety circles are for consenting adults. Family location sharing and remote GPS activation are unavailable.", 14f, muted)
    }

    private fun <T> request(work: () -> T, done: (T) -> Unit, error: String = "Family request could not be confirmed. Try refreshing.") {
        if (busy || !resumed) return
        val expectedSession = api.session
        if (expectedSession == null || api.enrollment != null) { finish(); return }
        busy = true
        val token = ++generation
        worker.execute {
            val result = runCatching {
                check(api.session == expectedSession && api.enrollment == null)
                work()
            }
            runOnUiThread {
                if (!resumed || token != generation || isFinishing || isDestroyed) return@runOnUiThread
                busy = false
                if (api.session == null || api.enrollment != null) { finish(); return@runOnUiThread }
                result.fold(done, {
                    // Clear all old membership state on errors. Don't display raw server response.
                    base("Family unavailable")
                    text(error, 15f, muted)
                    button("Refresh") { load(null) }
                })
            }
        }
    }

    private fun load(circleId: String?, notice: String? = null) {
        base("Loading Family safety…")
        request({
            val state = client.snapshot()
            val circle = state.circles.singleOrNull { it.id == circleId }
            val events = if (circle == null) emptyList() else client.events(circle.id)
            Triple(state, circle, events)
        }, { (state, circle, events) ->
            if (circle == null) overview(state, notice) else circleView(circle, events, notice)
        })
    }

    private fun overview(state: FamilyClient.Snapshot, notice: String?) {
        base("Family safety")
        notice?.let { text(it, 15f, cyan) }
        button("Refresh circles and visibility") { load(null) }
        text("Who can see my location?", 20f)
        if (state.visibility.none { it.sharing }) text("No active location sharing is reported by the server.", 14f, muted)
        for (v in state.visibility.filter { it.sharing }) {
            text(v.circleName + ": " + v.names.ifEmpty { listOf("No other members") }.joinToString(", "), 15f)
            text(v.until?.let { "Reported sharing ends: $it" } ?: "Reported sharing has no expiry", 13f, muted)
        }
        button("Stop sharing everywhere and erase my location") {
            confirm("Stop and erase?", "This turns off your existing location sharing in every family circle and deletes your stored location.") {
                mutate(null, "Server confirmed sharing stopped and location erased.") { client.stopEverywhere() }
            }
        }
        text("My circles", 20f)
        if (state.circles.isEmpty()) text("You are not in a circle yet. Create one or join with your own invitation.", 14f, muted)
        for (c in state.circles) button(c.name + " · " + c.members.size + " members") { load(c.id) }
        button("Create my circle") { circleForm(false) }
        button("Join via invitation") { circleForm(true) }
    }

    private fun circleView(circle: FamilyClient.Circle, events: List<FamilyClient.Event>, notice: String?) {
        base(circle.name)
        notice?.let { text(it, 15f, cyan) }
        button("All circles") { load(null) }
        button("Refresh circle and activity") { load(circle.id) }
        text("Consent and membership", 20f)
        for (m in circle.members) text(m.name + (if (m.me) " (me)" else "") + if (m.sharing) " · existing sharing reported on" else " · sharing off")
        // This screen does not ask for Android permission or attempt to activate legacy sharing.
        text("Family GPS sharing is unavailable. No circle member can start someone else's GPS. To ask a consenting adult about their safety, contact them directly and ask them to open Family safety, select this circle and tap Check in. A check-in is voluntary and contains no position.", 14f, muted)
        text("Recipient review requires an updated review-only Family service, and does not turn on location sharing.", 14f, muted)
        button("Review potential location recipients · not sharing") {
            base("Loading recipient review…")
            request({ client.recipientReview(circle.id) }, { review -> reviewRecipients(circle.id, review) },
                "Recipient review is unavailable on this service. Location remains unavailable.")
        }
        button("Pause my location sharing here") {
            mutate(circle.id, "Server confirmed sharing paused.") { client.pause(circle.id) }
        }
        button("Check in: I am okay") {
            confirm("Check in?", "Your circle will see that you checked in. No position is attached.") {
                mutate(circle.id, "Check-in posted.") { client.checkIn(circle.id) }
            }
        }
        button("Send SOS to this circle") {
            confirm("Send a family SOS?", "Your circle will receive a help event when they refresh the activity feed. No position is attached. This is not a call to emergency services and no push notification is promised.") {
                mutate(circle.id, "SOS posted to the circle activity feed.") { client.sos(circle.id) }
            }
        }
        if (circle.owner) button("Create a single-use adult invitation") {
            confirm("Make an invitation?", "Share the single-use code privately with an adult who chooses to join using their own account.") {
                request({ client.invite(circle.id) }, { code ->
                    showDialog("Invitation code", "$code\nExpires in 48 hours or after first use.", "Close")
                }, "Invitation could not be confirmed. Refresh before making another.")
            }
        }
        text("Safety activity · latest 30", 20f)
        if (events.isEmpty()) text("No activity yet.", 14f, muted)
        for (e in events) {
            text(e.who + " · " + e.kind.replace('_', ' '), 15f)
            text(e.at + (e.detail?.let { " · $it" } ?: ""), 13f, muted)
            if (e.kind == "sos" && !e.acknowledged) button("Acknowledge SOS from " + e.who) {
                confirm("Acknowledge SOS?", "This records that you saw the event, not that the emergency is resolved.") {
                    mutate(circle.id, "SOS acknowledged.") { client.acknowledge(circle.id, e.id) }
                }
            }
        }
        button("Leave this circle") {
            confirm("Leave " + circle.name + "?", "This removes your membership and stops your location sharing with this circle.") {
                mutate(null, "You left the circle.") { client.leave(circle.id) }
            }
        }
    }

    private fun reviewRecipients(circleId: String, review: FamilyClient.RecipientReview) {
        base("Review named recipients")
        text("NOT SHARING · This is a review only. No GPS, permission or sharing grant is created.", 16f, cyan)
        text("The names below are reported current circle memberships, not verified adult identities. Only review for yourself; identity and consent must be verified before sharing is available.", 14f, muted)
        button("Cancel review · return to circle") { load(circleId) }
        if (review.candidates.isEmpty()) {
            text("No other current members to review.", 14f, muted)
            return
        }
        val candidates = review.candidates.map { person ->
            CheckBox(this).apply {
                text = person.name
                setTextColor(ink)
                isChecked = false
                root.addView(this)
            } to person
        }
        val adultSelf = CheckBox(this).apply {
            text = "I am an adult reviewing possible recipients for myself, not anyone else's device."
            setTextColor(ink)
            isChecked = false
            root.addView(this)
        }
        val confirmReview = button("Confirm review only · NOT SHARING") {
            val selected = candidates.filter { it.first.isChecked }.map { it.second }
            if (!adultSelf.isChecked || selected.isEmpty()) return@button
            base("Checking the current recipient review…")
            request({ client.confirmRecipientReview(circleId, review, selected, true) }, {
                base("Review confirmed · NOT SHARING")
                text("The current recipient review was confirmed. No location is shared and no consent grant was issued.", 15f, cyan)
                text("The reviewed names were: " + selected.joinToString(", ") { it.name }, 14f, muted)
                button("Done · clear review") { load(circleId) }
            }, "Recipient review changed or could not be confirmed. Please reopen the circle and review again. No location was shared.")
        }
        val update = { confirmReview.isEnabled = adultSelf.isChecked && candidates.any { it.first.isChecked } }
        candidates.forEach { (field, _) -> field.setOnCheckedChangeListener { _, _ -> update() } }
        adultSelf.setOnCheckedChangeListener { _, _ -> update() }
        update()
    }

    private fun mutate(circle: String?, message: String, work: () -> Unit) {
        base("Waiting for server confirmation…")
        request(work, { load(circle, message) })
    }

    private fun showDialog(title: String, message: String, close: String) {
        activeDialog?.dismiss()
        activeDialog = AlertDialog.Builder(this).setTitle(title).setMessage(message)
            .setPositiveButton(close, null).show()
    }

    private fun confirm(title: String, message: String, work: () -> Unit) {
        activeDialog?.dismiss()
        activeDialog = AlertDialog.Builder(this).setTitle(title).setMessage(message).setNegativeButton("Cancel", null)
            .setPositiveButton("Confirm") { _, _ -> if (resumed && !busy) work() }.show()
    }

    private fun circleForm(join: Boolean) {
        val panel = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(10), dp(20), dp(8)) }
        val one = EditText(this).apply { hint = if (join) "Invite code" else "Circle name"; isSingleLine = true; panel.addView(this) }
        val display = EditText(this).apply { hint = "My display name"; isSingleLine = true; panel.addView(this) }
        val consent = CheckBox(this).apply { text = "I am an adult acting for myself. Joining is my choice and does not turn on location sharing."; panel.addView(this) }
        val dialog = AlertDialog.Builder(this).setTitle(if (join) "Join a circle" else "Create my circle")
            .setView(panel).setNegativeButton("Cancel", null).setPositiveButton(if (join) "Join" else "Create", null).create()
        activeDialog = dialog
        dialog.setOnShowListener {
            val ok = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            ok.isEnabled = false
            consent.setOnCheckedChangeListener { _, checked -> ok.isEnabled = checked }
            ok.setOnClickListener {
                if (!resumed || busy || !consent.isChecked) return@setOnClickListener
                val first = one.text.toString()
                val name = display.text.toString()
                dialog.dismiss()
                mutate(null, if (join) "Circle joined. Location sharing remains off." else "Circle created. Location sharing remains off.") {
                    if (join) client.join(first, name, true) else client.create(first, name, true)
                }
            }
        }
        dialog.show()
    }
}
