package com.basyrix.spyshield.edr

import android.Manifest
import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Intent
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.util.TypedValue
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.basyrix.spyshield.BuildConfig
import java.util.concurrent.Executors

/**
 * The owner's view of the device agent: pair or enrol this phone, grant the two permissions the
 * commands need, see what has been asked of the phone, and remove it. Every action is a button the
 * person presses; nothing is granted or enrolled silently.
 */
class DeviceActivity : Activity() {
    private lateinit var store: EdrStore
    private lateinit var root: LinearLayout
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = EdrStore(this)
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0A0C10"))
            setPadding(dp(20), dp(28), dp(20), dp(28))
        }
        setContentView(ScrollView(this).apply { setBackgroundColor(Color.parseColor("#0A0C10")); addView(root) })
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        render()
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun render() {
        root.removeAllViews()
        val stored = store.load()
        heading("Device protection")
        if (stored == null) renderPairing() else renderEnrolled(stored)
        renderPermissions()
    }

    private fun renderPairing() {
        text("Pair this phone with a personal Basyrix Shield account, or enrol it with your organisation.")
        val token = field("Pairing token (sdt_...)")
        primary("Pair this phone") { busy ->
            val value = token.text.toString().trim()
            runTask(busy, { pair(value) }, "Paired. Protection started.")
        }
        text("")
        heading("Company phone")
        text(EdrCore.NOTICE_BEFORE)
        val code = field("Organisation enrolment code")
        primary("I have read this and accept: enrol this phone") { busy ->
            val value = code.text.toString().trim()
            runTask(busy, { enrol(value) }, "Enrolled. Protection started.")
        }
    }

    private fun renderEnrolled(stored: EdrStore.Stored) {
        val who = if (stored.organisation.isEmpty()) "your Basyrix Shield account" else stored.organisation
        text("This phone is protected for $who.")
        heading("Recent activity")
        val lines = EdrLog.read(this)
        text(if (lines.isEmpty()) "Nothing has been asked of this phone yet." else lines.joinToString("\n"))
        primary("Start protection") { busy -> runTask(busy, { EdrService.start(this) }, "Protection running.") }
        secondary("Remove this phone") { busy ->
            runTask(busy, {
                EdrApi(stored.baseUrl, stored.token, userAgent()).uninstall()
                EdrService.stop(this)
                store.clear()
            }, "Removed. Basyrix Shield has recorded this in your log.")
        }
    }

    private fun renderPermissions() {
        text("")
        heading("Permissions for commands")
        val admin = getSystemService(DevicePolicyManager::class.java).isAdminActive(ComponentName(this, EdrAdminReceiver::class.java))
        text(if (admin) "Lock: allowed." else "Lock: needs device admin. Turn it on to let your organisation or family lock this phone's screen.")
        if (!admin) secondary("Turn on device admin") {
            startActivity(
                Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
                    .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, ComponentName(this, EdrAdminReceiver::class.java))
                    .putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION, "Lets Basyrix Shield lock this phone's screen when someone you trust asks."),
            )
        }
        val location = checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == android.content.pm.PackageManager.PERMISSION_GRANTED
        text(if (location) "Location: allowed." else "Location: needed only to answer a locate command.")
        if (!location) secondary("Allow location") { requestPermissions(arrayOf(Manifest.permission.ACCESS_FINE_LOCATION), 2) }
    }

    /** Runs a network or device action off the main thread, then reports it and redraws. */
    private fun runTask(busy: View, action: () -> Unit, success: String) {
        busy.isEnabled = false
        worker.execute {
            val message = try {
                action()
                success
            } catch (e: Exception) {
                e.message ?: "Something went wrong."
            }
            main.post {
                toast(message)
                render()
            }
        }
    }

    private fun pair(token: String) {
        require(token.startsWith("sdt_")) { "That is not a device token. Tokens start with sdt_." }
        val api = EdrApi(BuildConfig.BASE_URL, token, userAgent())
        api.checkin(EdrCore.checkinBody(emptyList(), BuildConfig.VERSION_NAME, Build.VERSION.RELEASE))
        store.save(EdrStore.Stored(BuildConfig.BASE_URL, "", "", token))
        EdrService.start(this)
    }

    private fun enrol(code: String) {
        require(code.isNotEmpty()) { "Enter the organisation's enrolment code." }
        val name = Build.MODEL.take(64)
        val result = EdrApi.enrol(BuildConfig.BASE_URL, code, name, userAgent())
        store.save(EdrStore.Stored(BuildConfig.BASE_URL, result.deviceId, result.organisation, result.token))
        EdrService.start(this)
    }

    private fun userAgent() = "SpyShield-Android/${BuildConfig.VERSION_NAME}"

    private fun toast(message: String) {
        android.widget.Toast.makeText(this, message, android.widget.Toast.LENGTH_LONG).show()
    }

    private fun dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

    private fun heading(label: String) = root.addView(TextView(this).apply {
        text = label
        setTextColor(Color.parseColor("#E2E8F0"))
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f)
        setPadding(0, dp(12), 0, dp(8))
    })

    private fun text(label: String) = root.addView(TextView(this).apply {
        text = label
        setTextColor(Color.parseColor("#94A3B8"))
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        setPadding(0, dp(4), 0, dp(4))
    })

    private fun field(hint: String) = EditText(this).apply {
        this.hint = hint
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        setTextColor(Color.parseColor("#E2E8F0"))
        setHintTextColor(Color.parseColor("#8391A7"))
        root.addView(this)
    }

    private fun primary(label: String, onClick: (View) -> Unit) = root.addView(Button(this).apply {
        text = label
        setBackgroundColor(Color.parseColor("#00D9FF"))
        setTextColor(Color.BLACK)
        setOnClickListener { onClick(it) }
    })

    private fun secondary(label: String, onClick: (View) -> Unit) = root.addView(Button(this).apply {
        text = label
        setBackgroundColor(Color.parseColor("#161B26"))
        setTextColor(Color.parseColor("#E2E8F0"))
        setOnClickListener { onClick(it) }
    })
}
