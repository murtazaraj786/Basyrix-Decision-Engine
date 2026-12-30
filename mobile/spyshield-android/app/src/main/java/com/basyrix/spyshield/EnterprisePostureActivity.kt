package com.basyrix.spyshield

import android.app.Activity
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.os.Build
import android.os.Bundle
import android.os.UserManager
import android.provider.Settings
import android.graphics.Color
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.view.WindowManager
import java.time.LocalDate
import java.time.ZoneOffset

/** A local assessment only, for a device in configured enterprise scan mode. No DPC or telemetry. */
class EnterprisePostureActivity : Activity() {
    private val foregroundText = Color.parseColor("#E2E8F0")
    private lateinit var consent: CheckBox
    private lateinit var assess: Button
    private lateinit var results: LinearLayout

    private fun businessMode(): Boolean = Api(this).let { it.enrollment != null && it.session == null }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!businessMode()) { finish(); return }
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(24))
            setBackgroundColor(Color.parseColor("#0A0C10"))
        }
        fun label(value: String, size: Float = 16f) = TextView(this).apply {
            text = value
            textSize = size
            setTextColor(foregroundText)
            setPadding(0, dp(6), 0, dp(8))
        }
        root.addView(label("Company device posture preview", 24f))
        root.addView(label("This checks your phone's OS-reported patch age, secure screen lock, USB debugging and management context. It does not read apps, files, messages, network traffic, location or personal identifiers. Nothing is uploaded, saved or monitored in the background."))
        root.addView(label("A company scan enrollment code does not prove corporate ownership, EDR entitlement or that Shield manages this phone. This screen is not connected to the enterprise console. No assessment data is sent. This is a local posture review, not full EDR or a malware verdict."))
        consent = CheckBox(this).apply {
            text = "I am authorised to assess this company-owned device."
            setTextColor(foregroundText)
            isChecked = false
        }
        root.addView(consent)
        assess = Button(this).apply { text = "Assess this device now"; isEnabled = false }
        root.addView(assess)
        results = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(results)
        consent.setOnCheckedChangeListener { _, checked ->
            assess.isEnabled = checked
            if (!checked) results.removeAllViews()
        }
        assess.setOnClickListener {
            if (!businessMode() || !consent.isChecked) { clear(); return@setOnClickListener }
            results.removeAllViews()
            EnterprisePosture.assess(snapshot()).forEach { finding ->
                results.addView(label("${finding.title}: ${finding.state.name.lowercase()}\n${finding.explanation}"))
            }
            results.addView(label("For remediation, use the approved company IT process. No security policy or device setting was changed."))
        }
        root.addView(Button(this).apply { text = "Clear and close"; setOnClickListener { clear(); finish() } })
        setContentView(ScrollView(this).apply { addView(root) })
    }

    override fun onResume() {
        super.onResume()
        if (!businessMode()) finish()
    }

    override fun onPause() {
        clear()
        super.onPause()
    }

    private fun clear() {
        if (::consent.isInitialized) consent.isChecked = false
        if (::results.isInitialized) results.removeAllViews()
    }

    private fun snapshot(): EnterprisePosture.Snapshot {
        val secureLock = runCatching { getSystemService(KeyguardManager::class.java)?.isDeviceSecure }.getOrNull()
        val debugging = runCatching {
            when (Settings.Global.getInt(contentResolver, Settings.Global.ADB_ENABLED, -1)) {
                0 -> false
                1 -> true
                else -> null
            }
        }.getOrNull()
        val dpm = getSystemService(DevicePolicyManager::class.java)
        val own = runCatching { dpm?.isDeviceOwnerApp(packageName) }.getOrNull()
        val profile = runCatching { dpm?.isProfileOwnerApp(packageName) }.getOrNull()
        val managed = runCatching { getSystemService(UserManager::class.java)?.isManagedProfile }.getOrNull()
        return EnterprisePosture.Snapshot(
            Build.VERSION.SDK_INT.takeIf { it > 0 },
            EnterprisePosture.patchAge(Build.VERSION.SECURITY_PATCH, LocalDate.now(ZoneOffset.UTC)),
            secureLock, debugging, EnterprisePosture.scope(own, profile, managed),
        )
    }

    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()
}
