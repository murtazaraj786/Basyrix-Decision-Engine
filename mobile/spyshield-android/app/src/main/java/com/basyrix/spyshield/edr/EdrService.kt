package com.basyrix.spyshield.edr

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import com.basyrix.spyshield.BuildConfig

/**
 * Keeps the check-in loop running while the phone is in use and between uses. A persistent,
 * low-importance notification is always shown while it runs (safeguard 1) and names the latest command.
 * There is no hidden mode, and the notification cannot be dismissed while the service is running.
 */
class EdrService : Service() {

    override fun onBind(intent: Intent?) = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, "Device protection", NotificationManager.IMPORTANCE_LOW))
        startForeground(NOTIFICATION_ID, notification("Basyrix Shield is protecting this phone."))
        if (!running) {
            running = true
            Thread(::loop, "shield-edr").start()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        running = false
        super.onDestroy()
    }

    private fun loop() {
        try {
            val store = EdrStore(this)
            val stored = store.load()
            if (stored == null) {
                stopSelf()
                return
            }
            val api = EdrApi(stored.baseUrl, stored.token, "SpyShield-Android/${BuildConfig.VERSION_NAME}")
            val actions = EdrActions(this, api)
            while (running) {
                val capabilities = EdrCore.capabilities(actions.adminActive(), actions.locationPermitted())
                val wait = EdrCore.runOnce(
                    api = api,
                    capabilities = capabilities,
                    osVersion = Build.VERSION.RELEASE,
                    agentVersion = BuildConfig.VERSION_NAME,
                    perform = actions::perform,
                    log = { line ->
                        EdrLog.add(this, line)
                        getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(line))
                    },
                )
                if (wait == null) {
                    // The backend no longer knows this phone: keep nothing that could check in again.
                    store.clear()
                    running = false
                    stopSelf()
                    return
                }
                Thread.sleep((wait * 1000).toLong())
            }
        } finally {
            running = false
        }
    }

    private fun notification(text: String): Notification =
        Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("Basyrix Shield")
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setOngoing(true)
            .build()

    companion object {
        const val CHANNEL = "shield_edr_status"
        const val NOTIFICATION_ID = 4200

        @Volatile
        var running = false

        fun start(context: Context) {
            context.startForegroundService(Intent(context, EdrService::class.java))
        }

        fun stop(context: Context) {
            running = false
            context.stopService(Intent(context, EdrService::class.java))
        }
    }
}

/** The last lines the owner should see on the device screen, most recent first. Kept app-private. */
object EdrLog {
    private const val MAX = 30

    fun add(context: Context, line: String) {
        val prefs = context.getSharedPreferences("shield_edr_log", Context.MODE_PRIVATE)
        val stamp = java.text.SimpleDateFormat("HH:mm", java.util.Locale.US).format(java.util.Date())
        val lines = (listOf("$stamp  $line") + read(context)).take(MAX)
        prefs.edit().putString("lines", lines.joinToString("\n")).apply()
    }

    fun read(context: Context): List<String> =
        context.getSharedPreferences("shield_edr_log", Context.MODE_PRIVATE).getString("lines", "").orEmpty()
            .split("\n").filter { it.isNotEmpty() }
}
