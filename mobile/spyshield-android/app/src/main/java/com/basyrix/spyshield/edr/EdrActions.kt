package com.basyrix.spyshield.edr

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.MediaPlayer
import android.media.RingtoneManager
import android.os.Handler
import android.os.Looper
import android.app.Notification
import com.basyrix.spyshield.Collector
import com.basyrix.spyshield.Payload
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * What the phone does when a command arrives. Each method either succeeds with a detail the owner
 * sees, or fails with a reason; nothing here runs without a command from the backend.
 */
class EdrActions(private val context: Context, private val api: AgentApi) {
    private val main = Handler(Looper.getMainLooper())

    private val admin get() = ComponentName(context, EdrAdminReceiver::class.java)
    private val devicePolicy get() = context.getSystemService(DevicePolicyManager::class.java)

    fun adminActive(): Boolean = devicePolicy.isAdminActive(admin)

    fun locationPermitted(): Boolean =
        context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

    fun perform(command: EdrCore.Command): EdrCore.Outcome = when (command.kind) {
        "scream" -> scream()
        "lock" -> lock(command.message)
        "locate" -> locate()
        "scan" -> scan()
        else -> EdrCore.Outcome.failed("this phone cannot ${command.kind}")
    }

    /** Alarm stream at full volume for 30 seconds. It plays over silent mode unless Do Not Disturb blocks alarms. */
    private fun scream(): EdrCore.Outcome {
        val audio = context.getSystemService(AudioManager::class.java)
        audio.setStreamVolume(AudioManager.STREAM_ALARM, audio.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0)
        val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
        main.post {
            val player = MediaPlayer().apply {
                setAudioAttributes(AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build())
                setDataSource(context, uri)
                isLooping = true
                prepare()
                start()
            }
            main.postDelayed({ player.release() }, 30_000)
        }
        return EdrCore.Outcome.done("alarm sounding for 30 seconds")
    }

    /** Locks the screen. A message, if any, is posted as a notification the owner's instruction asked for. */
    private fun lock(message: String?): EdrCore.Outcome {
        if (!adminActive()) return EdrCore.Outcome.failed("this phone cannot lock: device admin is not turned on")
        devicePolicy.lockNow()
        if (message != null) {
            val manager = context.getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(NotificationChannel(ALERT_CHANNEL, "Owner messages", NotificationManager.IMPORTANCE_HIGH))
            val note = Notification.Builder(context, ALERT_CHANNEL)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentTitle("Message from the device owner")
                .setContentText(message)
                .setStyle(Notification.BigTextStyle().bigText(message))
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setAutoCancel(true)
                .build()
            manager.notify(MESSAGE_ID, note)
        }
        return EdrCore.Outcome.done(if (message != null) "locked, message shown" else "locked")
    }

    /**
     * One fresh fix, or none within 60 seconds. The request runs on the main looper, where the
     * four-argument listener call is valid on every supported Android version.
     */
    @Suppress("MissingPermission")
    private fun locate(): EdrCore.Outcome {
        if (!locationPermitted()) return EdrCore.Outcome.failed("location permission is not granted on this phone")
        val manager = context.getSystemService(LocationManager::class.java)
        val provider = when {
            manager.isProviderEnabled(LocationManager.GPS_PROVIDER) -> LocationManager.GPS_PROVIDER
            manager.isProviderEnabled(LocationManager.NETWORK_PROVIDER) -> LocationManager.NETWORK_PROVIDER
            else -> return EdrCore.Outcome.failed("location is turned off on this phone")
        }
        val fix = AtomicReference<Location?>()
        val latch = CountDownLatch(1)
        val listener = LocationListener { location -> fix.set(location); latch.countDown() }
        main.post { manager.requestLocationUpdates(provider, 0L, 0f, listener) }
        val arrived = latch.await(60, TimeUnit.SECONDS)
        main.post { manager.removeUpdates(listener) }
        val location = fix.get()
        if (!arrived || location == null) return EdrCore.Outcome.failed("no location fix in 60 seconds")
        val recorded = api.location(location.latitude, location.longitude, location.accuracy.toDouble())
        return EdrCore.Outcome.done(if (recorded) "located" else "located, but the position was not recorded")
    }

    /** The same app inventory and posture scan as the Scan button, sent back as this command's result. */
    private fun scan(): EdrCore.Outcome {
        val snapshot = Collector(context).collect()
        val artifacts: JSONObject = Payload.build(snapshot).getJSONObject("artifacts")
        val apps = artifacts.getJSONArray("packages").length()
        return EdrCore.Outcome.done("$apps apps checked", JSONObject().put("artifacts", artifacts))
    }

    companion object {
        const val ALERT_CHANNEL = "shield_edr_alerts"
        const val MESSAGE_ID = 4201
    }
}
