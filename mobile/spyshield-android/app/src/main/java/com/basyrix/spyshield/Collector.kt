package com.basyrix.spyshield

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

/**
 * Reads what an ordinary app is allowed to see on Android and turns it into the scan the
 * Basyrix Shield API matches against published spyware indicators and spyware behaviour.
 *
 * What it collects, and nothing more: installed package ids, who installed each one, its signing
 * certificate hashes, the APK hash for apps that didn't come from an app store, which permissions
 * each app holds, which apps are accessibility services / device admins / notification listeners
 * (the three capabilities every Android spyware needs), system property *names*, and a handful of
 * security settings. No messages, contacts, photos, locations or app data are read.
 */
class Collector(private val context: Context) {

    data class Pkg(
        val id: String,
        val label: String?,
        val installer: String?,
        val system: Boolean,
        val enabled: Boolean,
        val launcher: Boolean,
        val certSha1: List<String>,
        val certSha256: List<String>,
        val apkSha256: String?,
        val permissions: List<String>,
        val firstInstall: Long,
    )

    data class Posture(
        val rooted: Boolean?,
        val bootloaderUnlocked: Boolean?,
        val selinux: String?,
        val adbEnabled: Boolean?,
        val developerOptions: Boolean?,
        val playProtect: Boolean?,
    )

    data class Snapshot(
        val model: String,
        val manufacturer: String,
        val osVersion: String,
        val securityPatch: String,
        val build: String,
        val packages: List<Pkg>,
        val accessibility: List<String>,
        val admins: List<String>,
        val listeners: List<String>,
        val propertyNames: List<String>,
        val posture: Posture,
    )

    fun collect(progress: (String) -> Unit = {}): Snapshot {
        progress("Listing installed apps…")
        val pm = context.packageManager
        val launcherPkgs = pm.queryIntentActivities(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER), 0)
            .map { it.activityInfo.packageName }.toSet()

        @Suppress("DEPRECATION")
        val flags = PackageManager.GET_PERMISSIONS or
            (if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES)
        @Suppress("DEPRECATION")
        val installed = if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getInstalledPackages(flags)
        }

        val packages = installed.mapIndexed { i, info ->
            if (i % 25 == 0) progress("Checking apps… ${i + 1}/${installed.size}")
            describe(pm, info, launcherPkgs)
        }

        progress("Checking device settings…")
        val props = getprop()
        return Snapshot(
            model = Build.MODEL ?: "",
            manufacturer = Build.MANUFACTURER ?: "",
            osVersion = Build.VERSION.RELEASE ?: "",
            securityPatch = Build.VERSION.SECURITY_PATCH ?: "",
            build = Build.FINGERPRINT ?: "",
            packages = packages,
            accessibility = splitComponents(Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)),
            admins = deviceAdmins(),
            listeners = splitComponents(Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners")),
            propertyNames = props.keys.toList(),
            posture = Posture(
                rooted = isRooted(),
                bootloaderUnlocked = props["ro.boot.verifiedbootstate"]?.let { it.isNotEmpty() && it != "green" },
                selinux = selinuxMode(),
                adbEnabled = globalInt(Settings.Global.ADB_ENABLED)?.let { it == 1 },
                developerOptions = globalInt(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)?.let { it == 1 },
                playProtect = globalInt("package_verifier_enable")?.let { it != 0 },
            ),
        )
    }

    private fun describe(pm: PackageManager, info: PackageInfo, launcherPkgs: Set<String>): Pkg {
        val app: ApplicationInfo? = info.applicationInfo
        val system = app != null && (app.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
        val installer = installerOf(pm, info.packageName)
        val certs = signingCerts(info)
        val granted = info.requestedPermissions?.filterIndexed { idx, _ ->
            val f = info.requestedPermissionsFlags?.getOrNull(idx) ?: 0
            f and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
        } ?: emptyList()
        // Hashing every APK on the phone takes minutes; the ones worth hashing are the apps that
        // did not come from an app store, which is where unknown spyware lives.
        val sideloaded = !system && installer !in Hashing.TRUSTED_INSTALLERS
        return Pkg(
            id = info.packageName,
            label = app?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() },
            installer = installer,
            system = system,
            enabled = app?.enabled ?: true,
            launcher = info.packageName in launcherPkgs,
            certSha1 = certs.map { Hashing.hex(MessageDigest.getInstance("SHA-1").digest(it)) },
            certSha256 = certs.map { Hashing.hex(MessageDigest.getInstance("SHA-256").digest(it)) },
            apkSha256 = if (sideloaded) app?.sourceDir?.let { Hashing.fileSha256(File(it)) } else null,
            permissions = granted,
            firstInstall = info.firstInstallTime,
        )
    }

    @Suppress("DEPRECATION")
    private fun signingCerts(info: PackageInfo): List<ByteArray> =
        if (Build.VERSION.SDK_INT >= 28) {
            val s = info.signingInfo ?: return emptyList()
            (if (s.hasMultipleSigners()) s.apkContentsSigners else s.signingCertificateHistory)?.map { it.toByteArray() } ?: emptyList()
        } else {
            info.signatures?.map { it.toByteArray() } ?: emptyList()
        }

    @Suppress("DEPRECATION")
    private fun installerOf(pm: PackageManager, pkg: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).let { it.initiatingPackageName ?: it.installingPackageName }
        else pm.getInstallerPackageName(pkg)
    }.getOrNull()

    private fun deviceAdmins(): List<String> {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager ?: return emptyList()
        return dpm.activeAdmins?.map { it.flattenToString() } ?: emptyList()
    }

    private fun globalInt(name: String): Int? = runCatching { Settings.Global.getInt(context.contentResolver, name) }.getOrNull()

    private fun splitComponents(raw: String?): List<String> = raw?.split(':')?.filter { it.contains('/') } ?: emptyList()

    /** `getprop` is readable by any app and is where several Android spyware IOCs live. */
    private fun getprop(): Map<String, String> = runCatching {
        val out = Runtime.getRuntime().exec(arrayOf("getprop")).inputStream.bufferedReader().readText()
        Hashing.parseGetprop(out)
    }.getOrDefault(emptyMap())

    private fun selinuxMode(): String? = runCatching {
        Runtime.getRuntime().exec(arrayOf("getenforce")).inputStream.bufferedReader().readText().trim().ifEmpty { null }
    }.getOrNull()

    private fun isRooted(): Boolean = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/app/Superuser.apk", "/data/adb/magisk")
        .any { runCatching { File(it).exists() }.getOrDefault(false) }
}

/** Pure helpers -- unit-tested on the JVM. */
object Hashing {
    val TRUSTED_INSTALLERS = setOf(
        "com.android.vending", "com.google.android.feedback", "com.amazon.venezia", "com.sec.android.app.samsungapps",
        "com.huawei.appmarket", "com.xiaomi.market", "com.xiaomi.mipicks", "com.oppo.market", "com.heytap.market",
        "com.bbk.appstore", "com.vivo.appstore", "com.google.android.apps.work.clouddpc",
    )

    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    fun fileSha256(file: File, maxBytes: Long = 200L * 1024 * 1024): String? = runCatching {
        if (!file.canRead() || file.length() > maxBytes) return null
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        hex(md.digest())
    }.getOrNull()

    private val PROP = Regex("""^\[([^\]]+)\]: \[(.*)\]$""")

    fun parseGetprop(out: String): Map<String, String> =
        out.lineSequence().mapNotNull { PROP.find(it.trim())?.destructured?.let { (k, v) -> k to v } }.toMap()
}
