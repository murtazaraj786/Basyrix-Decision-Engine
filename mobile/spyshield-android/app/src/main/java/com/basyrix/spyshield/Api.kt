package com.basyrix.spyshield

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Talks to spyshield-api through spyshield.basyrix.com. Two ways to be authorised:
 *
 * - A personal account: the Basyrix session cookie from /auth/login (accounts are created on the web).
 * - A business enrollment code (X-SpyShield-Enrollment): the phone reports into its company's
 *   SecOps console without anyone signing in on it.
 *
 * Both live in app-private SharedPreferences, excluded from backup and device transfer
 * (res/xml/data_extraction_rules.xml).
 */
class Api(context: Context, private val baseUrl: String = BuildConfig.BASE_URL) {
    private val prefs = context.getSharedPreferences("spyshield", Context.MODE_PRIVATE)

    class ApiError(val status: Int, message: String) : Exception(message)

    var session: String?
        get() = prefs.getString("session", null)
        set(v) = prefs.edit().putString("session", v).apply()

    var enrollment: String?
        get() = prefs.getString("enrollment", null)
        set(v) = prefs.edit().putString("enrollment", v).apply()

    val signedIn get() = session != null || enrollment != null

    /** The user agreed to the installed-apps disclosure (Google Play's prominent-disclosure rule
     * for app-inventory data). Versioned so a material change to what we collect re-asks. */
    var inventoryConsent: Boolean
        get() = prefs.getBoolean("inventory_consent_v1", false)
        set(v) = prefs.edit().putBoolean("inventory_consent_v1", v).apply()

    fun signOut() = prefs.edit().remove("session").remove("enrollment").apply()

    /** Returns null on success, or an MFA token if the account needs a second factor. */
    fun login(email: String, password: String): String? {
        val (res, cookie) = call("POST", "/auth/login", JSONObject().put("email", email).put("password", password), auth = false)
        if (res.optBoolean("mfa_required")) return res.getString("mfa_token")
        // Workspace accounts must set up MFA on the web sign-in page first; the app doesn't enroll.
        if (res.optBoolean("mfa_enrollment_required")) {
            throw ApiError(403, "Your account needs multi-factor authentication set up first. Sign in at secops.basyrix.com/login to set it up, then try again.")
        }
        session = cookie ?: throw ApiError(500, "Signed in but no session was returned")
        return null
    }

    fun loginMfa(token: String, code: String) {
        val (_, cookie) = call("POST", "/auth/login/mfa", JSONObject().put("mfa_token", token).put("code", code), auth = false)
        session = cookie ?: throw ApiError(500, "Signed in but no session was returned")
    }

    /** Signup happens on the web (spyshield.basyrix.com/#signup): it needs the Cloudflare Turnstile
     * CAPTCHA and an emailed confirmation link, and the server refuses signups that don't come from a
     * Basyrix page. The app signs in once the account exists and its email is confirmed. */
    val signupUrl get() = "$baseUrl/#signup"

    fun me(): JSONObject = call("GET", "/spyshield/me").first

    fun submit(scan: JSONObject): JSONObject = call("POST", "/spyshield/scans", scan).first

    // Family never uses a business enrollment credential. Only the pinned official HTTPS
    // origin is permitted; don't send its session to an override configured for a scanner test.
    internal fun family(): FamilyClient {
        val boundSession = session ?: throw ApiError(401, "Sign in to a personal account")
        return FamilyClient { method, path, body ->
            require(baseUrl == "https://spyshield.basyrix.com") { "Family is not available on this build" }
            if (session != boundSession || enrollment != null) throw ApiError(401, "Sign in to a personal account")
            val response = call(method, "/spyshield/family" + path, body, personalFamily = true, familySession = boundSession).first
            if (session != boundSession || enrollment != null) throw ApiError(401, "Sign in to a personal account")
            response
        }
    }

    private fun call(method: String, path: String, body: JSONObject? = null, auth: Boolean = true, personalFamily: Boolean = false, familySession: String? = null): Pair<JSONObject, String?> {
        if (personalFamily) check(familySession != null && session == familySession && enrollment == null)
        val conn = URL(baseUrl + path).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = method
            conn.connectTimeout = 15_000
            conn.readTimeout = 60_000
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("content-type", "application/json")
            conn.setRequestProperty("user-agent", "SpyShield-Android/${BuildConfig.VERSION_NAME}")
            if (personalFamily) {
                conn.useCaches = false
                conn.setRequestProperty("cache-control", "no-store")
                conn.setRequestProperty("origin", "https://spyshield.basyrix.com")
            }
            if (auth) {
                if (!personalFamily) enrollment?.let { conn.setRequestProperty("x-spyshield-enrollment", it) }
                (if (personalFamily) familySession else session)?.let { conn.setRequestProperty("cookie", "session=$it") }
            }
            if (body != null) {
                conn.doOutput = true
                conn.outputStream.use { it.write(body.toString().toByteArray()) }
            }
            val status = conn.responseCode
            if (personalFamily && (status < 200 || status >= 300)) {
                if (status == 401 && session == familySession) session = null
                throw ApiError(status, "Family request failed")
            }
            val text = (if (status >= 400) conn.errorStream else conn.inputStream)?.bufferedReader()?.readText().orEmpty()
            val json = runCatching { if (text.trimStart().startsWith("[")) JSONObject().put("items", JSONArray(text)) else JSONObject(text) }.getOrDefault(JSONObject())
            if (status >= 400) {
                if (status == 401 && auth && enrollment == null) session = null
                // After repeated wrong passwords the server asks for a Cloudflare security check, which
                // only the web sign-in can show. Signing in there once clears it.
                if (json.optBoolean("captcha_required")) {
                    throw ApiError(status, "Too many wrong passwords. Sign in once at spyshield.basyrix.com/login (it shows a quick security check), then try again here.")
                }
                throw ApiError(status, json.optString("detail", "Request failed ($status)"))
            }
            val cookie = conn.headerFields.entries.filter { it.key.equals("set-cookie", ignoreCase = true) }
                .flatMap { it.value }.firstNotNullOfOrNull { sessionFromSetCookie(it) }
            return json to cookie
        } finally {
            conn.disconnect()
        }
    }

    companion object {
        fun sessionFromSetCookie(header: String): String? =
            header.split(';').firstOrNull()?.trim()?.takeIf { it.startsWith("session=") }?.removePrefix("session=")
                ?.let { java.net.URLDecoder.decode(it, "UTF-8") }?.takeIf { it.isNotEmpty() }
    }
}

/** Snapshot -> the JSON shape spyshield-api's validate.ts accepts. */
object Payload {
    fun build(s: Collector.Snapshot): JSONObject {
        val pkgs = JSONArray()
        for (p in s.packages) {
            pkgs.put(JSONObject().apply {
                put("id", p.id)
                p.label?.let { put("label", it.take(128)) }
                put("installer", p.installer ?: JSONObject.NULL)
                put("system", p.system)
                put("enabled", p.enabled)
                put("launcher", p.launcher)
                put("cert_sha1", JSONArray(p.certSha1))
                put("cert_sha256", JSONArray(p.certSha256))
                p.apkSha256?.let { put("apk_sha256", it) }
                put("permissions", JSONArray(p.permissions))
            })
        }
        val posture = JSONObject().apply {
            s.posture.rooted?.let { put("rooted", it) }
            s.posture.bootloaderUnlocked?.let { put("bootloader_unlocked", it) }
            s.posture.selinux?.let { put("selinux", it) }
            s.posture.adbEnabled?.let { put("adb_enabled", it) }
            s.posture.developerOptions?.let { put("developer_options", it) }
            s.posture.playProtect?.let { put("play_protect", it) }
        }
        return JSONObject()
            .put("platform", "android")
            .put("source", "android_app")
            .put("device", JSONObject()
                .put("model", s.model)
                .put("manufacturer", s.manufacturer)
                .put("os_version", s.osVersion)
                .put("security_patch", s.securityPatch)
                .put("build", s.build.take(64)))
            .put("artifacts", JSONObject()
                .put("packages", pkgs)
                .put("accessibility_services", JSONArray(s.accessibility))
                .put("device_admins", JSONArray(s.admins))
                .put("notification_listeners", JSONArray(s.listeners))
                .put("android_properties", JSONArray(s.propertyNames.take(2000)))
                .put("posture", posture))
    }
}
