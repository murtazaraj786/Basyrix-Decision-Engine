package com.basyrix.spyshield.edr

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** What the check-in loop needs from the backend. */
interface AgentApi {
    fun checkin(body: JSONObject): EdrCore.Checkin
    /** Returns whether the backend recorded the result. */
    fun result(commandId: String, body: JSONObject): Boolean
    fun location(lat: Double, lon: Double, accuracy: Double?): Boolean
    fun uninstall()
}

/**
 * HTTPS to `/spyshield/agent/...`, authenticated by the device token alone (`x-shield-device`).
 * The same cleartext-off, system-CAs-only rule as the rest of the app applies (network_security_config.xml).
 */
class EdrApi(private val baseUrl: String, private val token: String, private val userAgent: String) : AgentApi {

    class Refused(val status: Int, message: String) : Exception(message)

    private fun post(path: String, body: JSONObject): Pair<Int, JSONObject> {
        val conn = URL(baseUrl.trimEnd('/') + "/spyshield/agent/" + path).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = "POST"
            conn.connectTimeout = 15_000
            conn.readTimeout = 60_000
            conn.instanceFollowRedirects = false
            conn.setRequestProperty("content-type", "application/json")
            conn.setRequestProperty("user-agent", userAgent)
            conn.setRequestProperty("x-shield-device", token)
            conn.doOutput = true
            conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            val status = conn.responseCode
            val text = (if (status >= 400) conn.errorStream else conn.inputStream)?.bufferedReader()?.readText().orEmpty()
            val json = runCatching { JSONObject(text) }.getOrDefault(JSONObject())
            return status to json
        } finally {
            conn.disconnect()
        }
    }

    private fun refusal(status: Int, json: JSONObject): Refused =
        Refused(status, json.optString("detail").ifEmpty { "Basyrix Shield answered $status" })

    override fun checkin(body: JSONObject): EdrCore.Checkin {
        val (status, json) = post("checkin", body)
        if (status != 200) throw refusal(status, json)
        return EdrCore.parseCheckin(json)
    }

    override fun result(commandId: String, body: JSONObject): Boolean {
        val (status, _) = post("commands/$commandId/result", body)
        return status == 200
    }

    override fun location(lat: Double, lon: Double, accuracy: Double?): Boolean {
        val body = JSONObject().put("lat", lat).put("lon", lon).put("source", "gps")
        accuracy?.let { body.put("accuracy", it) }
        val (status, _) = post("location", body)
        return status == 200
    }

    companion object {
        /**
         * Company enrolment with the organisation's code. The person has read the notice and tapped to accept it
         * on this phone; `notice_accepted` records that. Returns `(device id, token, organisation, notice)`.
         */
        fun enrol(baseUrl: String, code: String, name: String, userAgent: String): Quad {
            val conn = URL(baseUrl.trimEnd('/') + "/spyshield/agent/enroll").openConnection() as HttpURLConnection
            try {
                conn.requestMethod = "POST"
                conn.connectTimeout = 15_000
                conn.readTimeout = 60_000
                conn.instanceFollowRedirects = false
                conn.setRequestProperty("content-type", "application/json")
                conn.setRequestProperty("user-agent", userAgent)
                conn.setRequestProperty("x-spyshield-enrollment", code)
                conn.doOutput = true
                val body = JSONObject().put("name", name).put("platform", "android").put("notice_accepted", true)
                conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
                val status = conn.responseCode
                val text = (if (status >= 400) conn.errorStream else conn.inputStream)?.bufferedReader()?.readText().orEmpty()
                val json = runCatching { JSONObject(text) }.getOrDefault(JSONObject())
                if (status != 201) throw Refused(status, json.optString("detail").ifEmpty { "Basyrix Shield answered $status" })
                return Quad(
                    json.optString("id"),
                    json.optString("token"),
                    json.optString("organisation"),
                    json.optString("notice"),
                )
            } finally {
                conn.disconnect()
            }
        }
    }

    data class Quad(val deviceId: String, val token: String, val organisation: String, val notice: String)

    /** The phone removes itself. Throws if the backend cannot be reached, so the local copy is kept for a retry. */
    override fun uninstall() {
        val (status, json) = post("uninstall", JSONObject())
        if (status != 200) throw refusal(status, json)
    }
}
