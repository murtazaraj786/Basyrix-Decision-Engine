package com.basyrix.spyshield

import org.json.JSONObject

/** Real personal Family safety API. There is deliberately no location provider, start-sharing,
 * map retrieval, or coordinate serialization in this release. The server owns membership. */
internal class FamilyClient(private val transport: (String, String, JSONObject?) -> JSONObject) {
    data class Member(val memberId: String, val name: String, val me: Boolean, val sharing: Boolean)
    data class Circle(val id: String, val name: String, val owner: Boolean, val members: List<Member>)
    data class Visibility(val circleName: String, val sharing: Boolean, val names: List<String>, val until: String?)
    data class Event(val id: String, val kind: String, val who: String, val detail: String?, val at: String, val acknowledged: Boolean)
    data class Snapshot(val circles: List<Circle>, val visibility: List<Visibility>)

    // An older API might silently attach a previous GPS fix to SOS. Don't send ANY requests
    // carrying family data until the server supports the explicit safety-only contract.
    private fun safetyContract() {
        val capability = transport("GET", "/location-capability", null)
        check(capability.optInt("safetyVersion") == 1) { "Family safety update is not available yet." }
    }

    private fun call(method: String, route: String, body: JSONObject? = null): JSONObject {
        safetyContract()
        return transport(method, route, body)
    }

    private fun scoped(id: String): String {
        require(Regex("[A-Za-z0-9_-]{1,128}").matches(id)) { "Invalid circle" }
        return "/circles/$id"
    }

    private fun text(value: String, max: Int = 40): String {
        val trimmed = value.trim()
        require(trimmed.isNotEmpty() && trimmed.length <= max && trimmed.none(Char::isISOControl)) { "Please enter 1–$max characters." }
        return trimmed
    }

    private fun JSONObject.objects(name: String): List<JSONObject> {
        val a = getJSONArray(name)
        return List(a.length()) { a.getJSONObject(it) }
    }

    fun snapshot(): Snapshot {
        val circles = call("GET", "/circles?view=safety").objects("circles").map { c ->
            val id = c.getString("id")
            scoped(id)
            Circle(id, c.getString("name"), c.getString("my_role") == "guardian",
                c.objects("members").map { Member(it.getString("member_id"), it.getString("display_name"), it.optBoolean("is_me"), it.optBoolean("sharing")) })
        }
        val visibility = call("GET", "/me/visibility").objects("circles").map {
            val a = it.getJSONArray("can_see_my_location")
            Visibility(it.getString("circle_name"), it.optBoolean("sharing"),
                List(a.length()) { i -> a.getString(i) }, if (it.isNull("sharing_until")) null else it.getString("sharing_until"))
        }
        return Snapshot(circles, visibility)
    }

    fun create(name: String, displayName: String, adultSelfConsent: Boolean) {
        require(adultSelfConsent) { "Only an adult creating a circle for themselves may continue." }
        call("POST", "/circles", JSONObject().put("name", text(name)).put("display_name", text(displayName)))
    }

    fun join(code: String, displayName: String, adultSelfConsent: Boolean) {
        require(adultSelfConsent) { "Joining needs your own consent." }
        val normalized = code.trim().uppercase(java.util.Locale.ROOT)
        require(Regex("[A-Z0-9]{8}").matches(normalized)) { "Enter the eight-character invitation code." }
        call("POST", "/invites/accept", JSONObject().put("code", normalized)
            .put("display_name", text(displayName)).put("consent", true))
    }

    fun invite(circle: String): String = call("POST", scoped(circle) + "/invites").getString("code")

    fun pause(circle: String) {
        check(!call("POST", scoped(circle) + "/me/sharing", JSONObject().put("enabled", false)).getBoolean("sharing"))
    }

    fun stopEverywhere() {
        check(call("DELETE", "/me/location").optBoolean("erased")) { "Location erase was not confirmed." }
    }

    fun checkIn(circle: String) {
        call("POST", scoped(circle) + "/checkin", JSONObject().put("note", "I am okay"))
    }

    fun sos(circle: String) {
        // Explicitly no coordinates, and no implicit last-known fix even if legacy sharing is on.
        val result = call("POST", scoped(circle) + "/sos", JSONObject().put("include_location", false).put("note", "I need help"))
        check(result.has("shared_position") && !result.getBoolean("shared_position")) { "Unexpected SOS response; check the web account." }
    }

    fun events(circle: String): List<Event> =
        call("GET", scoped(circle) + "/events?view=safety&limit=30").objects("events").map {
            Event(it.getString("id"), it.getString("kind"), it.getString("who"),
                if (it.isNull("detail")) null else it.getString("detail"), it.getString("created_at"), it.optBoolean("acknowledged"))
        }

    fun acknowledge(circle: String, event: String) {
        require(Regex("[A-Za-z0-9_-]{1,128}").matches(event))
        check(call("POST", scoped(circle) + "/events/$event/ack").optBoolean("acknowledged"))
    }

    fun leave(circle: String) {
        check(call("DELETE", scoped(circle) + "/me").optBoolean("left"))
    }
}
