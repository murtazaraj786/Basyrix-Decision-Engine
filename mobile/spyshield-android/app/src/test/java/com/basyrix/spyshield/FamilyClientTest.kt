package com.basyrix.spyshield

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class FamilyClientTest {
    data class Call(val method: String, val path: String, val body: JSONObject?)
    private class Fixture(var version: Int = 1) {
        val calls = mutableListOf<Call>()
        var reviewEpoch = 1
        var reviewEnabled = false
        var capabilityEnabled = false
        var extraReviewField = false
        var staleResponse = false
        var reviewUnavailable = false
        private fun recipients() = JSONArray()
            .put(JSONObject().put("member_id", "fixture-river").put("display_name", "River"))
            .put(JSONObject().put("member_id", "fixture-sky").put("display_name", "Sky"))
        val client = FamilyClient { method, path, body ->
            calls.add(Call(method, path, body))
            when {
                path.endsWith("/consent-review") -> {
                    if (reviewUnavailable) error("404 fixture")
                    val result = JSONObject().put("membership_epoch", if (method == "POST" && staleResponse) reviewEpoch + 1 else reviewEpoch)
                        .put("enabled", reviewEnabled).put("requires_verified_consent", true)
                    if (method == "GET") result.put("candidates", recipients())
                    else {
                        val selected = body!!.getJSONArray("audience")
                        val all = recipients()
                        val reviewed = JSONArray()
                        for (i in 0 until all.length()) {
                            val person = all.getJSONObject(i)
                            if ((0 until selected.length()).any { selected.getString(it) == person.getString("member_id") }) reviewed.put(person)
                        }
                        result.put("reviewed", reviewed)
                    }
                    if (extraReviewField) result.put("unexpected", true)
                    result
                }
                path == "/location-capability" -> JSONObject().put("enabled", capabilityEnabled).put("safetyVersion", version)
                path == "/circles?view=safety" -> JSONObject().put("circles", JSONArray().put(JSONObject()
                    .put("id", "fixture-circle").put("name", "Example Circle").put("my_role", "guardian")
                    .put("members", JSONArray().put(JSONObject().put("display_name", "Example adult").put("is_me", true).put("sharing", false)))))
                path == "/me/visibility" -> JSONObject().put("circles", JSONArray())
                path.endsWith("/events?view=safety&limit=30") -> JSONObject().put("events", JSONArray().put(JSONObject()
                    .put("id", "example-event").put("kind", "sos").put("who", "Example adult")
                    .put("created_at", "2026-01-01T00:00:00Z").put("detail", "Need help").put("acknowledged", false)
                    .put("lat", 0).put("lon", 0))) // Decoder discards even mistakenly returned fixture coordinates.
                path.endsWith("/sos") -> JSONObject().put("shared_position", false)
                path.endsWith("/me/sharing") -> JSONObject().put("sharing", false)
                path == "/me/location" -> JSONObject().put("erased", true)
                path.endsWith("/invites") -> JSONObject().put("code", "EXAMPLE2")
                path.endsWith("/ack") -> JSONObject().put("acknowledged", true)
                method == "DELETE" && path.endsWith("/me") -> JSONObject().put("left", true)
                else -> JSONObject()
            }
        }
    }

    @Test fun realSafetyRoutesUseOnlyExplicitAdultConsentAndNoGps() {
        val f = Fixture()
        assertTrue(f.client.snapshot().circles.single().owner)
        f.client.create("Example", "Example adult", true)
        f.client.join("example2", "Example adult", true)
        assertEquals("EXAMPLE2", f.client.invite("fixture-circle"))
        f.client.checkIn("fixture-circle")
        f.client.sos("fixture-circle")
        f.client.pause("fixture-circle")
        f.client.stopEverywhere()
        assertEquals("sos", f.client.events("fixture-circle").single().kind)
        f.client.acknowledge("fixture-circle", "example-event")
        f.client.leave("fixture-circle")
        assertTrue(f.calls.first { it.path == "/invites/accept" }.body!!.getBoolean("consent"))
        val sos = f.calls.single { it.path.endsWith("/sos") }.body!!
        assertEquals(false, sos.getBoolean("include_location"))
        assertFalse(sos.has("lat"))
        assertFalse(sos.has("lon"))
        assertEquals(false, f.calls.single { it.path.endsWith("/me/sharing") }.body!!.getBoolean("enabled"))
        assertTrue(f.calls.none { it.path == "/location" || it.path.endsWith("/map") || it.path.contains("/pilot/") })
        assertTrue(f.calls.filter { it.path != "/location-capability" }.all { !(it.body?.has("lat") ?: false) && !(it.body?.has("lon") ?: false) })
    }

    @Test fun oldServerAndUnconsentedOrMalformedRequestsFailClosed() {
        val f = Fixture(version = 0)
        assertThrows(IllegalStateException::class.java) { f.client.snapshot() }
        assertThrows(IllegalStateException::class.java) { f.client.sos("fixture-circle") }
        assertTrue(f.calls.all { it.path == "/location-capability" })
        f.calls.clear()
        assertThrows(IllegalArgumentException::class.java) { f.client.join("EXAMPLE2", "Adult", false) }
        assertThrows(IllegalArgumentException::class.java) { f.client.create("Example", "Adult", false) }
        assertThrows(IllegalArgumentException::class.java) { f.client.events("../other") }
        assertThrows(IllegalArgumentException::class.java) { f.client.acknowledge("fixture-circle", "../other") }
        assertTrue(f.calls.isEmpty())
    }

    @Test fun namedRecipientReviewIsOptInAndCannotCreateSharing() {
        val f = Fixture()
        val review = f.client.recipientReview("fixture-circle")
        assertEquals(listOf("River", "Sky"), review.candidates.map { it.name })
        assertThrows(IllegalArgumentException::class.java) {
            f.client.confirmRecipientReview("fixture-circle", review, emptyList(), true)
        }
        assertThrows(IllegalArgumentException::class.java) {
            f.client.confirmRecipientReview("fixture-circle", review, listOf(review.candidates[0]), false)
        }
        f.client.confirmRecipientReview("fixture-circle", review, listOf(review.candidates[0]), true)
        val post = f.calls.single { it.method == "POST" }
        assertEquals("/circles/fixture-circle/consent-review", post.path)
        assertEquals(setOf("membership_epoch", "audience", "adult_self_attested"), post.body!!.keys().asSequence().toSet())
        assertEquals("fixture-river", post.body.getJSONArray("audience").getString(0))
        assertEquals(1, post.body.getJSONArray("audience").length())
        assertTrue(f.calls.all { it.path == "/location-capability" || it.path.endsWith("/consent-review") })
    }

    @Test fun changedMembershipAndUnexpectedReviewResponsesFailClosed() {
        val f = Fixture()
        val review = f.client.recipientReview("fixture-circle")
        f.reviewEpoch++
        assertThrows(IllegalStateException::class.java) {
            f.client.confirmRecipientReview("fixture-circle", review, listOf(review.candidates[0]), true)
        }
        assertFalse(f.calls.any { it.method == "POST" })
        f.reviewEpoch--
        f.staleResponse = true
        assertThrows(IllegalStateException::class.java) {
            f.client.confirmRecipientReview("fixture-circle", review, listOf(review.candidates[0]), true)
        }
        f.reviewEnabled = true
        assertThrows(IllegalStateException::class.java) { f.client.recipientReview("fixture-circle") }
        f.reviewEnabled = false
        f.extraReviewField = true
        assertThrows(IllegalStateException::class.java) { f.client.recipientReview("fixture-circle") }
    }

    @Test fun unavailableReviewAndOldSafetyVersionMakeNoSharingCalls() {
        val old = Fixture(version = 0)
        assertThrows(IllegalStateException::class.java) { old.client.recipientReview("fixture-circle") }
        assertTrue(old.calls.all { it.path == "/location-capability" })
        val active = Fixture()
        active.capabilityEnabled = true
        assertThrows(IllegalStateException::class.java) { active.client.recipientReview("fixture-circle") }
        assertTrue(active.calls.all { it.path == "/location-capability" })
        val missing = Fixture()
        missing.reviewUnavailable = true
        assertThrows(IllegalStateException::class.java) { missing.client.recipientReview("fixture-circle") }
        assertTrue(missing.calls.all { it.method == "GET" &&
            (it.path == "/location-capability" || it.path.endsWith("/consent-review")) })
    }
}
