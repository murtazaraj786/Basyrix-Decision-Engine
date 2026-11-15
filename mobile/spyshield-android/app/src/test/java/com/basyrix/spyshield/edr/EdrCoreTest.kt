package com.basyrix.spyshield.edr

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EdrCoreTest {

    /** Records what the backend was sent, and answers from a script. */
    private class FakeApi(
        private val checkin: () -> EdrCore.Checkin = { EdrCore.Checkin(900.0, false, emptyList()) },
        private val recordResults: Boolean = true,
    ) : AgentApi {
        val results = mutableListOf<Pair<String, JSONObject>>()
        override fun checkin(body: JSONObject): EdrCore.Checkin = checkin()
        override fun result(commandId: String, body: JSONObject): Boolean {
            results += commandId to body
            return recordResults
        }
        override fun location(lat: Double, lon: Double, accuracy: Double?) = true
        override fun uninstall() {}
    }

    private fun command(id: String, kind: String, by: String = "the device owner", message: String? = null) =
        EdrCore.Command(id, kind, by, message)

    @Test
    fun capabilitiesNeverAdvertiseWhatIsNotBuilt() {
        val all = EdrCore.capabilities(deviceAdminActive = true, locationPermitted = true)
        assertEquals(listOf("locate", "scream", "lock", "scan"), all)
        assertFalse(all.any { it in EdrCore.NOT_BUILT })
        assertEquals(listOf("scream", "scan"), EdrCore.capabilities(deviceAdminActive = false, locationPermitted = false))
    }

    @Test
    fun checkinParsesCommandsInOrderAndSkipsMalformedOnes() {
        val json = JSONObject(
            """{"poll_seconds":30,"lost":true,"commands":[
                {"id":"a","kind":"locate","issued_by":"Ben (family)"},
                {"id":"","kind":"scream"},
                {"id":"c","kind":"lock","message":"Call 07700 900123"},
                {"kind":"scan"}
            ]}"""
        )
        val checkin = EdrCore.parseCheckin(json)
        assertTrue(checkin.lost)
        assertEquals(30.0, checkin.pollSeconds, 0.0)
        assertEquals(listOf("a", "c"), checkin.commands.map { it.id })
        assertEquals("Ben (family)", checkin.commands[0].issuedBy)
        assertEquals("Call 07700 900123", checkin.commands[1].message)
    }

    @Test
    fun pollingIsClampedAndDefaultsToNormal() {
        assertEquals(30.0, EdrCore.pollSeconds(1.0), 0.0)
        assertEquals(3600.0, EdrCore.pollSeconds(99_999.0), 0.0)
        assertEquals(900.0, EdrCore.parseCheckin(JSONObject()).pollSeconds, 0.0)
        assertFalse(EdrCore.parseCheckin(JSONObject()).lost)
    }

    @Test
    fun aCommandThisPhoneCannotDoIsRefusedWithoutPerforming() {
        var performed = 0
        val reported = mutableListOf<JSONObject>()
        val line = EdrCore.handle(
            command("x", "isolate"),
            capabilities = listOf("scream"),
            perform = { performed++; EdrCore.Outcome.done() },
            report = { _, body -> reported += body; true },
        )
        assertEquals(0, performed)
        assertEquals(false, reported.single().getBoolean("ok"))
        assertEquals("this phone cannot isolate", reported.single().getString("detail"))
        assertTrue(line.contains("failed: this phone cannot isolate"))
    }

    @Test
    fun aLockWithoutDeviceAdminIsRefused() {
        val refused = EdrCore.refusal(command("y", "lock"), capabilities = listOf("scream", "scan"))
        assertEquals("this phone cannot lock", refused?.detail)
    }

    @Test
    fun performedCommandsAreReportedOnceAndInOrder() {
        val api = FakeApi()
        val checkin = EdrCore.Checkin(900.0, false, listOf(command("1", "scream"), command("2", "scan")))
        val lines = EdrCore.handleAll(
            checkin,
            capabilities = listOf("scream", "scan"),
            perform = { c ->
                if (c.kind == "scan") EdrCore.Outcome.done("12 processes", org.json.JSONObject().put("artifacts", JSONObject()))
                else EdrCore.Outcome.done("alarm started")
            },
            report = { id, body -> api.result(id, body) },
        )
        assertEquals(listOf("1", "2"), api.results.map { it.first })
        assertEquals(true, api.results[1].second.getBoolean("ok"))
        assertTrue(api.results[1].second.has("scan"))
        assertEquals(2, lines.size)
        assertTrue(lines[0].startsWith("scream from the device owner: done"))
    }

    @Test
    fun aPerformFailureBecomesAFailedResultNotACrash() {
        val api = FakeApi()
        val lines = EdrCore.handleAll(
            EdrCore.Checkin(900.0, false, listOf(command("3", "locate"))),
            capabilities = listOf("locate"),
            perform = { throw IllegalStateException("no fix in 60 seconds") },
            report = { id, body -> api.result(id, body) },
        )
        assertEquals("no fix in 60 seconds", api.results.single().second.getString("detail"))
        assertTrue(lines.single().contains("failed: no fix in 60 seconds"))
    }

    @Test
    fun aResultThatCannotBeRecordedIsSaidSo() {
        val api = FakeApi(recordResults = false)
        val line = EdrCore.handle(command("4", "scream"), listOf("scream"), { EdrCore.Outcome.done() }) { id, body -> api.result(id, body) }
        assertTrue(line.endsWith("(result not recorded)"))
    }

    @Test
    fun runOnceReturnsTheBackendsPollAndFastPollsWhileLost() {
        val logged = mutableListOf<String>()
        val normal = EdrCore.runOnce(
            FakeApi(checkin = { EdrCore.Checkin(3600.0, false, emptyList()) }), listOf("scan"), "14", "1.0", { EdrCore.Outcome.done() }, logged::add,
        )
        assertEquals(3600.0, normal!!, 0.0)
        val lost = EdrCore.runOnce(
            FakeApi(checkin = { EdrCore.Checkin(900.0, true, emptyList()) }), listOf("scan"), "14", "1.0", { EdrCore.Outcome.done() }, logged::add,
        )
        assertEquals(EdrCore.POLL_FAST, lost!!, 0.0)
        assertTrue(logged.contains("This phone is marked lost by its owner."))
    }

    @Test
    fun runOnceWaitsAMinuteAfterAFailedCheckinAndSaysWhy() {
        val api = object : AgentApi {
            override fun checkin(body: JSONObject): EdrCore.Checkin = throw EdrApi.Refused(500, "server unavailable")
            override fun result(commandId: String, body: JSONObject) = true
            override fun location(lat: Double, lon: Double, accuracy: Double?) = true
            override fun uninstall() {}
        }
        val logged = mutableListOf<String>()
        val wait = EdrCore.runOnce(api, listOf("scan"), null, "1.0", { EdrCore.Outcome.done() }, logged::add)
        assertEquals(60.0, wait!!, 0.0)
        assertEquals("check-in failed, retrying in 60 seconds: server unavailable", logged.single())
    }

    @Test
    fun aRemovedPhoneStopsInsteadOfPollingForever() {
        val api = object : AgentApi {
            override fun checkin(body: JSONObject): EdrCore.Checkin = throw EdrApi.Refused(401, "unknown or removed device")
            override fun result(commandId: String, body: JSONObject) = true
            override fun location(lat: Double, lon: Double, accuracy: Double?) = true
            override fun uninstall() {}
        }
        val logged = mutableListOf<String>()
        assertNull(EdrCore.runOnce(api, listOf("scan"), null, "1.0", { EdrCore.Outcome.done() }, logged::add))
        assertEquals("This phone is no longer enrolled: unknown or removed device", logged.single())
    }

    @Test
    fun checkinBodyCarriesCapabilitiesAndOmitsAnUnknownOsVersion() {
        val body = EdrCore.checkinBody(listOf("scream"), "1.0", osVersion = null)
        assertEquals("scream", body.getJSONArray("capabilities").getString(0))
        assertNull(body.opt("os_version"))
        assertEquals("14", EdrCore.checkinBody(emptyList(), "1.0", "14").getString("os_version"))
    }
}
