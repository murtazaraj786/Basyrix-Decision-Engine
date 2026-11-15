package com.basyrix.spyshield.edr

import org.json.JSONArray
import org.json.JSONObject

/**
 * The parts of the phone agent that need no Android API, so they can be tested on the JVM: what the
 * backend sends, what the phone reports, and which commands this build is willing to perform.
 * The contract is `rust/spyshield-api/src/edr.rs` (`/spyshield/agent/...`); the design and safeguards
 * are `docs/shield-edr.md`.
 */
object EdrCore {
    const val POLL_NORMAL = 900.0
    const val POLL_FAST = 30.0

    /** A command the phone is never sent or told it can do, even if the backend offers it. */
    val NOT_BUILT = setOf("isolate", "release", "wipe")

    /** What this phone can do right now. `isolate` is not built: a local VPN that keeps only the control
     * channel needs its own design review (docs/shield-edr.md, Android row). */
    fun capabilities(deviceAdminActive: Boolean, locationPermitted: Boolean): List<String> = buildList {
        if (locationPermitted) add("locate")
        add("scream")
        if (deviceAdminActive) add("lock")
        add("scan")
    }

    /** Seconds between check-ins: never faster than 30 s, never slower than an hour. */
    fun pollSeconds(requested: Double): Double = requested.coerceIn(POLL_FAST, 3600.0)

    data class Command(val id: String, val kind: String, val issuedBy: String, val message: String?)

    data class Checkin(val pollSeconds: Double, val lost: Boolean, val commands: List<Command>)

    fun parseCheckin(json: JSONObject): Checkin {
        val commands = json.optJSONArray("commands")?.let { items ->
            (0 until items.length()).mapNotNull { index ->
                val c = items.optJSONObject(index) ?: return@mapNotNull null
                val id = c.optString("id").takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                val kind = c.optString("kind").takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                Command(id, kind, c.optString("issued_by", "the device owner"), c.optString("message").takeIf { it.isNotEmpty() })
            }
        }.orEmpty()
        return Checkin(
            pollSeconds = pollSeconds(json.optDouble("poll_seconds", POLL_NORMAL)),
            lost = json.optBoolean("lost", false),
            commands = commands,
        )
    }

    /** The body of `POST /spyshield/agent/checkin`. */
    fun checkinBody(capabilities: List<String>, agentVersion: String, osVersion: String?): JSONObject = JSONObject()
        .put("capabilities", JSONArray(capabilities))
        .put("agent_version", agentVersion)
        .apply { osVersion?.let { put("os_version", it.take(64)) } }

    /** A refusal the phone makes itself, before doing anything, so a stale backend cannot make it act. */
    fun refusal(command: Command, capabilities: List<String>): Outcome? = when {
        command.kind in NOT_BUILT -> Outcome.failed("this phone cannot ${command.kind}")
        command.kind !in capabilities -> Outcome.failed("this phone cannot ${command.kind}")
        else -> null
    }

    /** The result body for `POST /spyshield/agent/commands/:id/result`. */
    data class Outcome(val ok: Boolean, val detail: String? = null, val scan: JSONObject? = null) {
        fun toJson(): JSONObject = JSONObject().put("ok", ok).apply {
            detail?.let { put("detail", it) }
            scan?.let { put("scan", it) }
        }

        companion object {
            fun done(detail: String? = null, scan: JSONObject? = null) = Outcome(true, detail, scan)
            fun failed(detail: String) = Outcome(false, detail)
        }
    }

    /** Owner-facing text, as the owner sees it in the log: who asked, what, and how it went. */
    fun logLine(command: Command, outcome: Outcome, recorded: Boolean): String {
        val result = if (outcome.ok) "done" else "failed: ${outcome.detail ?: "unknown"}"
        val tail = if (recorded) "" else " (result not recorded)"
        return "${command.kind} from ${command.issuedBy}: $result$tail"
    }

    /** The one call the check-in loop makes per command, with the phone-side refusal first. */
    fun handle(
        command: Command,
        capabilities: List<String>,
        perform: (Command) -> Outcome,
        report: (String, JSONObject) -> Boolean,
    ): String {
        val outcome = refusal(command, capabilities) ?: try {
            perform(command)
        } catch (e: Exception) {
            Outcome.failed(e.message ?: e.javaClass.simpleName)
        }
        val recorded = report(command.id, outcome.toJson())
        return logLine(command, outcome, recorded)
    }

    /** Handles a check-in's commands in order. Each one is reported once. */
    fun handleAll(
        checkin: Checkin,
        capabilities: List<String>,
        perform: (Command) -> Outcome,
        report: (String, JSONObject) -> Boolean,
    ): List<String> = checkin.commands.map { handle(it, capabilities, perform, report) }

    /**
     * One pass of the check-in loop: check in, handle every command, and return how long to wait, or
     * null when the phone should stop. A failed check-in is retried in a minute; a lost phone checks in
     * at the fast interval.
     */
    fun runOnce(
        api: AgentApi,
        capabilities: List<String>,
        osVersion: String?,
        agentVersion: String,
        perform: (Command) -> Outcome,
        log: (String) -> Unit,
    ): Double? {
        val checkin = try {
            api.checkin(checkinBody(capabilities, agentVersion, osVersion))
        } catch (e: EdrApi.Refused) {
            // 401 or 404: the backend no longer knows this device (removed by its owner or the account).
            // Retrying forever would only add traffic, so the loop stops and the local copy is cleared.
            if (e.status == 401 || e.status == 404) {
                log("This phone is no longer enrolled: ${e.message}")
                return null
            }
            log("check-in failed, retrying in 60 seconds: ${e.message}")
            return 60.0
        } catch (e: Exception) {
            log("check-in failed, retrying in 60 seconds: ${e.message}")
            return 60.0
        }
        if (checkin.lost) log("This phone is marked lost by its owner.")
        handleAll(checkin, capabilities, perform) { id, body -> api.result(id, body) }.forEach(log)
        return if (checkin.lost) POLL_FAST else checkin.pollSeconds
    }

    /** Shown to the person before enrolment, and kept on the device, naming what the organisation can do. */
    const val NOTICE_BEFORE =
        "Your organisation can manage this phone with Basyrix Shield. While the agent runs, a notification is " +
            "always visible and every command sent to this phone is listed in it. Your organisation can ask for this " +
            "phone's location only while it is marked lost, sound an alarm, lock the screen with a message, and scan " +
            "the list of installed apps for known spyware. It cannot read your messages, photos, contacts or calls."
}
