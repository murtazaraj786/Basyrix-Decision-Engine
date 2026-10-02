package com.basyrix.spyshield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test

class PayloadTest {
    private val snapshot = Collector.Snapshot(
        model = "Pixel 7", manufacturer = "Google", osVersion = "14", securityPatch = "2024-05-05", build = "google/panther",
        packages = listOf(
            Collector.Pkg("com.apspy.app", "System Service", null, system = false, enabled = true, launcher = false,
                certSha1 = listOf("31a6ececd97cf39bc4126b8745cd94a7c30bf81c"), certSha256 = emptyList(), apkSha256 = "ab".repeat(32),
                permissions = listOf("android.permission.READ_SMS"), firstInstall = 0),
        ),
        accessibility = listOf("com.apspy.app/.A11y"), admins = emptyList(), listeners = emptyList(),
        propertyNames = listOf("sys.brand.note"),
        posture = Collector.Posture(rooted = false, bootloaderUnlocked = null, selinux = "Enforcing", adbEnabled = true, developerOptions = true, playProtect = null),
    )

    @Test fun buildsTheShapeTheApiValidates() {
        val p = Payload.build(snapshot)
        assertEquals("android", p.getString("platform"))
        assertEquals("android_app", p.getString("source"))
        assertEquals("2024-05-05", p.getJSONObject("device").getString("security_patch"))
        val pkg = p.getJSONObject("artifacts").getJSONArray("packages").getJSONObject(0)
        assertEquals("com.apspy.app", pkg.getString("id"))
        assertEquals(true, pkg.isNull("installer"))
        assertFalse(pkg.getBoolean("launcher"))
        assertEquals("31a6ececd97cf39bc4126b8745cd94a7c30bf81c", pkg.getJSONArray("cert_sha1").getString(0))
        val posture = p.getJSONObject("artifacts").getJSONObject("posture")
        assertEquals(true, posture.getBoolean("adb_enabled"))
        assertFalse(posture.has("bootloader_unlocked")) // unknown stays absent, not false
    }

    @Test fun parsesGetprop() {
        val props = Hashing.parseGetprop("[ro.boot.verifiedbootstate]: [orange]\n[sys.brand.note]: [1]\ngarbage\n")
        assertEquals("orange", props["ro.boot.verifiedbootstate"])
        assertEquals(2, props.size)
    }

    @Test fun readsTheSessionCookie() {
        assertEquals("abc.def", Api.sessionFromSetCookie("session=abc.def; Domain=basyrix.com; Path=/; Secure; HttpOnly"))
        assertNull(Api.sessionFromSetCookie("other=1; Path=/"))
        assertNull(Api.sessionFromSetCookie("session=; Max-Age=0"))
    }
}
