package com.basyrix.spyshield

import org.junit.Assert.*
import org.junit.Test
import java.io.File

class OwnLocationSessionTest {
    private val t = 100_000_000_000L
    private fun fix(at: Long = t+1, mock: Boolean = false) = OwnLocationSession.Fix(-20.30,57.55,12f,at,mock)

    @Test fun explicitPermissionVisibilityAndProviderRequired() {
        val s=OwnLocationSession()
        assertFalse(s.accept(fix(),t+1))
        assertFalse(s.start(t,false,true,true))
        assertFalse(s.start(t,true,false,true))
        assertFalse(s.start(t,true,true,false))
        assertTrue(s.start(t,true,true,true))
        assertFalse(s.accept(fix(t-1),t+1))
        assertFalse(s.accept(fix(t+2),t+1))
        assertFalse(s.accept(fix(mock=true),t+1))
        assertFalse(s.accept(fix().copy(lat=Double.NaN),t+1))
        assertFalse(s.accept(fix().copy(lon=181.0),t+1))
        assertFalse(s.accept(fix().copy(accuracyM=Float.NaN),t+1))
        assertTrue(s.accept(fix(),t+1))
        assertEquals(fix(),s.fix)
        assertFalse(s.accept(fix(),t+2))
        s.stop()
        assertNull(s.fix)
        assertFalse(s.accept(fix(t+3),t+3))
    }

    @Test fun freshnessAndLifecycleAreFailClosed() {
        val s=OwnLocationSession()
        assertTrue(s.start(t,true,true,true))
        assertTrue(s.accept(fix(),t+1))
        assertTrue(s.tick(t+OwnLocationSession.FRESH_NS+2,true,true,true));assertNull(s.fix)
        assertFalse(s.tick(t+OwnLocationSession.WAIT_NS+2,true,true,true))
        for (flags in listOf(Triple(false,true,true),Triple(true,false,true),Triple(true,true,false))) {
            assertTrue(s.start(t,true,true,true));assertTrue(s.accept(fix(),t+1))
            assertFalse(s.tick(t+2,flags.first,flags.second,flags.third));assertNull(s.fix)
        }
        assertTrue(s.start(t,true,true,true))
        assertFalse(s.tick(t+OwnLocationSession.WAIT_NS,true,true,true))
        assertNull(s.fix)
        assertTrue(s.start(t,true,true,true))
        val recent=t+OwnLocationSession.DURATION_NS-1
        assertTrue(s.accept(fix(recent),recent))
        assertFalse(s.tick(t+OwnLocationSession.DURATION_NS,true,true,true))
        assertNull(s.fix)
    }

    @Test fun bundledCountryPackAndProjectionUseSyntheticPosition() {
        // General public map centroid, never the user's location.
        val candidates=listOf(File("src/main/assets/maps/mauritius/roads.brm.gz"),File("app/src/main/assets/maps/mauritius/roads.brm.gz"))
        val file=candidates.first { it.isFile }
        val pack=file.inputStream().use { OfflineRoadPack.parse(it,"fixture") }
        assertEquals(42292,pack.roads.size)
        assertTrue(pack.near(-20.30,57.55,2500.0).isNotEmpty())
        assertTrue(pack.near(0.0,0.0,2500.0).isEmpty())
        val (east,north)=OwnLocationProjection.offset(-20.299,57.551,-20.30,57.55)
        assertTrue(east in 90.0..120.0 && north in 100.0..120.0)
        assertTrue(OwnLocationProjection.offset(0.0,-179.999,0.0,179.999).first in 200.0..250.0)
    }

    @Test fun ownLocationEntryPointHasNoLocationTransportOrBackgroundPermission() {
        val manifest = listOf(File("src/main/AndroidManifest.xml"),File("app/src/main/AndroidManifest.xml")).first { it.isFile }
        val xml = manifest.readText()
        assertTrue(xml.contains("android.permission.ACCESS_FINE_LOCATION"))
        assertTrue(xml.contains("android.permission.ACCESS_COARSE_LOCATION"))
        assertFalse(xml.contains("ACCESS_BACKGROUND_LOCATION"))
        assertFalse(xml.contains("FOREGROUND_SERVICE_LOCATION"))
        assertTrue(xml.contains("android:name=\".OwnLocationActivity\" android:exported=\"false\""))
        val root=manifest.parentFile
        val screen=File(root,"java/com/basyrix/spyshield/OwnLocationActivity.kt").readText()
        assertTrue(screen.contains("LocationManager.GPS_PROVIDER"))
        assertTrue(screen.contains("removeUpdates"))
        assertTrue(screen.contains("onPause()"))
        assertTrue(screen.contains("onWindowFocusChanged"))
        for (forbidden in listOf("getLastKnownLocation", "LocationManager.NETWORK_PROVIDER", "HttpURLConnection",
            "SharedPreferences", "Log.", "Api(", "submit(", "onLocationChanged(location: Location) {\n                if (listener !== this) return\n                Api")) {
            assertFalse(forbidden,screen.contains(forbidden))
        }
    }
}
