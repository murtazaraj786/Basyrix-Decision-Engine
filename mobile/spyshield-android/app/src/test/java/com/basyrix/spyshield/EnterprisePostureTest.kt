package com.basyrix.spyshield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

class EnterprisePostureTest {
    private val today = LocalDate.of(2026, 12, 24)
    @Test fun patchAgeUsesBoundedClockAndNeverCallsBadDatesSecure() {
        assertEquals(EnterprisePosture.PatchAge.RECENT, EnterprisePosture.patchAge(today.minusDays(90).toString(), today))
        assertEquals(EnterprisePosture.PatchAge.OLD, EnterprisePosture.patchAge(today.minusDays(91).toString(), today))
        for (bad in listOf(null, "", "2026-13-01", today.plusDays(1).toString())) {
            assertEquals(EnterprisePosture.PatchAge.UNKNOWN, EnterprisePosture.patchAge(bad, today))
        }
    }

    @Test fun unverifiedContextIsNeverCorporateAttestation() {
        assertEquals(EnterprisePosture.Scope.UNVERIFIED, EnterprisePosture.scope(null, null, true))
        assertEquals(EnterprisePosture.Scope.UNVERIFIED, EnterprisePosture.scope(true, true, true))
        assertEquals(EnterprisePosture.Scope.MANAGED_PROFILE, EnterprisePosture.scope(false, false, true))
        assertEquals(EnterprisePosture.Scope.APP_DEVICE_OWNER, EnterprisePosture.scope(true, false, false))
    }

    @Test fun postureIsCautiousAndUnknownsStayUnknown() {
        val unknown = EnterprisePosture.assess(EnterprisePosture.Snapshot(null, EnterprisePosture.PatchAge.UNKNOWN, null, null, EnterprisePosture.Scope.UNVERIFIED))
        assertTrue(unknown.all { it.state == EnterprisePosture.State.UNKNOWN })
        val weak = EnterprisePosture.assess(EnterprisePosture.Snapshot(35, EnterprisePosture.PatchAge.OLD, false, true, EnterprisePosture.Scope.MANAGED_PROFILE))
        assertEquals(3, weak.count { it.state == EnterprisePosture.State.REVIEW })
        assertEquals(EnterprisePosture.State.UNKNOWN, weak.last().state)
    }
}
