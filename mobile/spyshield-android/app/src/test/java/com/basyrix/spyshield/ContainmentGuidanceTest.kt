package com.basyrix.spyshield

import org.junit.Assert.*
import org.junit.Test

class ContainmentGuidanceTest {
    @Test fun onlyStrongKnownIndicatorsTriggerGuidance() {
        assertTrue(ContainmentGuidance.strongKnownIndicator("ioc", "critical", "high"))
        assertTrue(ContainmentGuidance.strongKnownIndicator("ioc", "high", "high"))
        assertFalse(ContainmentGuidance.strongKnownIndicator("ioc", "medium", "high"))
        assertFalse(ContainmentGuidance.strongKnownIndicator("ioc", "high", "medium"))
        assertFalse(ContainmentGuidance.strongKnownIndicator("heuristic", "high", "high"))
        assertFalse(ContainmentGuidance.strongKnownIndicator("hygiene", "low", "low"))
        assertFalse(ContainmentGuidance.strongKnownIndicator("ioc", "high", "high", "monitoring"))
        assertFalse(ContainmentGuidance.strongKnownIndicator("", "", ""))
    }
}
