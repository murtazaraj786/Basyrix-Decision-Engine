package com.basyrix.spyshield

import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.MessageDigest

class LocalFileScanTest {
    private val fixture = "Shield scanner benign positive fixture\n".toByteArray()
    private val digest = MessageDigest.getInstance("SHA-256").digest(fixture)
        .joinToString("") { "%02x".format(it.toInt() and 0xff) }
    private val signatures = LocalFileScan.catalog(sequenceOf("# test only", "$digest synthetic_fixture"))

    @Test fun completeFilesHaveBoundedExactVerdicts() {
        assertEquals(LocalFileScan.Verdict.Match("synthetic_fixture"),
            LocalFileScan.scan(ByteArrayInputStream(fixture), signatures, fixture.size.toLong()))
        assertEquals(LocalFileScan.Verdict.NoKnownMatch,
            LocalFileScan.scan(ByteArrayInputStream("different".toByteArray()), signatures))
        assertEquals(LocalFileScan.Verdict.TooLarge,
            LocalFileScan.scan(ByteArrayInputStream(fixture), signatures, fixture.size.toLong() - 1))
        assertEquals(LocalFileScan.Verdict.Empty,
            LocalFileScan.scan(ByteArrayInputStream(byteArrayOf()), signatures))
        assertEquals(LocalFileScan.Verdict.Unreadable,
            LocalFileScan.scan(ByteArrayInputStream(fixture), emptyMap()))
    }

    @Test(expected = IllegalArgumentException::class)
    fun duplicateDigestsAreRejected() {
        LocalFileScan.catalog(sequenceOf("$digest fixture", "$digest other"))
    }
}
