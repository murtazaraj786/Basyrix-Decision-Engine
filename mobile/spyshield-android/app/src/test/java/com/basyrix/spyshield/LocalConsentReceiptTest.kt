package com.basyrix.spyshield

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.*
import org.junit.Test

class LocalConsentReceiptTest {
    private fun receipt(audience: List<String> = listOf("Adult A", "Adult B"), adult: Boolean = true, consent: Boolean = true) =
        LocalConsentReceipt.create("fixture-circle", "Fixture circle", audience.mapIndexed { index, label -> LocalConsentReceipt.Recipient("member-$index", label) }, "fixture-id", 1000, 500, adult, consent)

    @Test fun localReceiptRequiresOwnAdultConsentAndUnambiguousAudience() {
        assertThrows(IllegalArgumentException::class.java) { receipt(adult = false) }
        assertThrows(IllegalArgumentException::class.java) { receipt(consent = false) }
        assertThrows(IllegalArgumentException::class.java) { receipt(audience = emptyList()) }
        assertThrows(IllegalArgumentException::class.java) { receipt(audience = listOf("Adult A", "Adult A")) }
        assertThrows(IllegalArgumentException::class.java) { receipt(audience = listOf("Adult\nA")) }
        val original = mutableListOf("Adult A", "Adult B")
        val made = receipt(original)
        original.clear()
        assertEquals(listOf("Adult A", "Adult B"), made.audience.map { it.label })
    }

    @Test fun wallClockAndElapsedDeadlineAreBounded() {
        val r = receipt()
        assertTrue(r.active(1000,500))
        assertTrue(r.active(120999,120499))
        assertFalse(r.active(121000,120499))
        assertFalse(r.active(120999,120500))
        assertFalse(r.active(999,500))
        assertFalse(r.active(1000,499))
    }

    @Test fun canonicalReceiptBindsAudienceAndPurposeInSyntheticSoftwareSignature() {
        val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val bytes = receipt().bytes()
        assertTrue(bytes.contentEquals(receipt().bytes()))
        val sig = Signature.getInstance("SHA256withECDSA").apply { initSign(key.private); update(bytes) }.sign()
        fun checkSignature(payload: ByteArray): Boolean = Signature.getInstance("SHA256withECDSA").run {
            initVerify(key.public); update(payload); this.verify(sig)
        }
        assertTrue(checkSignature(bytes))
        assertFalse(checkSignature(receipt(listOf("Adult A", "Other adult")).bytes()))
        assertFalse(checkSignature(receipt(listOf("Adult B", "Adult A")).bytes()))
        val changedId = LocalConsentReceipt.create("fixture-circle","Fixture circle",listOf(LocalConsentReceipt.Recipient("replacement-id","Adult A"),LocalConsentReceipt.Recipient("member-1","Adult B")),"fixture-id",1000,500,true,true)
        assertFalse(checkSignature(changedId.bytes()))
        val changed = bytes.clone().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
        assertFalse(checkSignature(changed))
        bytes.fill(0);sig.fill(0)
    }
}
