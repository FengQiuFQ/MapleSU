package dev.maplesu.manager.jailbreak

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ExternalHandoverPreferencesTest {
    private val digest = "0123456789abcdef".repeat(4)
    private val bootId = "11111111-2222-3333-4444-555555555555"
    private val attemptId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

    @Test
    fun parseEnvDefaultsToUltraWhenAbsentOrEmpty() {
        assertEquals(JailbreakRequest.BACKEND_HOOK, ExternalHandoverPreferences.parseEnv(null).targetBackend)
        assertEquals(JailbreakRequest.BACKEND_HOOK, ExternalHandoverPreferences.parseEnv("").targetBackend)
    }

    @Test
    fun formatAndParseEnvRoundTripUltraAndNormal() {
        val ultraText = ExternalHandoverPreferences.formatEnv(JailbreakRequest.BACKEND_HOOK, digest)
        val ultra = ExternalHandoverPreferences.parseEnv(ultraText)
        assertEquals(JailbreakRequest.BACKEND_HOOK, ultra.targetBackend)
        assertEquals(digest, ultra.stage2Sha256)

        val normalText = ExternalHandoverPreferences.formatEnv(JailbreakRequest.BACKEND_KSU, digest)
        val normal = ExternalHandoverPreferences.parseEnv(normalText)
        assertEquals(JailbreakRequest.BACKEND_KSU, normal.targetBackend)
        assertNull(normal.stage2Sha256)
    }

    @Test
    fun parseExternalUltraReceiptAcceptsValidExternalReceipt() {
        val json = """
            {
              "schema": "maplesu.handover.v1",
              "attempt": "$attemptId",
              "bootId": "$bootId",
              "target": "ultra",
              "provider": "external",
              "entry": {"enforcingBefore": 0, "domain": "u:r:kernel:s0"},
              "carrier": {"kind": "l3-gate", "gate": "ARMED", "stage2": "LOADED", "ksu": "", "kernelsuModule": "kernelsu"},
              "restore": {"enforcingFinal": 1, "failures": 0},
              "verdict": "OK",
              "token": "",
              "detail": ""
            }
        """.trimIndent()

        val receipt = ExternalHandoverPreferences.parseExternalUltraReceipt(json, bootId)
        assertNotNull(receipt)
        assertEquals(attemptId, receipt!!.attemptId)
        assertEquals(bootId, receipt.bootId)
        assertEquals("external", receipt.provider)
        assertEquals("ARMED", receipt.gate)
        assertEquals(1, receipt.enforcingFinal)
    }

    @Test
    fun parseExternalUltraReceiptRejectsWrongBootOrNonExternalOrUnarmed() {
        val foreignBoot = """
            {"schema":"maplesu.handover.v1","attempt":"$attemptId","bootId":"other-boot","target":"ultra","provider":"external",
             "carrier":{"kind":"l3-gate","gate":"ARMED","stage2":"LOADED"},"restore":{"enforcingFinal":1,"failures":0},"verdict":"OK"}
        """.trimIndent()
        assertNull(ExternalHandoverPreferences.parseExternalUltraReceipt(foreignBoot, bootId))

        val ghostlockProvider = """
            {"schema":"maplesu.handover.v1","attempt":"$attemptId","bootId":"$bootId","target":"ultra","provider":"ghostlock",
             "carrier":{"kind":"l3-gate","gate":"ARMED","stage2":"LOADED"},"restore":{"enforcingFinal":1,"failures":0},"verdict":"OK"}
        """.trimIndent()
        assertNull(ExternalHandoverPreferences.parseExternalUltraReceipt(ghostlockProvider, bootId))

        val notEnforcing = """
            {"schema":"maplesu.handover.v1","attempt":"$attemptId","bootId":"$bootId","target":"ultra","provider":"external",
             "carrier":{"kind":"l3-gate","gate":"ARMED","stage2":"LOADED"},"restore":{"enforcingFinal":0,"failures":0},"verdict":"OK"}
        """.trimIndent()
        assertNull(ExternalHandoverPreferences.parseExternalUltraReceipt(notEnforcing, bootId))
    }
}
