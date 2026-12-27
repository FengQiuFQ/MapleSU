package dev.maplesu.manager.liteweb.daemon

import dev.maplesu.manager.runtime.ultra.NativeReceipt
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SuAuthRevokeReceiptTest {
    private fun snapshot(data: String, packages: List<String> = emptyList()) = UltraRuntimeClient.SuAuthSnapshot(
        NativeReceipt(1, UltraRuntimeClient.BACKEND, 1, "su_auth_list", true, "OK", 0, null, JSONObject(data), data),
        packages,
    )

    @Test
    fun emptyReadbackDoesNotTurnAnUnknownRemoveFailureIntoSuccess() {
        val removed = NativeReceipt.bridgeFailure("remove_su_auth", "ERR_BUSY", "errno=5;effects=unknown", -123)
        val result = SuAuthReadbackPolicy.verifyRemoval("com.example.host", removed, snapshot("{\"packages\":[]}"), "fixture")
        assertFalse(result.toString(), result.ok)
        assertTrue(result.detail.contains("code=-123"))
        assertTrue(result.detail.contains("effects=unknown"))
    }

    @Test
    fun onlyTheExplicitAlreadyAbsentReceiptAndReadableAbsenceAreIdempotent() {
        val removed = NativeReceipt.bridgeFailure("remove_su_auth", "ERR_MODULE_SU_LIST_NOT_FOUND", null, -21001)
        assertTrue(SuAuthReadbackPolicy.verifyRemoval("com.example.host", removed, snapshot("{\"packages\":[]}"), "fixture").ok)
        assertFalse(SuAuthReadbackPolicy.verifyRemoval("com.example.host", removed, snapshot("{}"), "fixture").ok)
        assertFalse(SuAuthReadbackPolicy.verifyRemoval("com.example.host", removed,
            snapshot("{\"packages\":[\"com.example.host\"]}", listOf("com.example.host")), "fixture").ok)
    }
}
