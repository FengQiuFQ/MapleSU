package dev.maplesu.manager.litehidden

import kotlinx.coroutines.CancellationException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UltraEnvSuAuthReceiptTest {
    @Test
    fun revokeDispatchesBeforeReadbackAndPreservesTheWriteFailure() {
        val calls = mutableListOf<String>()
        val result = UltraEnvSuAuth(
            read = { calls += "read"; false },
            write = { _, _ -> calls += "write"; error("SDK_ERROR code=-123 errno=5 effects=unknown") },
        ).revoke("com.example.host")

        assertEquals(listOf("write", "read"), calls)
        assertTrue(result is SuAuthOutcome.Failed)
        assertTrue((result as SuAuthOutcome.Failed).detail.contains("code=-123 errno=5 effects=unknown"))
    }

    @Test(expected = CancellationException::class)
    fun cancellationDuringRevocationIsNotConvertedIntoACompletedResult() {
        UltraEnvSuAuth(
            read = { false },
            write = { _, _ -> throw CancellationException("request retired") },
        ).revoke("com.example.host")
    }
}
