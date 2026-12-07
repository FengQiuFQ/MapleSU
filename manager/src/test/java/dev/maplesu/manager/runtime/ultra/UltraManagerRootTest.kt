package dev.maplesu.manager.runtime.ultra

import dev.maplesu.manager.runtime.RootBackend
import dev.maplesu.manager.runtime.RootExecResult
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Host regression for Manager root verification and bounded authorization timing.
 *
 * The temporary-jailbreak/Hook route must verify the Manager's own root through the
 * live Hook root channel (a real `id -u` == 0) with a short bound instead of probing
 * the absent standard `su` binary (5 s/candidate). Native/KSU/installed-SU routes keep
 * the standard su probe. Deferred storage-absent writes return immediately with the
 * real receipt and are retried by the later reconcile, never in a synchronous loop.
 */
class UltraManagerRootTest {

    private fun hookResult(uid: String = "0", ok: Boolean = true): RootExecResult =
        RootExecResult(RootBackend.HOOK, if (ok) 0 else 1, uid + "\n", if (ok) "" else "HOOK_FAILED")

    @Test fun hookProbeResolvesQuicklyAndRequiresRealUidZero() {
        var calls = 0
        val started = System.nanoTime()
        val uid = UltraManagerRoot.hookUid {
            calls++
            assertEquals(UltraManagerRoot.UID_SCRIPT, it)
            hookResult("0")
        }
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertEquals(1, calls)
        assertEquals("0", uid)
        assertTrue(UltraManagerRoot.verified(hookArmed = true, hookUid = uid, suUid = null))
        assertTrue("hook probe must resolve in well under a second, was ${elapsedMs}ms", elapsedMs < 500)
        assertTrue(UltraManagerRoot.HOOK_PROBE_TIMEOUT_MS in 500..2_000)
    }

    @Test fun hookProbeFailureStaysUnverified() {
        // Real negative observations: ran with nonzero exit, or returned another uid.
        assertNull(UltraManagerRoot.hookUid { hookResult("0", ok = false) })
        assertEquals("2000", UltraManagerRoot.hookUid { hookResult("2000") })
        assertFalse(UltraManagerRoot.verified(hookArmed = true, hookUid = null, suUid = 0))
        assertFalse(UltraManagerRoot.verified(hookArmed = true, hookUid = "2000", suUid = 0))
    }

    @Test fun hookProbeExceptionOrInterruptIsAnHonestFailure() {
        assertNull(UltraManagerRoot.hookUid { throw IllegalStateException("hook transport gone") })
        try {
            assertNull(UltraManagerRoot.hookUid { throw InterruptedException("cancelled") })
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }

    @Test fun nativeRouteKeepsTheStandardSuProbe() {
        // Hook not armed: the su observation decides exactly as before, the hook value
        // must never leak into the native decision.
        assertTrue(UltraManagerRoot.verified(hookArmed = false, hookUid = null, suUid = 0))
        assertFalse(UltraManagerRoot.verified(hookArmed = false, hookUid = "0", suUid = null))
        assertFalse(UltraManagerRoot.verified(hookArmed = false, hookUid = null, suUid = 2000))
        // Hook armed: only the hook observation counts; the su value is irrelevant.
        assertTrue(UltraManagerRoot.verified(hookArmed = true, hookUid = "0", suUid = 2000))
    }

    @Test fun hookManagerVerificationNeedsNoSuProbeAndNoRefreshOnSuccess() {
        var hookProbes = 0
        var suProbes = 0
        var refreshes = 0
        val started = System.nanoTime()
        val verified = UltraSelfWhitelist.verifyExec(
            current = { true },
            probe = {
                hookProbes++
                UltraManagerRoot.verified(true, UltraManagerRoot.hookUid { hookResult("0") }, null)
            },
            refresh = { refreshes++; suProbes++; false },
        )
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertTrue(verified)
        assertEquals(1, hookProbes)
        assertEquals(0, suProbes)
        assertEquals(0, refreshes)
        assertTrue("verified pass must not stall (was ${elapsedMs}ms)", elapsedMs < 500)
    }

    @Test fun deferredWriteReturnsImmediatelyWithRealReceiptAndNoRetryLoop() {
        val receipt = requireNotNull(NativeReceipt.parse(JSONObject()
            .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
            .put("operation", "set_su_uid_profile").put("ok", false)
            .put("sdkError", "ERR_MODULE_STORAGE_NOT_FOUND").put("sdkErrorCode", -19964).toString()))
        var writes = 0
        val port = object : SuAuthPort {
            override val supportsUidProfiles = true
            override fun uidProfiles(): List<SuUidProfile> = emptyList()
            override fun setUidProfile(uid: Int, packageName: String, allow: Boolean): NativeReceipt {
                writes++
                return receipt
            }
            override fun snapshot(): List<String> = emptyList()
            override fun add(packageName: String): NativeReceipt {
                writes++
                return receipt
            }
            override fun remove(packageName: String): NativeReceipt = receipt
        }
        val started = System.nanoTime()
        val result = UltraSelfWhitelist.ensure(port, "dev.maplesu.manager")
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertEquals("exactly one write attempt, never a synchronous retry loop", 1, writes)
        assertFalse(result.succeeded)
        assertTrue("real failure stays visible", result.failure.orEmpty().contains("ERR_MODULE_STORAGE_NOT_FOUND"))
        assertTrue("deferred write must return immediately (was ${elapsedMs}ms)", elapsedMs < 500)
    }

    @Test fun deferredHookDecisionReturnsImmediatelyWithReceipt() {
        val receipt = requireNotNull(NativeReceipt.parse(JSONObject()
            .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
            .put("operation", "set_su_uid_profile").put("ok", false)
            .put("sdkError", "ERR_MODULE_STORAGE_NOT_FOUND").put("sdkErrorCode", -19964).toString()))
        val started = System.nanoTime()
        val result = UltraSelfWhitelist.deferredHookRouteResult(
            authoritySucceeded = true, attempt = UltraAuthorizationAttempt.from(receipt),
            hookRoute = true, present = false, readReceipt = null)
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        assertNotNull(result)
        assertTrue(requireNotNull(result).succeeded)
        assertTrue(requireNotNull(result).mirrorPending)
        assertEquals(-19964, requireNotNull(result).receipt?.sdkErrorCode)
        assertTrue("deferred decision must return immediately (was ${elapsedMs}ms)", elapsedMs < 100)
    }
}
