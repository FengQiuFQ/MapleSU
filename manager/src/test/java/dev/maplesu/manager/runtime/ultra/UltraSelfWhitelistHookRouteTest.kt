package dev.maplesu.manager.runtime.ultra

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Host regression for the Hook-route deferred self-whitelist mirror.
 *
 * After a successful provider-hosted HotLoad the environment is Running, but the
 * legacy SDK `su_auth` write transaction still needs the native su-redirect
 * `uid_control_kaddr` record (created only by the native helper/boot flow). On the
 * Hook route the Manager authority is the enforcing route, so the committed grant
 * must count as verified there while the SDK mirror stays honestly pending and is
 * retried by the existing reconcile. Native/other routes keep the hard failure.
 */
class UltraSelfWhitelistHookRouteTest {

    private fun storageAbsentReceipt(code: Int = -19964): NativeReceipt = requireNotNull(
        NativeReceipt.parse(JSONObject().put("schemaVersion", 1).put("backend", "maplesu_ultra")
            .put("bridgeVersion", 1).put("operation", "set_su_uid_profile").put("ok", false)
            .put("sdkError", "ERR_MODULE_STORAGE_NOT_FOUND").put("sdkErrorCode", code).toString()),
    )

    private fun deferredAttempt(code: Int = -19964): UltraAuthorizationAttempt =
        UltraAuthorizationAttempt.from(storageAbsentReceipt(code))

    @Test fun deferredMirrorOnHookRouteIsEffectiveButHonestlyPending() {
        val result = UltraSelfWhitelist.deferredHookRouteResult(
            authoritySucceeded = true, attempt = deferredAttempt(), hookRoute = true,
            present = false, readReceipt = null)
        assertNotNull(result)
        result!!
        assertTrue(result.succeeded)
        assertTrue(result.mirrorPending)
        assertTrue(result.hookRouteApplied)
        assertFalse(result.listVerified)
        assertNull(result.failure)
        assertTrue(result.summary.contains("mirrorPending=true"))
        assertTrue(result.detail.orEmpty().contains("hookRouteApplied=true"))
        assertEquals(-19964, result.receipt?.sdkErrorCode)
    }

    @Test fun allEnvironmentAbsenceCodesDeferOnHookRoute() {
        for (code in listOf(-19964, -19934, -19930, -19916)) {
            val result = UltraSelfWhitelist.deferredHookRouteResult(
                authoritySucceeded = true, attempt = deferredAttempt(code), hookRoute = true,
                present = true, readReceipt = null)
            assertNotNull("code=$code", result)
            assertTrue("code=$code", result!!.succeeded)
            assertTrue("code=$code", result.inList)
            assertTrue("code=$code", result.mirrorPending)
        }
    }

    @Test fun nonHookRouteKeepsTheHardFailure() {
        // Genuine Owner/native route: the SDK mirror IS the enforcement path, so the
        // deferred state must not be promoted to success.
        assertNull(UltraSelfWhitelist.deferredHookRouteResult(
            authoritySucceeded = true, attempt = deferredAttempt(), hookRoute = false,
            present = false, readReceipt = null))
        val result = UltraSelfWhitelist.deferredHookRouteResult(
            authoritySucceeded = true, attempt = deferredAttempt(), hookRoute = true,
            present = false, readReceipt = null)!!
        assertTrue(result.succeeded)
        // A real mirror error never defers.
        val realFailure = UltraAuthorizationAttempt.from(requireNotNull(NativeReceipt.parse(
            JSONObject().put("schemaVersion", 1).put("backend", "maplesu_ultra")
                .put("bridgeVersion", 1).put("operation", "set_su_uid_profile").put("ok", false)
                .put("sdkError", "ERR_MODULE_WRITE_FILE").put("sdkErrorCode", -19933).toString())))
        assertNull(UltraSelfWhitelist.deferredHookRouteResult(
            authoritySucceeded = true, attempt = realFailure, hookRoute = true,
            present = false, readReceipt = null))
    }

    @Test fun unappliedManagerAuthorityNeverDefers() {
        assertNull(UltraSelfWhitelist.deferredHookRouteResult(
            authoritySucceeded = false, attempt = deferredAttempt(), hookRoute = true,
            present = false, readReceipt = null))
    }

    @Test fun hookRouteWhitelistYieldsRunningVerifiedHotloadSequence() {
        // Port models the real readbacks: environment Running after the provider-hosted
        // install, root verified, self-whitelist verified through the committed Manager
        // authority (mirror deferred), module list readable.
        val whitelist = UltraSelfWhitelist.deferredHookRouteResult(
            authoritySucceeded = true, attempt = deferredAttempt(), hookRoute = true,
            present = false, readReceipt = null)!!
        assertTrue(whitelist.succeeded)
        val calls = mutableListOf<String>()
        fun observe(name: String) { calls += name }
        val port = object : UltraBootSdkInstall.Port {
            override fun current() = true
            override fun environmentState(): String? { observe("state"); return "Running" }
            override fun prepare(): Boolean = error("no resubmission expected")
            override fun markSubmitted(): Boolean = error("no resubmission expected")
            override fun submit(): NativeReceipt = error("no resubmission expected")
            override fun rootVerified(): Boolean { observe("root"); return true }
            override fun whitelistVerified(): Boolean { observe("whitelist"); return whitelist.succeeded }
            override fun managerSuVerified(): Boolean { observe("manager-su"); return true }
            override fun moduleListVerified(): Boolean { observe("modules"); return true }
        }
        val result = UltraBootSdkInstall.ensure(alreadySubmitted = true, port)
        assertTrue(result.ready)
        assertEquals("RUNNING_VERIFIED", result.reason)
        assertEquals(listOf("state", "root", "whitelist", "manager-su", "modules"), calls)
    }

    @Test fun deferredWhitelistWithoutHookRouteStillReportsUnverified() {
        val calls = mutableListOf<String>()
        val port = object : UltraBootSdkInstall.Port {
            override fun current() = true
            override fun environmentState(): String? = "Running"
            override fun prepare(): Boolean = false
            override fun markSubmitted(): Boolean = false
            override fun submit(): NativeReceipt = error("already submitted")
            override fun rootVerified() = true
            override fun whitelistVerified() = false
            override fun managerSuVerified() = true
            override fun moduleListVerified() = true
        }
        val result = UltraBootSdkInstall.ensure(alreadySubmitted = true, port)
        assertFalse(result.ready)
        assertEquals("SELF_WHITELIST_UNVERIFIED", result.reason)
        assertNotNull(calls)
    }
}
