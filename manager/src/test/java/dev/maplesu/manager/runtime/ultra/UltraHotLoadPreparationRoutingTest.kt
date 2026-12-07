package dev.maplesu.manager.runtime.ultra

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Host regression for the HotLoad preparation transport.
 *
 * The caller selects the preparation client from the protected boot credential;
 * the preparation layer uses that client directly. The
 * native SDK transport answers ERR_MODULE_NO_BOOT (-19998) because there is no
 * boot-installed host. A pre-submit transport failure recorded before the Hook
 * channel was armed must be retried through the Hook transport in the same boot
 * instead of poisoning it.
 */
class UltraHotLoadPreparationRoutingTest {

    private fun sdkReceipt(error: String = "ERR_MODULE_NO_BOOT", code: Int = -19998): NativeReceipt =
        requireNotNull(NativeReceipt.parse(JSONObject()
            .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 1)
            .put("operation", "run_root_cmd").put("ok", false)
            .put("sdkError", error).put("sdkErrorCode", code)
            .put("reason", "Native SDK transport has no boot host").toString()))

    @Test fun sdkTransportNoBootIsPreservedWhenHookIsNotAvailable() {
        // Without the Hook channel the real native error stays visible (honest failure),
        // never rewritten into a success.
        val failure = UltraPolicyBackendDeployment.prepareTools(
            script = "id -u", run = { sdkReceipt() }, decode = { it })
        assertTrue(failure != null)
        assertTrue(failure!!.startsWith("MODULE_TOOLS_TRANSPORT:ERR_MODULE_NO_BOOT"))
    }

    @Test fun hookRouteFailureIsTransportFailureNotNativeNoBoot() {
        // When the Hook root channel is the selected transport, its own receipt is the
        // failure source; the native ERR_MODULE_NO_BOOT must not appear.
        val hookFailure = requireNotNull(NativeReceipt.parse(JSONObject()
            .put("schemaVersion", 1).put("backend", "maplesu_ultra").put("bridgeVersion", 0)
            .put("operation", "run_root_cmd").put("ok", false)
            .put("sdkError", "MAPLESU_ROOT_COMMAND_IO_FAILURE").put("sdkErrorCode", -1001)
            .put("reason", "hook channel closed").toString()))
        val failure = UltraPolicyBackendDeployment.prepareTools(
            script = "id -u", run = { hookFailure }, decode = { it })
        assertTrue(failure != null)
        assertTrue(failure!!.startsWith("MODULE_TOOLS_TRANSPORT:MAPLESU_ROOT_COMMAND_IO_FAILURE"))
        assertFalse(failure.contains("ERR_MODULE_NO_BOOT"))
    }

    @Test fun transportPreparationFailureIsRetryableOnlyWithHookArmed() {
        val transportFailure = "SDK:POLICY_BACKEND_PREPARATION_FAILED:MODULE_TOOLS_TRANSPORT:ERR_MODULE_NO_BOOT"
        val otherFailure = "SDK:POLICY_BACKEND_PREPARATION_FAILED:POLICY_BACKEND_PUBLICATION_FAILED"
        assertTrue(UltraEnvironmentUpgrade.isRetryableTransportPreparationFailure(transportFailure))
        assertFalse(UltraEnvironmentUpgrade.isRetryableTransportPreparationFailure(otherFailure))
        assertFalse(UltraEnvironmentUpgrade.isRetryableTransportPreparationFailure("SDK_INSTALL_FAILED"))
        assertEquals(transportFailure,
            UltraEnvironmentAutoSetup.preparationFailureToHonor(hook = false, stored = transportFailure))
        assertNull(UltraEnvironmentAutoSetup.preparationFailureToHonor(hook = true, stored = transportFailure))
        assertEquals(otherFailure,
            UltraEnvironmentAutoSetup.preparationFailureToHonor(hook = true, stored = otherFailure))
        assertNull(UltraEnvironmentAutoSetup.preparationFailureToHonor(hook = true, stored = null))
    }

    @Test fun hookTakeoverNeverFallsThroughToTheNativeSdkInstaller() {
        // The guard is expressed as the pure decision the auto-setup branch uses:
        // Hook runtime => HOTLOAD_SESSION_PENDING (never a native install attempt).
        assertEquals("HOTLOAD_SESSION_PENDING", UltraEnvironmentAutoSetup.hookWithoutSessionReason())
        assertFalse(UltraEnvironmentAutoSetup.hookWithoutSessionReason().contains("POLICY_BACKEND"))
    }
}
