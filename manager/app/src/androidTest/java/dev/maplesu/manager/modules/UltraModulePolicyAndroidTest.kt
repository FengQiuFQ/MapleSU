package dev.maplesu.manager.modules

import android.os.Bundle
import android.os.Process
import androidx.test.platform.app.InstrumentationRegistry
import dev.maplesu.manager.runtime.ultra.UltraSdkCredentials
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/** One explicitly selected request; failed or uncertain writes are never replayed. */
class UltraModulePolicyAndroidTest {
    @Test(timeout = 30_000)
    fun policyRequest() {
        val arguments = InstrumentationRegistry.getArguments()
        assumeTrue(arguments.getString("modulePolicyDevice") == "true")
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val requested = requireNotNull(arguments.getString("modulePolicyRequested", "-1")).toInt()
        require(requested in setOf(-1, 0, 1, 3, 7))
        fun report(stage: String, value: String) = instrumentation.sendStatus(2, Bundle().apply {
            putString("stage", stage)
            putString("value", value)
        })
        report("policy-request", JSONObject().put("uid", Process.myUid()).put("requested", requested)
            .put("bootId", runCatching { File("/proc/sys/kernel/random/boot_id").readText().trim() }
                .getOrNull() ?: JSONObject.NULL).toString())
        when (arguments.getString("modulePolicyLayer", "repository")) {
            "sdk" -> {
                val receipt = UltraSdkCredentials.client(context).modulePolicySettings(requested)
                report("policy-receipt", receipt.raw)
                assertTrue("${receipt.sdkError}:${receipt.sdkErrorCode}:${receipt.reason}", receipt.succeeded)
                if (requested >= 0) assertEquals(requested and 3, receipt.int("requested"))
            }
            "repository" -> {
                fun stateJson(state: UltraModulePolicyState) = JSONObject()
                    .put("requested", state.requested).put("effective", state.effective ?: JSONObject.NULL)
                    .put("capabilities", state.capabilities).put("loaded", state.loaded)
                    .put("backend", state.backend.name).put("unverifiedHide", state.unverifiedHide)
                    .put("error", state.error ?: JSONObject.NULL).toString()
                try {
                    val state = if (requested == -1) UltraModulePolicyRepository.read(context)
                        else UltraModulePolicyRepository.save(context, requested and 3, requested == 7)
                    report("policy-state", stateJson(state))
                    assertEquals(UltraModulePolicyBackend.SDK, state.backend)
                    if (requested >= 0) {
                        assertEquals(requested and 3, state.requested)
                        val readback = UltraModulePolicyRepository.read(context)
                        report("policy-readback", stateJson(readback))
                        assertEquals(requested and 3, readback.requested)
                    }
                } catch (error: UltraModulePolicyException) {
                    report("policy-receipt", error.receipt.raw)
                    throw error
                }
            }
            else -> error("MODULE_POLICY_INVALID_TEST_LAYER")
        }
    }
}
