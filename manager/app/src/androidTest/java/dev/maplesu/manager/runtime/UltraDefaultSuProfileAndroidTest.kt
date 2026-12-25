package dev.maplesu.manager.runtime

import android.os.Process
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.maplesu.core.Natives
import com.maplesu.core.ui.MainActivity
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/** One explicit durable default-profile save; no replay, restoration, or SU execution. */
@RunWith(AndroidJUnit4::class)
class UltraDefaultSuProfileAndroidTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext

    private fun bootId(): String? = runCatching {
        File("/proc/sys/kernel/random/boot_id").readText().trim().takeIf { it.isNotEmpty() }
    }.getOrNull()

    @Test fun saveExactTestUidDefaultProfileOnceAndReadItsNativeDecision() {
        val arguments = InstrumentationRegistry.getArguments()
        assumeTrue(arguments.getString("verifyUltraDefaultSuProfile") == "true")
        val runId = requireNotNull(arguments.getString("defaultSuRunId"))
        require(runId.matches(Regex("[A-Za-z0-9_-]{1,64}"))) { "DEFAULT_SU_RUN_ID_INVALID" }
        val requestedUid = arguments.getString("targetUid")?.toIntOrNull()
        val requestedPackage = arguments.getString("targetPackage")
        val directory = File(context.filesDir, "default-su-profile-evidence")
        check(directory.isDirectory || directory.mkdirs()) { "DEFAULT_SU_EVIDENCE_DIRECTORY" }
        val name = "default-su-$runId-${System.currentTimeMillis()}.json"
        val report = File(directory, name)
        val marker = File(directory, "default-su-$runId.requested")
        val started = System.nanoTime()
        val document = JSONObject().put("schema", "maplesu-default-su-profile/1")
            .put("runId", runId).put("stage", "started").put("passed", false)
            .put("callerUid", Process.myUid()).put("managerUid", context.applicationInfo.uid)
            .put("requestedUid", requestedUid ?: JSONObject.NULL)
            .put("requestedPackage", requestedPackage ?: JSONObject.NULL)
            .put("bootAtStart", bootId() ?: JSONObject.NULL)
            .put("activationAtStart", ModeRuntime.activation.toString())
            .put("bootBefore", JSONObject.NULL).put("activationBefore", JSONObject.NULL)
            .put("qualification", "durable_default_profile_request_and_native_three_field_decision")
            .put("nativeFullProfileObserved", false).put("standardSuExecuted", false)
            .put("mutationRequested", false).put("replayMarker", marker.absolutePath)
        fun persist() = report.writeText(document.toString(2))
        persist()
        var written: Natives.ProfileWriteResult? = null
        var observed: UltraRuntimeClient.SuUidProfilesSnapshot? = null
        var uidReadResult: JSONObject? = null
        var scopeCurrent = false
        var failure: Exception? = null
        try {
            // Bind the explicit fixture and route, without a health or Root preflight.
            check(requestedUid == 10499 && requestedPackage == "dev.maplesu.manager.test") {
                "DEFAULT_SU_EXACT_FIXTURE_ARGUMENTS_REQUIRED"
            }
            check(instrumentation.context.packageName == requestedPackage) { "DEFAULT_SU_TEST_PACKAGE_MISMATCH" }
            val installedUid = context.packageManager.getApplicationInfo(requestedPackage, 0).uid
            document.put("installedTargetUid", installedUid)
            check(installedUid == requestedUid && installedUid != Process.myUid()) { "DEFAULT_SU_UID_MISMATCH" }
            document.put("stage", "activity_starting")
            persist()
            val activityStarted = System.nanoTime()
            ActivityScenario.launch(MainActivity::class.java).use {
                document.put("activityLaunchNanos", System.nanoTime() - activityStarted)
                    .put("stage", "mode_initializing")
                persist()
                val modeStarted = System.nanoTime()
                val actualMode = runBlocking { ModeRuntime.awaitPageMode(5_000L) }
                val boot = bootId()
                val activation = ModeRuntime.activation
                document.put("modeWaitNanos", System.nanoTime() - modeStarted)
                    .put("workMode", actualMode?.name ?: JSONObject.NULL)
                    .put("bootBefore", boot ?: JSONObject.NULL).put("activationBefore", activation.toString())
                    .put("detectionComplete", ModeRuntime.detectionComplete)
                    .put("detectionFailure", ModeRuntime.detectionFailure ?: JSONObject.NULL)
                persist()
                check(actualMode == WorkMode.LITE) { "DEFAULT_SU_ROUTE_MISMATCH" }
                val requested = Natives.Profile(requestedPackage, currentUid = requestedUid,
                    allowSu = true, rootUseDefault = true)
                document.put("requestedProfile", JSONObject().put("name", requested.name)
                    .put("currentUid", requested.currentUid).put("allowSu", requested.allowSu)
                    .put("rootUseDefault", requested.rootUseDefault)
                    .put("rootTemplate", requested.rootTemplate ?: JSONObject.NULL)
                    .put("uid", requested.uid).put("gid", requested.gid)
                    .put("groups", JSONArray(requested.groups)).put("capabilities", JSONArray(requested.capabilities))
                    .put("context", requested.context).put("namespace", requested.namespace)
                    .put("nonRootUseDefault", requested.nonRootUseDefault)
                    .put("umountModules", requested.umountModules).put("flags", requested.flags))
                check(marker.createNewFile()) { "DEFAULT_SU_RUN_ALREADY_REQUESTED" }
                marker.writeText("report=$name\nuid=$requestedUid\npackage=$requestedPackage\n")
                document.put("stage", "mutation_requested").put("mutationRequested", true)
                persist()
                val result = PageReadDeadline.onWorker(PageReadDeadline.limitNanos(30_000L)) {
                    Natives.setAppProfileDetailed(requested)
                }
                written = result
                document.put("stage", "mutation_returned").put("writeResult", JSONObject()
                    .put("decisionCommitted", result.decisionCommitted).put("pendingApply", result.pendingApply)
                    .put("commitUnknown", result.commitUnknown).put("code", result.code ?: JSONObject.NULL)
                    .put("detail", result.detail).put("authorityRevision", result.authorityRevision ?: JSONObject.NULL)
                    .put("sessionDrainPending", result.sessionDrainPending).put("succeeded", result.succeeded))
                persist()
                // A pending or unknown write may be observed once, but is never submitted again.
                val read = PageReadDeadline.onWorker(PageReadDeadline.limitNanos(10_000L)) {
                    UltraRuntimeClient().suUidProfiles()
                }
                observed = read
                val receipt = read.receipt
                uidReadResult = receipt.data?.optJSONObject("uidReadResult")
                document.put("stage", "read_returned").put("readReceiptRaw", receipt.raw)
                    .put("readSdkError", receipt.sdkError).put("readSdkErrorCode", receipt.sdkErrorCode)
                    .put("readOperation", receipt.operation).put("uidReadResult", uidReadResult ?: JSONObject.NULL)
                    .put("authorizationResult", receipt.authorizationResult?.raw ?: JSONObject.NULL)
                    .put("profileCount", read.profiles.size)
                    .put("targetRows", JSONArray(read.profiles.filter { it.uid == requestedUid }.map {
                        JSONObject().put("uid", it.uid).put("allow", it.allow).put("package", it.packageName)
                    }))
                scopeCurrent = boot != null && bootId() == boot && ModeRuntime.activation === activation
            }
        } catch (error: Exception) {
            failure = error
            document.put("stage", "exception").put("exception", error.toString())
                .put("exceptionStackTrace", error.stackTraceToString())
        } finally {
            document.put("bootAfter", bootId() ?: JSONObject.NULL)
                .put("activationAfter", ModeRuntime.activation.toString())
                .put("scopeCurrent", scopeCurrent).put("elapsedNanos", System.nanoTime() - started)
            persist()
        }
        val message = "Default SU profile save/read failed; private receipt=$name"
        assertNull(message, failure)
        assertTrue(message, scopeCurrent)
        assertNotNull(message, written)
        val result = written!!
        assertTrue(message, result.decisionCommitted)
        assertFalse(message, result.pendingApply)
        assertFalse(message, result.commitUnknown)
        assertFalse(message, result.sessionDrainPending)
        // The SDK-only sync route supplies no durable transaction revision.
        assertTrue(message, (result.authorityRevision ?: 0L) > 0L)
        assertTrue(message, result.succeeded)
        assertNotNull(message, observed)
        val read = observed!!
        assertEquals(message, "get_su_uid_profiles", read.receipt.operation)
        assertTrue(message, read.ok)
        val row = read.profiles.singleOrNull { it.uid == requestedUid }
        assertNotNull(message, row)
        assertEquals(message, requestedPackage, row!!.packageName)
        assertTrue(message, row.allow)
        assertNotNull(message, uidReadResult)
        val nativeRead = uidReadResult!!
        assertEquals(message, 1, nativeRead.getInt("schemaVersion"))
        assertTrue(message, nativeRead.getBoolean("operationResultAvailable"))
        assertEquals(message, "0", nativeRead.getString("resultCode"))
        val management = nativeRead.getJSONObject("readback").getJSONObject("management")
        assertTrue(message, management.getBoolean("completed"))
        assertEquals(message, 23, management.getInt("command"))
        assertEquals(message, 0, management.getInt("status"))
        document.put("passed", true)
        persist()
    }
}
