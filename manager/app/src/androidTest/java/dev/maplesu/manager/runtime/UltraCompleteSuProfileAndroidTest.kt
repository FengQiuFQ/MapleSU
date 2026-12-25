package dev.maplesu.manager.runtime

import android.content.pm.PackageManager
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
import java.security.MessageDigest

/** Real Manager durable profile roundtrip, separately from the SDK three-field decision. */
@RunWith(AndroidJUnit4::class)
class UltraCompleteSuProfileAndroidTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context get() = instrumentation.targetContext
    private val target = "dev.maplesu.manager.test"

    private fun bootId(): String? = runCatching {
        File("/proc/sys/kernel/random/boot_id").readText().trim().takeIf { it.isNotEmpty() }
    }.getOrNull()

    private fun identity(): JSONObject {
        val pm = context.packageManager
        val info = pm.getPackageInfo(target, PackageManager.GET_SIGNING_CERTIFICATES)
        val app = pm.getApplicationInfo(target, 0)
        val signers = requireNotNull(info.signingInfo).apkContentsSigners.map {
            MessageDigest.getInstance("SHA-256").digest(it.toByteArray())
                .joinToString("") { byte -> "%02x".format(byte.toInt() and 255) }
        }.sorted()
        return JSONObject().put("package", info.packageName).put("fullUid", app.uid)
            .put("versionCode", info.longVersionCode).put("lastUpdateTime", info.lastUpdateTime)
            .put("sourceDir", app.sourceDir).put("signerSha256", JSONArray(signers))
    }

    private fun profileJson(profile: Natives.Profile): JSONObject = JSONObject()
        .put("name", profile.name).put("currentUid", profile.currentUid).put("allowSu", profile.allowSu)
        .put("rootUseDefault", profile.rootUseDefault).put("rootTemplate", profile.rootTemplate ?: JSONObject.NULL)
        .put("uid", profile.uid).put("gid", profile.gid).put("groups", JSONArray(profile.groups))
        .put("capabilities", JSONArray(profile.capabilities)).put("context", profile.context)
        .put("namespace", profile.namespace).put("nonRootUseDefault", profile.nonRootUseDefault)
        .put("umountModules", profile.umountModules).put("flags", profile.flags).put("rules", profile.rules)

    @Test fun saveDefaultCompleteProfileOnceAndReadIt() = saveOnce(custom = false)

    @Test fun saveExplicitCustomCompleteProfileOnceAndReadIt() = saveOnce(custom = true)

    private fun saveOnce(custom: Boolean) {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("verifyUltraCompleteSuProfile") == "true")
        val runId = requireNotNull(args.getString("completeSuRunId"))
        require(runId.matches(Regex("[A-Za-z0-9_-]{1,64}"))) { "COMPLETE_SU_RUN_ID_INVALID" }
        val requestedUid = args.getString("targetUid")?.toIntOrNull()
        val requestedPackage = args.getString("targetPackage")
        val customContext = if (custom) requireNotNull(args.getString("completeSuContext")) else ""
        require(!custom || customContext.isNotBlank()) { "COMPLETE_SU_CUSTOM_CONTEXT_REQUIRED" }
        val budget = requireNotNull(args.getString("completeSuDeadlineMillis")?.toLongOrNull())
        require(budget in 1L..120_000L) { "COMPLETE_SU_DEADLINE_INVALID" }
        val started = System.nanoTime()
        val deadline = PageReadDeadline.limitNanos(budget)
        val directory = File(context.filesDir, "complete-su-profile-evidence")
        check(directory.isDirectory || directory.mkdirs()) { "COMPLETE_SU_EVIDENCE_DIRECTORY" }
        val report = File(directory, "complete-su-$runId.json")
        val marker = File(directory, "complete-su-$runId.requested")
        // An existing request is observed by the host driver, never submitted by this test again.
        check(!report.exists() && marker.createNewFile()) { "COMPLETE_SU_RUN_ALREADY_REQUESTED" }
        marker.writeText("runId=$runId\nvariant=${if (custom) "custom" else "default"}\ndeadlineNanos=$deadline\n")
        val document = JSONObject().put("schema", "maplesu-complete-su-profile/1")
            .put("runId", runId).put("variant", if (custom) "custom" else "default")
            .put("terminal", false).put("passed", false).put("stage", "started")
            .put("callerUid", Process.myUid()).put("managerUid", context.applicationInfo.uid)
            .put("requestedUid", requestedUid ?: JSONObject.NULL)
            .put("requestedPackage", requestedPackage ?: JSONObject.NULL).put("requestedContext", customContext)
            .put("bootAtStart", bootId() ?: JSONObject.NULL).put("deadlineNanos", deadline)
            .put("budgetMillis", budget).put("mutationRequested", false).put("mutationCount", 0)
            .put("originalSubmissionRetried", false).put("writeOutcomeUnknown", false)
            .put("nativeFullProfileObserved", false).put("durableCompleteProfileObserved", false)
            .put("independentTestUidStandardSuExecuted", false).put("managerDetailedReadMayProbeRootUid", true)
            .put("qualification", "manager_durable_complete_business_profile_and_separate_sdk_three_field_decision")
            .put("rulesQualification", "Empty rules compared only; ksud rules are outside the Manager durable business profile")
        fun persist() {
            val temporary = File(directory, "${report.name}.tmp")
            temporary.writeText(document.toString(2))
            check(temporary.renameTo(report)) { "COMPLETE_SU_RECEIPT_RENAME" }
        }
        fun remaining() { check(System.nanoTime() < deadline) { "COMPLETE_SU_ORIGINAL_DEADLINE_EXCEEDED" } }
        persist()
        var write: Natives.ProfileWriteResult? = null
        var mutationRequested = false
        var failure: Throwable? = null
        try {
            check(requestedUid == 10499 && requestedPackage == target) { "COMPLETE_SU_EXACT_FIXTURE_REQUIRED" }
            check(instrumentation.context.packageName == target) { "COMPLETE_SU_FIXTURE_PACKAGE_MISMATCH" }
            val before = identity()
            document.put("targetIdentityBefore", before)
            check(before.getInt("fullUid") == requestedUid && requestedUid != Process.myUid()) { "COMPLETE_SU_UID_MISMATCH" }
            document.put("stage", "activity_starting")
            persist()
            ActivityScenario.launch(MainActivity::class.java).use {
                remaining()
                val mode = runBlocking { ModeRuntime.awaitPageMode(minOf(5_000L, (deadline - System.nanoTime()) / 1_000_000L)) }
                check(mode == WorkMode.LITE) { "COMPLETE_SU_ROUTE_MISMATCH" }
                val boot = bootId()
                val activation = ModeRuntime.activation
                document.put("bootBefore", boot ?: JSONObject.NULL).put("activationBefore", activation.toString())
                    .put("workMode", mode.name)
                val requested = Natives.Profile(target, currentUid = 10499, allowSu = true,
                    rootUseDefault = !custom, context = customContext)
                val requestedJson = profileJson(requested)
                document.put("requestedProfile", requestedJson)
                remaining()
                check(before.toString() == identity().toString()) { "COMPLETE_SU_IDENTITY_CHANGED_BEFORE_SUBMISSION" }
                mutationRequested = true
                document.put("mutationRequested", true).put("mutationCount", 1).put("stage", "mutation_requested")
                persist()
                val result = PageReadDeadline.onWorker(deadline) { Natives.setAppProfileDetailed(requested) }
                write = result
                document.put("stage", "mutation_returned").put("writeResult", JSONObject()
                    .put("decisionCommitted", result.decisionCommitted).put("pendingApply", result.pendingApply)
                    .put("commitUnknown", result.commitUnknown).put("code", result.code ?: JSONObject.NULL)
                    .put("detail", result.detail).put("authorityRevision", result.authorityRevision ?: JSONObject.NULL)
                    .put("sessionDrainPending", result.sessionDrainPending).put("succeeded", result.succeeded))
                persist()
                // These are observations of the same request, including a pending or unknown write.
                remaining()
                val detailed = PageReadDeadline.onWorker(deadline) { Natives.getAppProfileFreshDetailed(target, 10499) }
                val actual = detailed.profile
                val actualJson = actual?.let(::profileJson)
                document.put("stage", "durable_read_returned").put("profileDetailed", JSONObject()
                    .put("profile", actualJson ?: JSONObject.NULL)
                    .put("deliveryConfirmed", detailed.deliveryConfirmed ?: JSONObject.NULL)
                    .put("entryConfirmed", detailed.entryConfirmed ?: JSONObject.NULL)
                    .put("code", detailed.code ?: JSONObject.NULL).put("detail", detailed.detail)
                    .put("currentReadCode", actual?.currentReadCode ?: JSONObject.NULL)
                    .put("currentReadErrno", actual?.currentReadErrno ?: JSONObject.NULL))
                val comparison = JSONObject()
                val fields = requestedJson.keys().asSequence().toList()
                fields.forEach { key ->
                    val expected = requestedJson.get(key)
                    val observed = actualJson?.get(key)
                    comparison.put(key, observed != null && expected.javaClass == observed.javaClass && expected.toString() == observed.toString())
                }
                val equal = requested == actual
                document.put("fieldComparison", comparison).put("allFieldsEqual", equal)
                    .put("durableCompleteProfileObserved", equal && result.decisionCommitted && (result.authorityRevision ?: 0L) > 0L)
                persist()
                remaining()
                val sdk = PageReadDeadline.onWorker(deadline) { UltraRuntimeClient().suUidProfiles() }
                val receipt = sdk.receipt
                document.put("stage", "sdk_decision_read_returned").put("readReceiptRaw", receipt.raw)
                    .put("readSdkError", receipt.sdkError).put("readSdkErrorCode", receipt.sdkErrorCode)
                    .put("readOperation", receipt.operation)
                    .put("uidReadResult", receipt.data?.optJSONObject("uidReadResult") ?: JSONObject.NULL)
                    .put("authorizationResult", receipt.authorizationResult?.raw ?: JSONObject.NULL)
                    .put("sdkThreeFieldRows", JSONArray(sdk.profiles.filter { it.uid == requestedUid }.map {
                        JSONObject().put("uid", it.uid).put("allow", it.allow).put("package", it.packageName)
                    }))
                val after = identity()
                val scopeCurrent = boot != null && bootId() == boot && ModeRuntime.activation === activation && before.toString() == after.toString()
                document.put("targetIdentityAfter", after).put("scopeCurrent", scopeCurrent)
                persist()
                assertTrue("COMPLETE_SU_SCOPE_CHANGED", scopeCurrent)
                assertTrue("COMPLETE_SU_WRITE_NOT_COMPLETE", result.succeeded)
                assertTrue("COMPLETE_SU_DURABLE_REVISION_ABSENT", (result.authorityRevision ?: 0L) > 0L)
                assertNotNull("COMPLETE_SU_DURABLE_PROFILE_ABSENT", actual)
                assertTrue("COMPLETE_SU_PROFILE_FIELDS_DIFFER", equal)
                assertEquals("COMPLETE_SU_DELIVERY_UNCONFIRMED", true, detailed.deliveryConfirmed)
                assertTrue("COMPLETE_SU_NATIVE_DECISION_READ_FAILED", sdk.ok)
                val row = sdk.profiles.singleOrNull { it.uid == requestedUid }
                assertNotNull("COMPLETE_SU_NATIVE_DECISION_ABSENT", row)
                assertEquals(target, row!!.packageName)
                assertTrue("COMPLETE_SU_NATIVE_DECISION_DENIED", row.allow)
                document.put("passed", true).put("stage", "read_returned")
            }
        } catch (error: Throwable) {
            failure = error
            document.put("passed", false).put("stage", "exception").put("exception", error.toString())
                .put("exceptionStackTrace", error.stackTraceToString())
        } finally {
            document.put("writeOutcomeUnknown", mutationRequested && (write == null || write?.commitUnknown == true))
                .put("bootAfter", bootId() ?: JSONObject.NULL).put("activationAfter", ModeRuntime.activation.toString())
                .put("elapsedNanos", System.nanoTime() - started).put("terminal", true)
            persist()
        }
        assertNull("Complete SU profile observation failed; private receipt=${report.name}", failure)
    }
}
