"""Exercise complete SDK session entry points with host transport boundaries."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from native_toolchain import jdk_tool
ULTRA = ROOT / "manager/src/main/java/dev/maplesu/manager/runtime/ultra"
sys.path.insert(0, str(ROOT / "tools/specgen"))
from specgen.product import cached_jar

FIXTURES = {
    "Android.kt": '''package android.content
class ApplicationInfo(val nativeLibraryDir: String = "/host/native", val uid: Int = 110498)
class Context {
    val applicationContext get() = this
    val applicationInfo = ApplicationInfo()
    private val preferences = mutableMapOf<String, SharedPreferences>()
    fun getSharedPreferences(name: String, mode: Int) = preferences.getOrPut(name) { SharedPreferences() }
    companion object { const val MODE_PRIVATE = 0 }
}
class SharedPreferences {
    val values = mutableMapOf<String, Any?>()
    val disk = mutableMapOf<String, Any?>()
    var writes = 0
    val decisions = java.util.ArrayDeque<Boolean>()
    var afterCommit: (Map<String,String?>) -> Unit = {}
    val all: Map<String, Any?> get() = values.toMap()
    fun edit() = Editor()
    inner class Editor {
        private val changes = mutableMapOf<String, String?>()
        fun putString(key: String, value: String?): Editor { changes[key] = value; return this }
        fun commit(): Boolean {
            writes++
            changes.forEach { (key, value) -> if (value == null) values.remove(key) else values[key] = value }
            val ok = if (decisions.isEmpty()) true else decisions.removeFirst()
            if (ok) { disk.clear(); disk.putAll(values) }
            afterCommit(changes.toMap())
            return ok
        }
    }
}
''',
    "Looper.kt": '''package android.os
class Looper {
    companion object {
        private val main = Looper()
        fun myLooper(): Looper? = null
        fun getMainLooper() = main
    }
}
''',
    "Log.kt": '''package android.util
object Log { const val INFO = 4; const val WARN = 5 }
''',
    "Compatibility.kt": '''package dev.maplesu.manager.compat
import android.content.Context
fun Context.ultraPreferences(name: String, mode: Int) = getSharedPreferences(name, mode)
object StoredInputs { fun receiptBackend(value: String) = value; fun error(value: String) = value }
''',
    "Mode.kt": '''package dev.maplesu.manager.workmode
enum class WorkMode { LITE, KSU }
object ModeRuntime { var activation: Any = Any(); var active: WorkMode? = WorkMode.LITE }
''',
    "RootKeyStore.kt": '''package dev.maplesu.manager.modules
import android.content.Context
import dev.maplesu.manager.runtime.ultra.Fixture
object UltraRootKeyStore {
    fun captureOwnerMarker(context: Context): () -> Boolean = { Fixture.removalCurrent }
    fun isSuspended(context: Context) = false
}
''',
    "Hook.kt": '''package dev.maplesu.manager.runtime
import android.content.Context
import dev.maplesu.manager.runtime.ultra.Fixture
import org.json.JSONObject
data class RootExecResult(val ok: Boolean, val code: Int = 0, val output: String = "", val detail: String = "")
class HookRootExecutor {
    fun available(): Boolean { Fixture.events += "hook-available"; return Fixture.hookAvailable }
    fun run(command: String): RootExecResult {
        if (command.endsWith("boot-sdk-start")) {
            Fixture.events += "gateway-start"
            check(Fixture.preferences().all["bootstrapSubmitted"] == Fixture.boot)
            Fixture.gatewayState = 1
            return RootExecResult(true)
        }
        if (command.endsWith("boot-sdk-info")) {
            Fixture.events += "gateway-info"
            val ready = Fixture.gatewayState == 1
            val receipt = JSONObject().put("v", 1).put("bootId", Fixture.boot)
                .put("state", Fixture.gatewayState).put("error", 0)
                .put("capabilities", if (ready) Fixture.gatewayCapabilities else 0)
                .put("kernelBase", if (ready) Fixture.base else "0x0000000000000000")
                .put("key", if (ready) Fixture.gatewayKey else "")
            return RootExecResult(true, output = "MAPLESU_BOOT_SDK:$receipt")
        }
        Fixture.events += "hook-run"
        Fixture.lastHookScript = command
        return RootExecResult(Fixture.hookExitCode == 0, Fixture.hookExitCode,
            output = Fixture.hookOutput, detail = Fixture.hookDetail)
    }
    companion object {
        fun production(context: Context, timeoutMillis: Int = 30_000) = HookRootExecutor()
    }
}
''',
    "Boundaries.kt": '''package dev.maplesu.manager.runtime.ultra
import android.content.Context
import dev.maplesu.manager.workmode.ModeRuntime
import org.json.JSONArray
import org.json.JSONObject

internal object Fixture {
    const val BOOT = "11111111-2222-4333-8444-555555555555"
    const val NEXT_BOOT = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    const val base = "0xffff000000100000"
    var context = Context()
    var boot: String? = BOOT
    val events = mutableListOf<String>()
    var hookAvailable = false
    var basicsOk = false
    var ownerOk = true
    var removalCurrent = true
    var gatewayState = 0
    var gatewayCapabilities = 7
    var gatewayKey: String = "A".repeat(48)
    var legacyCredential: UltraLegacyCredential? = null
    var ownerIdentity: UltraRuntimeClient.ManagerOwnerIdentity? = UltraRuntimeClient.ManagerOwnerIdentity()
    val storedCredentials = mutableListOf<String>()
    val legacyUsed = mutableListOf<String>()
    var environment: String? = "Unknown"
    var environmentAfterSubmit: String? = "Running"
    var installReceipt = receipt("install_maplesu_environment")
    var rootUid = 0
    var preparationFailure: String? = null
    var nativeSubmissions = 0
    var submitError: Exception? = null
    var moduleError = false
    var environmentError = false
    fun preferences() = context.getSharedPreferences("maplesu-boot-sdk", 0)
    fun saveSession(submitted: Boolean = false) {
        preferences().edit().putString("session", checkNotNull(UltraBootSdkSession.create(boot, submitted)).encode()).commit()
    }
    fun reset() {
        context = Context(); boot = BOOT; events.clear(); hookAvailable = false; basicsOk = false
        ownerOk = true; removalCurrent = true; gatewayState = 0; gatewayCapabilities = 7
        gatewayKey = "A".repeat(48); legacyCredential = null
        ownerIdentity = UltraRuntimeClient.ManagerOwnerIdentity()
        storedCredentials.clear(); legacyUsed.clear()
        environment = "Unknown"; environmentAfterSubmit = "Running"
        installReceipt = receipt("install_maplesu_environment"); rootUid = 0
        preparationFailure = null; nativeSubmissions = 0; submitError = null; moduleError = false; environmentError = false; ModeRuntime.activation = Any()
    }
    fun receipt(operation: String, error: String = "OK", code: Int = 0, data: JSONObject? = null): NativeReceipt =
        checkNotNull(NativeReceipt.parse(JSONObject().put("backend", UltraRuntimeClient.BACKEND)
            .put("operation", operation).put("ok", code == 0).put("sdkError", error)
            .put("sdkErrorCode", code).put("data", data).toString()))
}
internal fun interface RootScriptRunner { fun run(script: String): SuExecResult }
internal class UltraRuntimeClient(
    private val scopes: List<() -> Boolean> = emptyList(),
    private val rootCommands: RootScriptRunner? = null,
) {
    constructor(rootCommands: RootScriptRunner) : this(emptyList(), rootCommands)
    data class ManagerOwnerIdentity(val fullUid: Int = 10498, val epoch: Int = 1, val hostInstance: String = "host")
    data class OwnerResult(val identity: ManagerOwnerIdentity?, val receipt: NativeReceipt) {
        val succeeded get() = receipt.succeeded
    }
    fun scoped(current: () -> Boolean) = UltraRuntimeClient(scopes + current, rootCommands)
    fun withLegacyCredential(credential: UltraLegacyCredential): UltraRuntimeClient {
        Fixture.legacyUsed += credential.value
        return this
    }
    private fun call(name: String, block: () -> NativeReceipt): NativeReceipt {
        Fixture.events += name
        if (!scopes.all { it() }) return NativeReceipt.bridgeFailure(name, "SDK_IDENTITY_SCOPE_CHANGED", "fixture scope changed")
        return block()
    }
    fun testBasics(kind: String) = call("basics-$kind") {
        Fixture.receipt("test_basics", if (Fixture.basicsOk) "OK" else "FIXTURE_PROBE_FAILED",
            if (Fixture.basicsOk) 0 else -1001, JSONObject().put("info", "Output addr: ${Fixture.base}"))
    }
    fun decodeText(value: String?) = value
    fun queryManagerOwnerIdentity(): OwnerResult {
        val receipt = call("owner") {
            Fixture.receipt("query_owner", if (Fixture.ownerOk) "OK" else "FIXTURE_OWNER_FAILED", if (Fixture.ownerOk) 0 else -1001)
        }
        return OwnerResult(if (receipt.succeeded) ManagerOwnerIdentity() else null, receipt)
    }
    fun environmentState() = call("environment") {
        Fixture.receipt("environment_state", if (Fixture.environmentError) "ENV_TRANSPORT" else "OK", if (Fixture.environmentError) -19914 else 0, JSONObject().put("state", Fixture.environment))
    }
    fun installEnvironment(mode: String, path: String) = call("install") {
        check(mode == "HotLoad" && path.isEmpty())
        check(UltraSdkSession.current(Fixture.context)?.installSubmitted == true)
        Fixture.nativeSubmissions++
        Fixture.environment = Fixture.environmentAfterSubmit
        Fixture.submitError?.let { throw it }
        Fixture.installReceipt
    }
    fun moduleList() = call("modules") { Fixture.receipt("module_list", if (Fixture.moduleError) "MODULE_TRANSPORT" else "OK", if (Fixture.moduleError) -19914 else 0, JSONObject().put("modules", JSONArray())) }
    companion object { const val BACKEND = "maplesu_ultra" }
}
internal class UltraLegacyCredential(val value: String, val fingerprint: String) {
    fun isCurrent(context: Context): Boolean = true
    internal fun storeVerified(context: Context, current: () -> Boolean): Boolean {
        if (!current()) return false
        Fixture.storedCredentials += value
        Fixture.legacyCredential = this
        return true
    }
    companion object {
        internal fun fromKernelClaim(value: String): UltraLegacyCredential? =
            value.takeIf { it.matches(Regex("[0-9A-Za-z]{48}")) }
                ?.let { UltraLegacyCredential(it, "fp-" + Integer.toHexString(it.hashCode())) }
        fun read(context: Context): UltraLegacyCredential? = Fixture.legacyCredential
    }
}
internal object UltraEnvironmentAutoSetup {
    fun currentBootId() = Fixture.boot
    fun blockedReason(context: Context, bootSession: Boolean): String? = null
}
internal object UltraHookAutoSetupGate {
    fun blocked(context: Context) = false
    fun note(context: Context, path: String, detail: String = "") = ""
}
internal object UltraEnvironmentProbe {
    data class Snapshot(val managerOwnerIdentity: UltraRuntimeClient.ManagerOwnerIdentity? = Fixture.ownerIdentity)
    fun currentSnapshot(context: Context? = null) = Snapshot(Fixture.ownerIdentity)
    fun invalidateAvailability() { Fixture.events += "invalidate" }
}
internal object UltraPolicyBackendDeployment {
    fun prepare(context: Context, client: UltraRuntimeClient): String? {
        Fixture.events += "prepare"
        return Fixture.preparationFailure
    }
}
internal object UltraSdkLogging { fun logSafely(level: Int, message: String) {} }
internal object UltraIdentityRecovery {
    fun uid(client: UltraRuntimeClient): Int { Fixture.events += "root"; return Fixture.rootUid }
}
internal object UltraSelfWhitelist {
    data class AuthorityResult(val succeeded: Boolean, val receipt: NativeReceipt?, val readReceipt: NativeReceipt? = null)
    fun ensureCurrentAuthority(context: Context, client: UltraRuntimeClient, current: () -> Boolean): AuthorityResult {
        Fixture.events += "whitelist"
        val receipt = if (current()) Fixture.receipt("whitelist")
        else NativeReceipt.bridgeFailure("whitelist", "SDK_IDENTITY_SCOPE_CHANGED", "fixture scope changed")
        return AuthorityResult(receipt.succeeded, receipt)
    }
    fun verifyExec(current: () -> Boolean, probe: () -> Boolean,
                   refresh: () -> Boolean): Boolean {
        if (!current()) return false
        if (probe()) return current()
        return current() && refresh() && current() && probe() && current()
    }
}
internal class UltraSuChannel {
    fun rootUid(): Int { Fixture.events += "su"; return Fixture.rootUid }
}
''',
    "SessionDirectCallTest.kt": '''package dev.maplesu.manager.runtime.ultra
import dev.maplesu.manager.workmode.ModeRuntime
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

class SessionDirectCallTest {
    private val context get() = Fixture.context
    @Before fun reset() = Fixture.reset()
    @Test fun bootstrapUsesTheActualHookDespiteAvailabilityPrediction() {
        val result = UltraSdkSession.bootstrap(context, Fixture.BOOT)
        assertTrue(result.reason, result.bound)
        assertTrue(result.submitted)
        assertEquals(listOf("gateway-info", "gateway-start", "gateway-info"), Fixture.events)
        assertEquals(Fixture.BOOT, Fixture.preferences().all["bootstrapSubmitted"])
        assertNotNull(UltraSdkSession.current(context))
    }
    @Test fun bindDoesNotProbeChannelOrKernelBase() {
        assertTrue(UltraSdkSession.bind(context, Fixture.BOOT, Fixture.base))
        assertTrue(Fixture.events.isEmpty())
        assertEquals(Fixture.BOOT, UltraSdkSession.current(context)?.bootId)
    }
    @Test fun gatewayReceiptCarriesTheBootCredentialOnlyWhenReady() {
        fun receipt(state: Int, key: String) = "MAPLESU_BOOT_SDK:" + org.json.JSONObject()
            .put("v", 1).put("bootId", Fixture.BOOT).put("state", state).put("error", 0)
            .put("capabilities", if (state == 1) 7 else 0)
            .put("kernelBase", if (state == 1) Fixture.base else "0x0000000000000000")
            .put("key", key).toString()
        val ready = UltraBootSdkGateway.parse(receipt(1, "K".repeat(48)), Fixture.BOOT)
        assertEquals("K".repeat(48), ready?.key)
        assertNull(UltraBootSdkGateway.parse(receipt(1, "K".repeat(47)), Fixture.BOOT)?.key)
        assertNull(UltraBootSdkGateway.parse(receipt(0, ""), Fixture.BOOT)?.key)
        assertFalse(ready.toString().contains("K".repeat(8)))
    }
    @Test fun bindAdoptsAReadyBootCredentialWithoutAProvisionedOwner() {
        Fixture.ownerIdentity = null
        val key = "B".repeat(48)
        assertTrue(UltraSdkSession.bind(context, Fixture.BOOT, Fixture.base, key))
        assertEquals(listOf(key), Fixture.storedCredentials)
        assertEquals(key, Fixture.legacyCredential?.value)
        UltraSdkCredentials.client(context)
        assertEquals(listOf(key), Fixture.legacyUsed)
    }
    @Test fun bindAdoptsTheCredentialWhenTheSessionAlreadyExists() {
        assertTrue(UltraSdkSession.bind(context, Fixture.BOOT, Fixture.base))
        Fixture.ownerIdentity = null
        val key = "E".repeat(48)
        assertTrue(UltraSdkSession.bind(context, Fixture.BOOT, Fixture.base, key))
        assertEquals(listOf(key), Fixture.storedCredentials)
    }
    @Test fun bindKeepsTheOwnerTransportWhenAnOwnerIsProvisioned() {
        val key = "C".repeat(48)
        assertTrue(UltraSdkSession.bind(context, Fixture.BOOT, Fixture.base, key))
        assertTrue(Fixture.storedCredentials.isEmpty())
        UltraSdkCredentials.client(context)
        assertTrue(Fixture.legacyUsed.isEmpty())
    }
    @Test fun clientUsesAnExistingVerifiedCredentialWithoutAnOwner() {
        Fixture.ownerIdentity = null
        Fixture.legacyCredential = UltraLegacyCredential("D".repeat(48), "fp")
        UltraSdkCredentials.client(context)
        assertEquals(listOf("D".repeat(48)), Fixture.legacyUsed)
    }
    @Test fun ensureDirectlySubmitsOnceForEveryInitialEnvironment() {
        for (initial in listOf("Running", "NotInstalled", "Fault", "Unknown", null)) {
            Fixture.reset(); Fixture.saveSession(); Fixture.environment = initial
            val result = UltraSdkSession.ensure(context)
            assertTrue("$initial: ${result.reason}", result.ready)
            assertTrue(result.submitted)
            assertEquals(1, Fixture.nativeSubmissions)
            assertTrue(Fixture.events.indexOf("prepare") < Fixture.events.indexOf("install"))
            assertTrue(Fixture.events.indexOf("install") < Fixture.events.indexOf("environment"))
            assertEquals(1, Fixture.events.count { it == "environment" })
            assertTrue(Fixture.events.indexOf("hook-available") > Fixture.events.indexOf("install"))
            assertFalse(Fixture.events.any { it.startsWith("basics-") || it.startsWith("gateway-") })
            assertEquals(1, Fixture.events.count { it == "root" })
            assertTrue(Fixture.events.containsAll(listOf("whitelist", "su", "modules")))
        }
    }
    @Test fun ensureIgnoresGatewayEnvironmentAbiPrediction() {
        Fixture.saveSession(); Fixture.hookAvailable = true
        Fixture.gatewayState = 1; Fixture.gatewayCapabilities = 3
        val result = UltraSdkSession.ensure(context)
        assertTrue(result.reason, result.ready)
        assertEquals(1, Fixture.nativeSubmissions)
        assertFalse(Fixture.events.any { it.startsWith("gateway-") })
    }
    @Test fun nativeFailureRetainsTheOriginalSubmissionWithoutReplay() {
        Fixture.saveSession(); Fixture.environmentAfterSubmit = "Unknown"
        Fixture.installReceipt = Fixture.receipt("install_maplesu_environment", "ERR_MODULE_NO_BOOT", -19998)
        val result = UltraSdkSession.ensure(context)
        assertFalse(result.ready)
        assertTrue(result.submitted)
        assertEquals("install_maplesu_environment", result.submission?.operation)
        assertEquals("ERR_MODULE_NO_BOOT", result.submission?.sdkError)
        assertEquals(-19998, result.submission?.sdkErrorCode)
        assertEquals(false, result.submission?.succeeded)
        assertTrue(UltraSdkSession.current(context)?.installSubmitted == true)
        assertEquals("HOTLOAD_RECONCILIATION_REQUIRED", UltraSdkSession.ensure(context).reason)
        assertEquals(1, Fixture.nativeSubmissions)
        assertEquals(1, Fixture.events.count { it == "prepare" })
    }
    @Test fun anExistingSubmissionOnlyCoordinatesTheObservedState() {
        Fixture.saveSession(submitted = true)
        assertEquals("HOTLOAD_RECONCILIATION_REQUIRED", UltraSdkSession.ensure(context).reason)
        assertEquals(0, Fixture.nativeSubmissions)
        assertFalse(Fixture.events.contains("prepare"))
        assertTrue(UltraSdkSession.current(context)?.installSubmitted == true)
    }
    @Test fun reusedUnsubmittedSessionDoesNotReplayAfterSuccessfulHotload() {
        Fixture.saveSession()
        val stale = checkNotNull(UltraSdkSession.current(context))
        assertFalse(stale.installSubmitted)
        val first = UltraSdkSession.ensure(context, stale) { true }
        assertTrue(first.ready)
        assertTrue(first.submitted)
        assertTrue(UltraSdkSession.current(context)?.installSubmitted == true)
        val second = UltraSdkSession.ensure(context, stale) { true }
        assertEquals(1, Fixture.nativeSubmissions)
        assertFalse(second.submitted)
        assertTrue(second.ready)
    }
    @Test fun reusedUnsubmittedSessionDoesNotReplayAfterUnknownNativeFailure() {
        Fixture.saveSession()
        val stale = checkNotNull(UltraSdkSession.current(context))
        Fixture.environmentAfterSubmit = "Unknown"
        Fixture.installReceipt = Fixture.receipt("install_maplesu_environment", "ERR_MODULE_NO_BOOT", -19998)
        val first = UltraSdkSession.ensure(context, stale) { true }
        assertFalse(first.ready)
        assertTrue(first.submitted)
        assertEquals(-19998, first.submission?.sdkErrorCode)
        assertTrue(UltraSdkSession.current(context)?.installSubmitted == true)
        val second = UltraSdkSession.ensure(context, stale) { true }
        assertEquals(1, Fixture.nativeSubmissions)
        assertFalse(second.submitted)
        assertFalse(second.ready)
        assertEquals("HOTLOAD_RECONCILIATION_REQUIRED", second.reason)
    }
    @Test fun aClientCanBeConstructedAndCalledWithoutASession() {
        assertNull(UltraSdkSession.current(context))
        assertTrue(UltraSdkSession.client(context).moduleList().succeeded)
        assertEquals(1, Fixture.events.count { it == "modules" })
    }
    @Test fun sessionMarkerSurvivesNullToBoundWithinTheSameBoot() {
        val marker = UltraSdkSession.captureOwnerMarker(context)
        assertTrue(marker())
        Fixture.basicsOk = true
        assertTrue(UltraSdkSession.bind(context, Fixture.BOOT, Fixture.base))
        assertTrue(marker())
    }
    @Test fun sessionMarkerStillRejectsBootOrActivationChanges() {
        val beforeBoot = UltraSdkSession.captureOwnerMarker(context)
        Fixture.boot = Fixture.NEXT_BOOT
        assertFalse(beforeBoot())
        Fixture.boot = Fixture.BOOT
        val beforeActivation = UltraSdkSession.captureOwnerMarker(context)
        ModeRuntime.activation = Any()
        assertFalse(beforeActivation())
    }
    @Test fun recoveryPreparationDoesNotUseAnOwnerReadAsAdmission() {
        Fixture.saveSession(); Fixture.ownerOk = false
        assertTrue(UltraSdkSession.prepareRecovery(context))
        assertTrue(Fixture.events.isEmpty())
    }
    @Test fun preparationFailureStillStopsTheActualInstall() {
        Fixture.saveSession(); Fixture.preparationFailure = "POLICY_BACKEND_PUBLICATION_FAILED"
        val result = UltraSdkSession.ensure(context)
        assertEquals("HOTLOAD_PREPARATION_FAILED:POLICY_BACKEND_PUBLICATION_FAILED", result.reason)
        assertEquals(0, Fixture.nativeSubmissions)
        assertFalse(UltraSdkSession.current(context)?.installSubmitted == true)
    }
    @Test fun submittedEnvironmentStillRequiresRootReadback() {
        Fixture.saveSession(); Fixture.rootUid = 2000
        val result = UltraSdkSession.ensure(context)
        assertEquals("SDK_ROOT_UNVERIFIED", result.reason)
        assertFalse(result.ready)
        assertEquals(1, Fixture.nativeSubmissions)
        assertTrue(Fixture.events.contains("modules"))
    }
    private fun storedSubmitted() = UltraSdkSession.current(context)?.installSubmitted == true
    private fun onReservation(action: () -> Unit) {
        Fixture.preferences().afterCommit = { changes ->
            if (changes["session"]?.let { org.json.JSONObject(it).optBoolean("installSubmitted") } == true) {
                Fixture.preferences().afterCommit = {}
                action()
            }
        }
    }
    @Test fun retirementAfterDurableReservationAllowsANewActivationToSubmitOnce() {
        Fixture.saveSession(); var current = true
        onReservation { current = false }
        val first = UltraSdkSession.ensure(context) { current }
        assertFalse(first.ready); assertFalse(storedSubmitted()); assertEquals(0, Fixture.nativeSubmissions)
        current = true
        assertTrue(UltraSdkSession.ensure(context) { current }.ready)
        assertEquals(1, Fixture.nativeSubmissions)
    }
    @Test fun interruptAfterReservationClearsOnlyTheKnownUnenteredSubmission() {
        Fixture.saveSession()
        onReservation { Thread.currentThread().interrupt() }
        try {
            assertFalse(UltraSdkSession.ensure(context).ready)
            assertTrue(Thread.currentThread().isInterrupted)
            assertFalse(storedSubmitted()); assertEquals(0, Fixture.nativeSubmissions)
        } finally { Thread.interrupted() }
        assertTrue(UltraSdkSession.ensure(context).ready); assertEquals(1, Fixture.nativeSubmissions)
    }
    @Test fun failedMarkerCommitThatChangedMemoryRestoresBothCopiesBeforeRetry() {
        Fixture.saveSession()
        val prefs = Fixture.preferences(); prefs.decisions.add(false); prefs.decisions.add(true)
        assertFalse(UltraSdkSession.ensure(context).ready)
        assertFalse(storedSubmitted()); assertEquals(prefs.disk["session"], prefs.all["session"])
        assertEquals(0, Fixture.nativeSubmissions)
        assertTrue(UltraSdkSession.ensure(context).ready); assertEquals(1, Fixture.nativeSubmissions)
    }
    @Test fun failedCleanupRetainsOwnershipEvenAfterMemoryHasAlreadyBeenRestored() {
        Fixture.saveSession(); var current = true
        val prefs = Fixture.preferences(); prefs.decisions.add(true); prefs.decisions.add(false)
        onReservation { current = false }
        val failed = UltraSdkSession.ensure(context) { current }
        assertTrue(failed.reason.contains("HOTLOAD_GUARD_CLEAR_FAILED"))
        assertFalse(storedSubmitted()); assertNotEquals(prefs.disk["session"], prefs.all["session"])
        current = true; prefs.decisions.add(false)
        assertFalse(UltraSdkSession.ensure(context) { current }.ready)
        assertEquals(0, Fixture.nativeSubmissions)
        assertTrue(UltraSdkSession.ensure(context) { current }.ready)
        assertEquals(1, Fixture.nativeSubmissions)
        assertEquals(prefs.disk["session"], prefs.all["session"])
    }
    @Test fun cancelledGuardStorePreservesCancellationAndReleasesTheUnenteredReservation() {
        Fixture.saveSession(); val cancelled = java.util.concurrent.CancellationException("store cancelled")
        onReservation { throw cancelled }
        assertSame(cancelled, assertThrows(java.util.concurrent.CancellationException::class.java) { UltraSdkSession.ensure(context) })
        assertFalse(storedSubmitted()); assertEquals(0, Fixture.nativeSubmissions)
        assertTrue(UltraSdkSession.ensure(context).ready); assertEquals(1, Fixture.nativeSubmissions)
    }
    @Test fun oldFailedCleanupDoesNotOverwriteANewSessionOrBlockItsOwnReconciliation() {
        Fixture.saveSession(); var current = true
        val prefs = Fixture.preferences(); prefs.decisions.add(true); prefs.decisions.add(false)
        onReservation { current = false }
        assertFalse(UltraSdkSession.ensure(context) { current }.ready)
        val replacement = org.json.JSONObject(checkNotNull(UltraBootSdkSession.create(Fixture.boot, true)).encode())
            .put("reservation", "new-reservation").toString()
        prefs.edit().putString("session", replacement).commit()
        current = true; Fixture.environment = "Running"
        val writes = prefs.writes
        assertTrue(UltraSdkSession.ensure(context) { current }.reason.contains("HOTLOAD_GUARD_CLEAR_CHANGED"))
        assertEquals(writes, prefs.writes); assertEquals(replacement, prefs.all["session"])
        assertTrue(UltraSdkSession.ensure(context) { current }.ready)
        assertEquals(writes, prefs.writes); assertEquals(replacement, prefs.all["session"])
        assertEquals(0, Fixture.nativeSubmissions)
    }
    @Test fun submittedSnapshotWithoutOwnedCleanupNeverReplaysEvenIfStorageChanged() {
        Fixture.saveSession()
        val submitted = checkNotNull(UltraBootSdkSession.create(Fixture.boot, true))
        val result = UltraSdkSession.ensure(context, submitted) { true }
        assertFalse(result.ready); assertEquals("HOTLOAD_RECONCILIATION_REQUIRED", result.reason)
        assertEquals(0, Fixture.nativeSubmissions)
    }
    @Test fun enteredSubmitWithUnknownReplyRetainsItsGuardAcrossRepeatedReads() {
        Fixture.saveSession(); Fixture.environmentAfterSubmit = "Unknown"
        Fixture.submitError = IllegalStateException("reply unknown")
        assertFalse(UltraSdkSession.ensure(context).ready)
        assertTrue(storedSubmitted()); assertEquals(1, Fixture.nativeSubmissions)
        repeat(3) { assertFalse(UltraSdkSession.ensure(context).ready) }
        assertEquals(1, Fixture.nativeSubmissions)
    }
    @Test fun enteredCancelledSubmitPreservesOriginalCancellationAndGuard() {
        Fixture.saveSession(); val cancelled = java.util.concurrent.CancellationException("submit cancelled")
        Fixture.submitError = cancelled
        assertSame(cancelled, assertThrows(java.util.concurrent.CancellationException::class.java) { UltraSdkSession.ensure(context) })
        assertTrue(storedSubmitted()); assertEquals(1, Fixture.nativeSubmissions)
        Fixture.submitError = null; assertTrue(UltraSdkSession.ensure(context).ready)
        assertEquals(1, Fixture.nativeSubmissions)
    }
    private fun preservedReceipts(result: Any): List<NativeReceipt> {
        val method = result.javaClass.methods.firstOrNull { it.name == "getReceipts" }
        assertNotNull("Boot result must preserve original readback receipts", method)
        @Suppress("UNCHECKED_CAST") return method!!.invoke(result) as List<NativeReceipt>
    }
    @Test fun failedModuleReadPreservesItsOriginalNativeReceipt() {
        Fixture.saveSession(); Fixture.moduleError = true
        val result = UltraSdkSession.ensure(context)
        assertFalse(result.ready); assertEquals("MODULE_LIST_UNVERIFIED", result.reason)
        val receipt = preservedReceipts(result).single { it.operation == "module_list" }
        assertEquals("MODULE_TRANSPORT", receipt.sdkError); assertEquals(-19914, receipt.sdkErrorCode)
        assertEquals(1, Fixture.nativeSubmissions)
    }
    @Test fun failedEnvironmentReadPreservesItsOriginalNativeReceipt() {
        Fixture.saveSession(); Fixture.environmentError = true
        val result = UltraSdkSession.ensure(context)
        assertFalse(result.ready)
        val receipt = preservedReceipts(result).single { it.operation == "environment_state" }
        assertEquals("ENV_TRANSPORT", receipt.sdkError); assertEquals(-19914, receipt.sdkErrorCode)
    }
    @Test fun rootObservationFailureStillDispatchesIndependentSdkActions() {
        Fixture.saveSession(); Fixture.rootUid = 2000
        val result = UltraSdkSession.ensure(context)
        assertFalse(result.ready); assertEquals("SDK_ROOT_UNVERIFIED", result.reason)
        assertTrue(Fixture.events.contains("whitelist")); assertTrue(Fixture.events.contains("modules"))
    }

}
''',
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--session-source", type=Path, default=ULTRA / "UltraSdkSession.kt")
    parser.add_argument("--boot-source", type=Path, default=ULTRA / "UltraBootSdkSession.kt")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    inputs = out / "inputs"
    inputs.mkdir()
    originals = [args.session_source.resolve(), args.boot_source.resolve(), ULTRA / "UltraBootSdkGateway.kt",
                 ULTRA / "UltraReceipt.kt", ULTRA / "UltraAuthorizationResult.kt", ULTRA / "UltraSuChannel.kt",
                 ULTRA / "UltraManagerRoot.kt", Path(__file__).resolve()]
    before = {str(path): sha(path) for path in originals}
    sources = []
    for source in originals[:5] + originals[6:7]:
        target = inputs / source.name
        target.write_bytes(source.read_bytes())
        sources.append(target)
    su = originals[5].read_text(encoding="utf-8-sig")
    start = su.index("data class SuExecResult(")
    end = su.index("\n}", start) + 2
    fixture_inputs = {**FIXTURES, "SuExecResult.kt": "package dev.maplesu.manager.runtime.ultra\n" + su[start:end] + "\n"}
    for name, text in fixture_inputs.items():
        target = inputs / name
        target.write_text(text, encoding="utf-8")
        sources.append(target)
    deps = [cached_jar(*item) for item in [
        ("org.jetbrains.kotlin", "kotlin-stdlib", "2.4.20"), ("org.jetbrains", "annotations", "13.0"),
        ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "1.11.0"),
        ("junit", "junit", "4.13.2"), ("org.hamcrest", "hamcrest-core", "1.3"),
        ("org.json", "json", "20240303")]]
    compiler = cached_jar("org.jetbrains.kotlin", "kotlin-compiler-embeddable", "2.4.20")
    java = str(jdk_tool())
    classes = out / "classes"
    classes.mkdir()
    cp = os.pathsep.join(map(str, [classes, *deps]))
    commands = [
        [str(java), "-Xmx256m", "-cp", os.pathsep.join(map(str, [compiler, *deps])),
         "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib", "-no-reflect", "-nowarn", "-jvm-target", "21",
         "-classpath", cp, "-d", str(classes), *map(str, sources)],
        [str(java), "-Xmx128m", "-Dfile.encoding=UTF-8", "-cp", cp, "org.junit.runner.JUnitCore",
         "dev.maplesu.manager.runtime.ultra.SessionDirectCallTest"],
    ]
    steps = []
    test_output = ""
    for label, command in zip(["compile", "test"], commands):
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=55)
        output = result.stdout + result.stderr
        (out / (label + ".log")).write_text(output, encoding="utf-8")
        steps.append({"label": label, "exitCode": result.returncode})
        print(output)
        if label == "test":
            test_output = output
        if result.returncode:
            break
    counts = None
    passed = re.search(r"OK \((\d+) tests\)", test_output)
    failed = re.search(r"Tests run: (\d+),\s+Failures: (\d+)", test_output)
    if passed:
        counts = {"tests": int(passed.group(1)), "failed": 0}
    elif failed:
        counts = {"tests": int(failed.group(1)), "failed": int(failed.group(2))}
    after = {str(path): sha(path) for path in originals}
    record = {
        "recordedAt": datetime.now(timezone.utc).isoformat(), "steps": steps, "counts": counts,
        "sourceSha256": before, "inputsUnchanged": before == after,
        "compiledInputSha256": {path.name: sha(path) for path in sources},
        "dependencySha256": {str(path): sha(Path(path)) for path in [compiler, *deps, java]},
        "productionFullFiles": [path.name for path in originals[:5] + originals[6:7]],
        "extractedDeclaration": "Complete SuExecResult from UltraSuChannel.kt; line endings normalized",
        "scope": "Complete UltraSdkSession, Credentials, BootSdkSession/Install, Gateway and NativeReceipt/authorization parser. Android preferences/clock/thread, Hook execution, native transport, preparation and post-install capability effects are fixtures. Assertions prove wrapper dispatch and marker/readback control, not actual device publication or SU.",
        "deviceAccess": False, "gradleBuild": False, "productionEdits": False,
    }
    (out / "RESULT.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"steps": steps, "counts": counts, "inputsUnchanged": before == after}))
    return result.returncode if before == after else 2


if __name__ == "__main__":
    raise SystemExit(main())
