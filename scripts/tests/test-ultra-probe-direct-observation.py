"""Compile the complete production Probe against explicit Android and SDK boundary fixtures."""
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
sys.path.insert(0, str(ROOT / "tools/specgen"))
from specgen.product import cached_jar


def block(source, marker):
    start = source.index(marker)
    opening = source.index("{", start)
    tokens = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]')
    depth = 0
    for token in tokens.finditer(source, opening):
        if token[0] == "{":
            depth += 1
        elif token[0] == "}":
            depth -= 1
            if depth == 0:
                return source[start:token.end()]
    raise AssertionError("Unclosed production declaration: " + marker)


TESTS = r'''package dev.maplesu.manager.runtime.ultra
import android.content.Context
import dev.maplesu.manager.modules.UltraRootKeyStore
import dev.maplesu.manager.workmode.*
import dev.maplesu.manager.workmode.detect.probes.FreshIdentityBoundary
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.*
import org.junit.Before
import org.junit.After
import org.junit.Test

class UltraProbeDirectObservationTest {
 private val context = Context()
 @Before fun reset() {
  Thread.interrupted(); ModeRuntime.active = WorkMode.LITE; ModeRuntime.activation = ModeActivation()
  Fixture.reset(); UltraRootKeyStore.current = true
  UltraEnvironmentProbe.publishSnapshot(UltraEnvironmentProbe.Snapshot(detail = "retained-before-read"))
 }
 @After fun cleanup() { Thread.interrupted() }
 private fun observe() = UltraEnvironmentProbe.observeFresh(context)
 private fun submittedAll() = assertEquals(listOf("owner", "environment", "root", "owner"), Fixture.calls)
 private fun noRoot(observed: UltraEnvironmentProbe.Snapshot) {
  assertFalse(observed.rootAvailable); assertFalse(observed.kernelRootVerified)
 }
 private fun rawSnapshot(): UltraEnvironmentProbe.Snapshot {
  val field = UltraEnvironmentProbe::class.java.getDeclaredField("snapshots").apply { isAccessible = true }
  return (field.get(null) as MutableStateFlow<*>).value as UltraEnvironmentProbe.Snapshot
 }
 private fun change(kind: String) { when (kind) {
  "boot" -> Fixture.boot = "changed-boot"
  "activation" -> ModeRuntime.activation = ModeActivation()
  "removal" -> UltraRootKeyStore.current = false
  else -> error(kind)
 } }
 private fun noBoot(legacy: Boolean) {
  Fixture.initialOwner = null; Fixture.confirmedOwner = null; Fixture.rootProof = false
  Fixture.legacy = if (legacy) UltraLegacyCredential("retained-legacy") else null
  Fixture.environmentError = "ERR_MODULE_NO_BOOT"; Fixture.environmentCode = -19998
  Fixture.rootError = "ERR_MODULE_NO_BOOT"; Fixture.rootCode = -19998
  Fixture.initialOwnerError = "ERR_MODULE_NO_BOOT"; Fixture.confirmationError = "ERR_MODULE_NO_BOOT"
 }
 @Test fun freshHomeReadSettlesRetainedLegacyNoBootAsNotInstalled() {
  noBoot(true)
  assertNull(FreshIdentityBoundary(context).observe().fingerprint)
  assertEquals(listOf("owner"), Fixture.calls)
 }
 @Test fun freshIdentityDoesNotLetAHistoricalKeyOverrideTheCurrentNoBootReply() {
  noBoot(true)
  val observed = UltraEnvironmentProbe.observeFreshIdentity(context)
  assertEquals(UltraEnvironmentProbe.State.NotInstalled, observed.state)
  assertTrue(observed.kernelChannelAbsent)
  assertTrue(observed.detail.orEmpty().contains("ERR_MODULE_NO_BOOT;sdkErrorCode=-19998"))
  assertFalse(observed.sdkChannelAvailable)
  assertEquals(listOf("owner"), Fixture.calls)
 }
 @Test fun freshHomeReadKeepsLegacyHealthSeparateFromTheCurrentNoBootReply() {
  noBoot(true); Fixture.environmentError = "OK"; Fixture.environmentCode = 0
  Fixture.rootError = "OK"; Fixture.rootCode = 0
  assertNull(FreshIdentityBoundary(context).observe().fingerprint)
  assertEquals(listOf("owner"), Fixture.calls)
 }
 @Test fun freshHomeReadKeepsKnownCarrierAndInstallInFlightUnresolved() {
  for (inFlight in listOf(false, true)) {
   reset(); noBoot(true)
   if (inFlight) Fixture.installing = true else Fixture.installedCarrier = true
   val error = runCatching { FreshIdentityBoundary(context).observe() }.exceptionOrNull()
   assertTrue(error?.message.orEmpty(), error?.message?.startsWith("ULTRA_RECOVERY_PROBE_UNKNOWN") == true)
   assertEquals(listOf("owner", "owner", "environment", "legacy-root"), Fixture.calls)
  }
 }
 @Test fun freshHomeReadKeepsSingleNoBootAndTransportFailureUnresolved() {
  noBoot(true); Fixture.installedCarrier = true; Fixture.rootError = "ERR_ACCESS_DENIED"; Fixture.rootCode = -13
  val error = runCatching { FreshIdentityBoundary(context).observe() }.exceptionOrNull()
  assertTrue(error?.message.orEmpty(), error?.message?.startsWith("ULTRA_RECOVERY_PROBE_UNKNOWN") == true)
  assertEquals(listOf("owner", "owner", "environment", "legacy-root"), Fixture.calls)
 }
 @Test fun freshHomeReadRetainsBusyOwnerWhileReconcilingTheActualNoBootReplies() {
  noBoot(true); Fixture.initialOwnerError = "MAPLESU_SDK_BUSY"
  assertNull(FreshIdentityBoundary(context).observe().fingerprint)
  assertEquals(listOf("owner", "owner", "environment", "legacy-root"), Fixture.calls)
  val observed = UltraEnvironmentProbe.currentSnapshot()
  assertEquals(UltraEnvironmentProbe.State.NotInstalled, observed.state)
  assertTrue(observed.ownerProbeDetail.orEmpty().contains("MAPLESU_SDK_BUSY"))
  assertEquals(-19998, checkNotNull(NativeReceipt.parse(observed.rootProbeDetail)).sdkErrorCode)
  noRoot(observed)
 }
 @Test fun freshHomeReadStopsReconciliationWhenItsScopeChanges() {
  for (kind in listOf("boot", "activation", "removal")) {
   reset(); noBoot(true); Fixture.installedCarrier = true; Fixture.afterOwner = { count -> if (count == 2) change(kind) }
   val error = runCatching { FreshIdentityBoundary(context).observe() }.exceptionOrNull()
   assertEquals("ULTRA_PROBE_SCOPE_CHANGED", error?.message)
   assertEquals(listOf("owner", "owner"), Fixture.calls)
  }
 }
 @Test fun definiteNoBootWithRetainedLegacySettlesAsNotInstalled() {
  noBoot(true)
  val observed = observe(); noRoot(observed)
  assertEquals(listOf("owner", "environment", "legacy-root"), Fixture.calls)
  assertEquals(UltraEnvironmentProbe.State.NotInstalled, observed.state)
  assertTrue(observed.kernelChannelAbsent)
  assertNull(UltraEnvironmentProbe.recoveryFingerprint(observed.state, false, observed.kernelRootVerified,
   observed.kernelChannelAbsent, observed.detail, observed.managerOwnerIdentity != null))
  assertEquals(-19998, checkNotNull(NativeReceipt.parse(observed.rootProbeDetail)).sdkErrorCode)
 }
 @Test fun definiteNoBootWithoutOwnerSettlesAsNotInstalled() {
  noBoot(false)
  val observed = observe(); noRoot(observed); submittedAll()
  assertEquals(UltraEnvironmentProbe.State.NotInstalled, observed.state)
  assertTrue(observed.kernelChannelAbsent); assertFalse(observed.sdkChannelAvailable)
 }
 @Test fun knownCarrierOrInstallInFlightKeepsMissingChannelUnresolved() {
  for (legacy in listOf(false, true)) for (inFlight in listOf(false, true)) {
   reset(); noBoot(legacy)
   if (inFlight) Fixture.installing = true else Fixture.installedCarrier = true
   val observed = observe(); noRoot(observed)
   assertEquals(UltraEnvironmentProbe.State.Unknown, observed.state)
   assertEquals(-19998, checkNotNull(NativeReceipt.parse(observed.rootProbeDetail)).sdkErrorCode)
  }
 }
 @Test fun oneMissingChannelReplyDoesNotEraseAnUnresolvedOperation() {
  for (legacy in listOf(false, true)) {
   reset(); noBoot(legacy); Fixture.rootError = "ERR_ACCESS_DENIED"; Fixture.rootCode = -13
   assertEquals(UltraEnvironmentProbe.State.Unknown, observe().state)
   reset(); noBoot(legacy); Fixture.environmentError = "MAPLESU_SDK_DEADLINE_EXCEEDED"; Fixture.environmentCode = -110
   assertEquals(UltraEnvironmentProbe.State.Unknown, observe().state)
  }
 }
 @Test fun absentOwnerWithoutLegacyStillRunsEnvironmentRootAndConfirmation() {
  Fixture.initialOwner = null; Fixture.confirmedOwner = null; Fixture.rootProof = false
  val observed = observe(); submittedAll(); noRoot(observed)
  assertEquals(UltraEnvironmentProbe.State.Running, observed.state)
  assertTrue(observed.sdkChannelAvailable); assertNotNull(observed.rootProbeDetail)
  assertNull(observed.managerOwnerIdentity)
 }
 @Test fun failedOwnerQueryWithoutLegacyStillRunsEnvironmentRootAndConfirmation() {
  Fixture.initialOwnerError = "FIXTURE_OWNER_QUERY_FAILED"; Fixture.initialOwner = null
  Fixture.confirmedOwner = null; Fixture.rootProof = false
  val observed = observe(); submittedAll(); noRoot(observed)
  assertEquals(UltraEnvironmentProbe.State.Running, observed.state)
  assertTrue(observed.sdkChannelAvailable)
  assertTrue(observed.ownerProbeDetail.orEmpty().contains("FIXTURE_OWNER_QUERY_FAILED"))
 }
 @Test fun missingInitialOwnerNeverClaimsRootFromAProofOrLaterConfirmation() {
  Fixture.initialOwner = null
  val observed = observe(); submittedAll(); noRoot(observed)
  assertEquals(Fixture.owner, observed.managerOwnerIdentity)
  assertTrue(observed.sdkChannelAvailable); assertEquals(UltraEnvironmentProbe.State.Running, observed.state)
 }
 @Test fun softwareHookSuspensionAndRecoveryPredictionsDoNotSuppressFreshReads() {
  for (kind in listOf("hook", "suspended", "blocked")) {
   reset()
   when (kind) { "hook" -> Fixture.hook = true; "suspended" -> Fixture.suspended = true; "blocked" -> Fixture.blocked = true }
   val observed = observe(); submittedAll()
   assertEquals(UltraEnvironmentProbe.State.Running, observed.state)
   assertTrue(kind, observed.rootAvailable)
  }
 }
 @Test fun matchingOwnerProofAndActualReceiptsPublishReadiness() {
  val observed = observe(); submittedAll()
  assertEquals(UltraEnvironmentProbe.State.Running, observed.state)
  assertTrue(observed.rootAvailable); assertTrue(observed.sdkChannelAvailable)
  assertEquals(Fixture.owner, observed.managerOwnerIdentity); assertNull(observed.rootProbeDetail)
  assertEquals(observed, rawSnapshot())
 }
 @Test fun successfulRootEnvelopeWithoutOwnerProofNeverGrantsRoot() {
  Fixture.rootProof = false
  val observed = observe(); submittedAll(); noRoot(observed)
  assertEquals(UltraEnvironmentProbe.State.Running, observed.state)
  assertNotNull(observed.rootProbeDetail)
 }
 @Test fun changedConfirmationNeverGrantsReadiness() {
  Fixture.confirmedOwner = Fixture.owner.copy(epoch = 8L)
  val observed = observe(); submittedAll(); noRoot(observed)
  assertEquals(Fixture.confirmedOwner, observed.managerOwnerIdentity)
  assertFalse(observed.sdkChannelAvailable); assertEquals(UltraEnvironmentProbe.State.Unknown, observed.state)
 }
 @Test fun failedConfirmationRetainsTheSuccessfulEnvironmentWithoutGrantingRoot() {
  Fixture.confirmationError = "FIXTURE_CONFIRM_FAILED"; Fixture.confirmedOwner = null
  val observed = observe(); submittedAll(); noRoot(observed)
  assertTrue(observed.sdkChannelAvailable); assertEquals(UltraEnvironmentProbe.State.Running, observed.state)
  assertEquals(Fixture.owner, observed.managerOwnerIdentity)
  assertTrue(observed.ownerProbeDetail.orEmpty().contains("FIXTURE_CONFIRM_FAILED"))
 }
 @Test fun runtime19999IsRetainedAfterActualEnvironmentAndRootCalls() {
  Fixture.rootError = "FIXTURE_RUNTIME_NOT_STARTED"; Fixture.rootCode = -19999; Fixture.rootProof = false
  val observed = observe(); submittedAll(); noRoot(observed)
  val receipt = checkNotNull(NativeReceipt.parse(observed.rootProbeDetail))
  assertEquals(-19999, receipt.sdkErrorCode); assertEquals("FIXTURE_RUNTIME_NOT_STARTED", receipt.sdkError)
  assertEquals("fixture-root-reason", receipt.reason)
 }
 @Test fun diagnosticsRedactsTheExistingReceiptWithoutDispatchingSdkWork() {
  val key = "A".repeat(48)
  Fixture.environmentError = key; Fixture.environmentCode = -17
  val observed = observe()
  val calls = Fixture.calls.toList()
  val diagnostic = UltraEnvironmentProbe.diagnostics(observed)
  assertEquals(calls, Fixture.calls)
  assertTrue(diagnostic.contains("environment.rawReceipt="))
  assertTrue(diagnostic.contains("<REDACTED-KEY>"))
  assertFalse(diagnostic.contains(key))
 }
 @Test fun changesAfterOwnerReadStopLaterOperationsAndDoNotPublish() {
  for (kind in listOf("boot", "activation", "removal")) {
   reset(); val previous = rawSnapshot(); Fixture.afterOwner = { count -> if (count == 1) change(kind) }
   val observed = observe(); noRoot(observed)
   assertEquals(listOf("owner"), Fixture.calls)
   assertEquals("ULTRA_PROBE_SCOPE_CHANGED", observed.detail); assertEquals(previous, rawSnapshot())
  }
 }
 @Test fun changesAfterEnvironmentReadStopLaterOperationsAndDoNotPublish() {
  for (kind in listOf("boot", "activation", "removal")) {
   reset(); val previous = rawSnapshot(); Fixture.afterEnvironment = { change(kind) }
   val observed = observe(); noRoot(observed)
   assertEquals(listOf("owner", "environment"), Fixture.calls)
   assertEquals("ULTRA_PROBE_SCOPE_CHANGED", observed.detail); assertEquals(previous, rawSnapshot())
  }
 }
 @Test fun changesAfterRootReadStopConfirmationAndDoNotPublish() {
  for (kind in listOf("boot", "activation", "removal")) {
   reset(); val previous = rawSnapshot(); Fixture.afterRoot = { change(kind) }
   val observed = observe(); noRoot(observed)
   assertEquals(listOf("owner", "environment", "root"), Fixture.calls)
   assertEquals("ULTRA_PROBE_SCOPE_CHANGED", observed.detail); assertEquals(previous, rawSnapshot())
  }
 }
 @Test fun changesAfterConfirmationDoNotPublishMeasuredReadiness() {
  for (kind in listOf("boot", "activation", "removal")) {
   reset(); val previous = rawSnapshot(); Fixture.afterOwner = { count -> if (count == 2) change(kind) }
   val observed = observe(); submittedAll(); noRoot(observed)
   assertEquals("ULTRA_PROBE_SCOPE_CHANGED", observed.detail); assertEquals(previous, rawSnapshot())
  }
 }
 @Test fun preexistingInterruptionSubmitsNoSdkWork() {
  Thread.currentThread().interrupt()
  val observed = observe(); noRoot(observed)
  assertEquals("ULTRA_PROBE_SCOPE_CHANGED", observed.detail); assertEquals(emptyList<String>(), Fixture.calls)
 }
 @Test fun absentOwnerWithLegacyStillUsesTheLegacyRootReceipt() {
  Fixture.initialOwner = null; Fixture.legacy = UltraLegacyCredential("legacy-fingerprint")
  val observed = observe()
  assertEquals(listOf("owner", "environment", "legacy-root"), Fixture.calls)
  assertTrue(observed.rootAvailable); assertEquals("legacy-fingerprint", observed.legacyCredentialFingerprint)
  assertNull(observed.managerOwnerIdentity)
 }
 @Test fun legacyRootFailureKeepsTheOriginalReceipt() {
  Fixture.initialOwner = null; Fixture.legacy = UltraLegacyCredential("legacy-fingerprint")
  Fixture.rootError = "FIXTURE_RUNTIME_NOT_STARTED"; Fixture.rootCode = -19999
  val observed = observe(); noRoot(observed)
  assertEquals(listOf("owner", "environment", "legacy-root"), Fixture.calls)
  assertEquals(-19999, checkNotNull(NativeReceipt.parse(observed.rootProbeDetail)).sdkErrorCode)
 }
 @Test fun missingBootStillQueriesTheActualEnvironment() {
  Fixture.boot = null
  val observed = observe(); submittedAll()
  assertEquals(UltraEnvironmentProbe.State.Running, observed.state); assertTrue(observed.rootAvailable)
 }
 @Test fun transientMissingBootStillCompletesTheActualEnvironmentRead() {
  Fixture.afterOwner = { if (it == 1) Fixture.boot = null }
  val observed = observe(); submittedAll()
  assertEquals(UltraEnvironmentProbe.State.Running, observed.state); assertTrue(observed.rootAvailable)
 }
 @Test fun bootBecomingAvailableDoesNotRetireTheUnknownOriginRead() {
  Fixture.boot = null; Fixture.afterOwner = { if (it == 1) Fixture.boot = "available-boot" }
  val observed = observe(); submittedAll()
  assertEquals(UltraEnvironmentProbe.State.Running, observed.state)
 }
 @Test fun refreshWithoutBootStillQueriesTheActualEnvironment() {
  Fixture.boot = null
  assertEquals(UltraEnvironmentProbe.State.Running, UltraEnvironmentProbe.refresh(context, force = true))
  submittedAll()
 }
 @Test fun freshIdentityWithoutBootStillSubmitsTheActualOwnerQuery() {
  Fixture.boot = null
  val observed = UltraEnvironmentProbe.observeFreshIdentity(context)
  assertEquals(Fixture.owner, observed.managerOwnerIdentity); assertEquals(listOf("owner"), Fixture.calls)
  assertTrue(observed.detail.orEmpty(), observed.detail.orEmpty().contains("sdkError=OK"))
 }
 @Test fun freshIdentityCallbackRechecksItsOriginalScopeBeforeActualDispatch() {
  val previous = rawSnapshot()
  Fixture.beforeOwnerDispatch = { ModeRuntime.activation = ModeActivation() }
  val observed = UltraEnvironmentProbe.observeFreshIdentity(context)
  assertEquals("ULTRA_PROBE_SCOPE_CHANGED", observed.detail)
  assertEquals(emptyList<String>(), Fixture.calls); assertEquals(previous, rawSnapshot())
 }
 @Test fun passedOriginalSourceStopsProbeBeforeAnyDispatch() {
  val previous = rawSnapshot()
  val observed = UltraEnvironmentProbe.observeFresh(context) { false }
  assertEquals("ULTRA_PROBE_SCOPE_CHANGED", observed.detail)
  assertEquals(emptyList<String>(), Fixture.calls); assertEquals(previous, rawSnapshot())
 }
 @Test fun originalSourceRetirementAfterOwnerStopsAllLaterProbeDispatch() {
  var source = true; val previous = rawSnapshot()
  Fixture.afterOwner = { if (it == 1) source = false }
  val observed = UltraEnvironmentProbe.observeFresh(context) { source }
  assertEquals("ULTRA_PROBE_SCOPE_CHANGED", observed.detail)
  assertEquals(listOf("owner"), Fixture.calls); assertEquals(previous, rawSnapshot())
 }
 @Test fun passedOriginalSourceStopsFinalRefreshBeforeAnyDispatch() {
  val previous = rawSnapshot()
  assertEquals(UltraEnvironmentProbe.State.Unknown, UltraEnvironmentProbe.refresh(context) { false })
  assertEquals(emptyList<String>(), Fixture.calls); assertEquals(previous, rawSnapshot())
 }

}
'''


BOUNDARY = r'''package dev.maplesu.manager.runtime.ultra
import android.content.Context
import org.json.JSONObject

internal object Fixture {
 val owner = UltraRuntimeClient.ManagerOwnerIdentity(10001, 7L, "ab".repeat(16))
 val calls = mutableListOf<String>()
 var boot: String? = "fixture-boot"
 var hook = false; var suspended = false; var blocked = false
 var initialOwner: UltraRuntimeClient.ManagerOwnerIdentity? = owner
 var confirmedOwner: UltraRuntimeClient.ManagerOwnerIdentity? = owner
 var initialOwnerError = "OK"; var confirmationError = "OK"
 var rootProof = true; var rootError = "OK"; var rootCode = 0
 var environmentError = "OK"; var environmentCode = 0
 var installedCarrier = false; var installing = false
 var legacy: UltraLegacyCredential? = null
 var afterOwner: ((Int) -> Unit)? = null
 var afterEnvironment: (() -> Unit)? = null
 var afterRoot: (() -> Unit)? = null
 var ownerQueries = 0
 var beforeOwnerDispatch: (() -> Unit)? = null
 fun reset() {
  calls.clear(); boot = "fixture-boot"; hook = false; suspended = false; blocked = false
  initialOwner = owner; confirmedOwner = owner; initialOwnerError = "OK"; confirmationError = "OK"
  rootProof = true; rootError = "OK"; rootCode = 0; legacy = null; ownerQueries = 0
  environmentError = "OK"; environmentCode = 0; installedCarrier = false; installing = false
  afterOwner = null; afterEnvironment = null; afterRoot = null; beforeOwnerDispatch = null
 }
 fun receipt(operation: String, error: String = "OK", code: Int = 0, data: JSONObject = JSONObject()): NativeReceipt =
  checkNotNull(NativeReceipt.parse(JSONObject().put("schemaVersion", 1).put("bridgeVersion", 1)
   .put("backend", "maplesu_ultra").put("operation", operation).put("ok", code == 0 && error == "OK")
   .put("sdkError", error).put("sdkErrorCode", code).put("reason", "fixture-root-reason").put("data", data).toString()))
}
class UltraRuntimeClient(private val sourceCurrent: () -> Boolean = { true }) {
 companion object { const val BACKEND = "maplesu_ultra" }
 data class ManagerOwnerIdentity(val fullUid: Int, val epoch: Long, val hostInstance: String)
 data class ManagerOwnerIdentityResult(val receipt: NativeReceipt, val identity: ManagerOwnerIdentity?)
 fun scopeCurrent() = sourceCurrent()
 fun scoped(current: () -> Boolean) = UltraRuntimeClient { scopeCurrent() && current() }
 fun withLegacyCredential(credential: UltraLegacyCredential) = this
 fun queryManagerOwnerIdentity(): ManagerOwnerIdentityResult {
  Fixture.beforeOwnerDispatch?.invoke()
  if (!scopeCurrent()) return ManagerOwnerIdentityResult(Fixture.receipt("query_manager_owner_identity", "SDK_IDENTITY_SCOPE_CHANGED", -1001), null)
  Fixture.calls += "owner"; Fixture.ownerQueries++
  val first = Fixture.ownerQueries == 1
  val error = if (first) Fixture.initialOwnerError else Fixture.confirmationError
  val identity = (if (first) Fixture.initialOwner else Fixture.confirmedOwner).takeIf { error == "OK" }
  val reply = ManagerOwnerIdentityResult(Fixture.receipt("query_manager_owner_identity", error,
   if (error == "OK") 0 else if (error == "ERR_MODULE_NO_BOOT") -19998 else -17), identity)
  Fixture.afterOwner?.invoke(Fixture.ownerQueries); return reply
 }
 fun environmentState(): NativeReceipt {
  if (!scopeCurrent()) return Fixture.receipt("fixture_environment", "SDK_IDENTITY_SCOPE_CHANGED", -1001)
  Fixture.calls += "environment"
  val reply = Fixture.receipt("get_maplesu_environment_state", Fixture.environmentError,
   Fixture.environmentCode, JSONObject().put("state", "Running"))
  Fixture.afterEnvironment?.invoke(); return reply
 }
 internal fun probeManagerOwnerRoot(): ManagerOwnerRootResult {
  if (!scopeCurrent()) return ManagerOwnerRootResult(Fixture.receipt("probe_manager_owner_root", "SDK_IDENTITY_SCOPE_CHANGED", -1001), null, false)
  Fixture.calls += "root"
  val reply = ManagerOwnerRootResult(Fixture.receipt("probe_manager_owner_root", Fixture.rootError, Fixture.rootCode),
   if (Fixture.rootProof) ManagerOwnerRootProof(Fixture.owner, "0000000000000001", 1L) else null, true)
  Fixture.afterRoot?.invoke(); return reply
 }
 fun runRootCommand(command: String): NativeReceipt {
  if (!scopeCurrent()) return Fixture.receipt("fixture_legacy-root", "SDK_IDENTITY_SCOPE_CHANGED", -1001)
  Fixture.calls += "legacy-root"
  return Fixture.receipt("run_root_cmd", Fixture.rootError, Fixture.rootCode, JSONObject().put("result", "0%0A"))
 }
 fun decodeText(value: String?): String? = value?.let { java.net.URLDecoder.decode(it, "UTF-8") }
 fun logPolicyScope(): String? = error("Unexpected SDK logging policy query")
 fun setLogEnabled(enabled: Boolean): NativeReceipt = error("Unexpected SDK logging write")
}
object UltraEnvironmentAutoSetup { fun currentBootId() = Fixture.boot }
object UltraEnvironmentUpgrade {
 fun installedKernelKnown(context: Context) = Fixture.installedCarrier
 val inProgress get() = Fixture.installing
}
object UltraSdkCredentials {
 fun client(context: Context): UltraRuntimeClient = error("Unexpected SDK logging client")
 fun suspended(context: Context) = Fixture.suspended
 fun hookWithoutSdk(context: Context) = Fixture.hook
}
object UltraIdentityRecovery { fun blocked(context: Context, freshIdentity: Boolean) = Fixture.blocked }
class UltraLegacyCredential(val fingerprint: String) {
 companion object { fun read(context: Context) = Fixture.legacy }
 fun isCurrent(context: Context) = Fixture.legacy === this
}
class UltraAuthorizationResult { companion object { fun parse(value: JSONObject?): UltraAuthorizationResult? = null } }
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, help="Optional frozen directory containing UltraEnvironmentProbe.kt")
    parser.add_argument("--identity-source", type=Path, help="Optional frozen EnvironmentProbesAdapter.kt")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    ultra = ROOT / "manager/src/main/java/dev/maplesu/manager/runtime/ultra"
    probe = args.source_root / "UltraEnvironmentProbe.kt" if args.source_root else ultra / "UltraEnvironmentProbe.kt"
    admission = ROOT / "manager/src/test/java/dev/maplesu/manager/runtime/ultra/UltraProbeAdmissionTest.kt"
    adapter = args.identity_source or ROOT / "manager/src/main/java/dev/maplesu/manager/workmode/detect/probes/EnvironmentProbesAdapter.kt"
    inputs = [probe, adapter, ultra / "UltraReceipt.kt", ultra / "ManagerOwnerRootResult.kt", ultra / "UltraSuChannel.kt", ultra / "UltraSdkLogging.kt", admission]
    digests = {str(p.resolve()): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    receipt = (ultra / "UltraReceipt.kt").read_text(encoding="utf-8-sig")
    channel = (ultra / "UltraSuChannel.kt").read_text(encoding="utf-8-sig")
    fixtures = {
        "Context.kt": "package android.content\nopen class Context { val applicationContext get() = this }\n",
        "Android.kt": "package android.os\nobject Process { fun myUid() = 10001 }\nobject SystemClock { fun elapsedRealtime() = System.nanoTime() / 1_000_000L }\nclass Looper { companion object { private val main = Looper(); fun myLooper(): Looper? = null; fun getMainLooper() = main } }\n",
        "Log.kt": "package android.util\nobject Log { fun w(tag: String, message: String, error: Throwable?): Int = 0; fun println(priority: Int, tag: String, message: String): Int = 0 }\n",
        "Mode.kt": "package dev.maplesu.manager.workmode\nimport kotlinx.coroutines.flow.MutableStateFlow\nenum class WorkMode { LITE, KSU }\nclass ModeActivation\nobject ModeRuntime { var active: WorkMode? = WorkMode.LITE; var activation = ModeActivation(); val detectionRevision = MutableStateFlow(0L) }\n",
        "WebUi.kt": "package dev.maplesu.manager.modules.webui\nobject ModuleWebUiSessions { data class OwnerScope(val fullUid: Int, val epoch: Long, val hostInstance: String); fun observedOwner(owner: OwnerScope) {} }\n",
        "Key.kt": "package dev.maplesu.manager.modules\nimport android.content.Context\nobject UltraRootKeyStore { var current = true; fun captureOwnerMarker(context: Context): () -> Boolean = { current } }\n",
        "StoredInputs.kt": "package dev.maplesu.manager.compat\nobject StoredInputs { fun receiptBackend(value: String) = value; fun error(value: String) = value }\n",
        "NativeReceipt.kt": "package dev.maplesu.manager.runtime.ultra\nimport org.json.*\nimport java.net.URLEncoder\n" + block(receipt, "data class NativeReceipt("),
        "SuExecResult.kt": "package dev.maplesu.manager.runtime.ultra\n" + block(channel, "data class SuExecResult("),
        "SdkBoundary.kt": BOUNDARY,
        "Identity.kt": "package dev.maplesu.manager.workmode.detect\nimport dev.maplesu.manager.runtime.ultra.UltraRuntimeClient\ndata class UltraIdentityObservation(val fingerprint: String?, val managerOwnerIdentity: UltraRuntimeClient.ManagerOwnerIdentity? = null)\n",
        "Hook.kt": "package dev.maplesu.manager.runtime\nimport android.content.Context\nclass HookRootExecutor { companion object { fun production(context: Context, timeout: Int) = HookRootExecutor() }; fun available() = false; fun run(command: String): Result = error(\"Hook fixture is not active\"); data class Result(val ok: Boolean, val output: String, val code: Int, val detail: String) }\n",
        "FreshIdentityBoundary.kt": """package dev.maplesu.manager.workmode.detect.probes
import android.content.Context
import dev.maplesu.manager.runtime.HookRootExecutor
import dev.maplesu.manager.runtime.ultra.UltraEnvironmentProbe
import dev.maplesu.manager.runtime.ultra.UltraIdentityRecovery
import dev.maplesu.manager.modules.UltraRootKeyStore
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.detect.UltraIdentityObservation
object SuReadinessProbeAdapter { const val DEFAULT_TIMEOUT_MILLIS = 1500L }
class FreshIdentityBoundary(private val context: Context) {
    private fun ksuNormal(): Boolean? = false
    fun observe() = freshUltraIdentity()
""" + block(adapter.read_text(encoding="utf-8-sig"), "private fun freshUltraIdentity()") + "\n}\n",
        "UltraProbeDirectObservationTest.kt": TESTS,
    }
    generated = []
    for name, source in fixtures.items():
        path = out / name
        path.write_text(source, encoding="utf-8")
        generated.append(path)
    dependencies = [cached_jar(*item) for item in [
        ("org.jetbrains.kotlin", "kotlin-stdlib", "2.4.20"), ("org.jetbrains", "annotations", "13.0"),
        ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "1.11.0"), ("org.json", "json", "20240303"),
        ("junit", "junit", "4.13.2"), ("org.hamcrest", "hamcrest-core", "1.3")]]
    compiler = cached_jar("org.jetbrains.kotlin", "kotlin-compiler-embeddable", "2.4.20")
    classes = out / "classes"
    classes.mkdir(exist_ok=True)
    cp = os.pathsep.join(map(str, [classes, *dependencies]))
    commands = [[jdk_tool(), "-Xmx192m", "-XX:+UseSerialGC", "-Xint", "-cp", os.pathsep.join(map(str, [compiler, *dependencies])),
        "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib", "-no-reflect", "-nowarn", "-jvm-target", "17",
        "-classpath", cp, "-d", classes, probe, ultra / "ManagerOwnerRootResult.kt", ultra / "UltraSdkLogging.kt", admission, *generated],
        [jdk_tool(), "-Xmx128m", "-XX:+UseSerialGC", "-Xint", "-Dfile.encoding=UTF-8", "-cp", cp, "org.junit.runner.JUnitCore",
        "dev.maplesu.manager.runtime.ultra.UltraProbeAdmissionTest", "dev.maplesu.manager.runtime.ultra.UltraProbeDirectObservationTest"]]
    logs = []
    result = None
    stage = "kotlin"
    for stage, command in zip(["kotlin", "junit"], commands):
        result = subprocess.run(list(map(str, command)), cwd=ROOT, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=180)
        logs.append("[" + stage + "]\n" + result.stdout + result.stderr)
        if result.returncode:
            break
    unchanged = all(hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest for path, digest in digests.items())
    log = "\n".join(logs)
    (out / "regression.log").write_text(log, encoding="utf-8")
    record = dict(passed=result.returncode == 0 and unchanged, stage=stage, exitCode=result.returncode,
        recordedAt=datetime.now(timezone.utc).isoformat(), productionInputsUnchanged=unchanged,
        sourceSha256=digests, generatedSha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in generated},
        runnerSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        tests=len(re.findall(r"@Test\s+fun\s+", TESTS)) + len(re.findall(r"@Test\s+fun\s+", admission.read_text(encoding="utf-8-sig"))),
        completeProductionProbe=True, completeProductionAdmissionTests=True,
        freshIdentityMethodExtractedFromProduction=True,
        nativeReceiptAndOwnerRootParserAreProduction=True, sdkAndroidModeStoreAndWebUiAreFixtures=True,
        deviceAccess=False, gradleUsed=False, commands=[list(map(str, command)) for command in commands])
    (out / "result.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    print(log)
    print(json.dumps({key: value for key, value in record.items() if key not in {"commands", "sourceSha256", "generatedSha256"}}, indent=2))
    return 0 if record["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
