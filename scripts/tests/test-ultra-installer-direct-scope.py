"""Run the complete production Installer public entry with explicit SDK and storage boundaries."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess

ROOT = Path(__file__).resolve().parents[2]
HELPER = Path(__file__).with_name("test-ultra-probe-direct-observation.py")
helpers = runpy.run_path(str(HELPER))
block, jdk_tool, cached_jar = (helpers[name] for name in ("block", "jdk_tool", "cached_jar"))

TESTS = r'''package dev.maplesu.manager.runtime.ultra
import android.content.Context
import dev.maplesu.manager.runtime.PageReadDeadline
import dev.maplesu.manager.modules.UltraRootKeyStore
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.superuser.LiteImplantQuiesceGate
import dev.maplesu.manager.workmode.ui.WorkModeSwitchSession
import java.util.concurrent.CancellationException
import org.junit.Assert.*
import org.junit.Before
import org.junit.After
import org.junit.Test

class UltraInstallerDirectScopeTest {
 private val context = Context()
 @Before fun reset() {
  Thread.interrupted(); Fixture.reset(); ModeRuntime.activation = Any()
  UltraRootKeyStore.current = true; LiteImplantQuiesceGate.blocked = false; WorkModeSwitchSession.executing = false
 }
 @After fun cleanup() { Thread.interrupted() }
 private fun install(intent: UltraEnvironmentInstaller.Intent = UltraEnvironmentInstaller.Intent.InstallToBundledBuild,
  client: UltraRuntimeClient = UltraRuntimeClient()) = UltraEnvironmentInstaller.install(context, client, intent)
 private fun count(value: String) = Fixture.calls.count { it == value }
 private fun success(outcome: UltraEnvironmentInstaller.Outcome) {
  assertTrue(outcome.summary, outcome.ok); assertTrue(outcome.summary, outcome.verified)
  assertEquals(1, count("install")); assertEquals("fixture-build", outcome.buildId)
 }
 @Test fun failedOwnerQueryWithoutLegacyDoesNotSuppressRealInstall() {
  Fixture.ownerFail = true; Fixture.ownerPresent = false
  success(install()); assertEquals(0, count("owner"))
 }
 @Test fun absentOwnerWithoutLegacyDoesNotSuppressRealInstall() {
  Fixture.ownerPresent = false
  success(install()); assertEquals(0, count("owner"))
 }
 @Test fun changingOwnerObservationDoesNotInsertAdmissionQueries() {
  Fixture.changeOwnerEveryQuery = true
  success(install()); assertEquals(0, count("owner"))
 }
 @Test fun selectedLegacyChannelDoesNotRereadPersistentIdentityBeforeInstall() {
  success(install(client = UltraRuntimeClient("selected-legacy")))
  assertEquals(0, count("legacy-read")); assertEquals(0, count("owner"))
 }
 @Test fun native19999RemainsOriginalFailureAfterExactlyOneSubmission() {
  Fixture.installError = "FIXTURE_RUNTIME_NOT_STARTED"; Fixture.installCode = -19999
  val outcome = install(); assertFalse(outcome.ok); assertFalse(outcome.verified)
  assertEquals("FIXTURE_RUNTIME_NOT_STARTED", outcome.sdkError); assertEquals(-19999, outcome.sdkErrorCode)
  assertEquals("fixture-native-reason", outcome.reason); assertTrue(outcome.submissionUnknown)
  assertEquals(1, count("install")); assertEquals(0, count("verify")); assertEquals(0, count("whitelist"))
 }
 @Test fun missingNativeReplyRemainsUnknownWithoutReplay() {
  Fixture.missingReply = true
  val outcome = install(); assertFalse(outcome.ok); assertTrue(outcome.submissionUnknown)
  assertEquals("MAPLESU_BRIDGE_UNPARSEABLE", outcome.sdkError)
  assertEquals(1, count("install")); assertEquals(0, count("verify"))
 }
 @Test fun exceptionAfterSubmissionRemainsUnknownWithoutReplay() {
  Fixture.throwAfterSubmission = true
  val outcome = install(); assertFalse(outcome.ok); assertTrue(outcome.submissionUnknown)
  assertEquals("EXCEPTION", outcome.sdkError); assertEquals(1, count("install"))
 }
 @Test fun successfulInstallKeepsReadbackPersistenceAuthorityWhitelistAndRefresh() {
  success(install())
  assertEquals(listOf("prepare", "install", "verify", "persist", "authority-init", "authority-migrate", "whitelist", "refresh"), Fixture.calls)
 }
 @Test fun failedReadbackNeverPersistsOrInitializesAuthority() {
  Fixture.verify = false
  val outcome = install(); assertTrue(outcome.ok); assertFalse(outcome.verified)
  assertTrue(outcome.detail!!, outcome.detail.startsWith("UNVERIFIED:FIXTURE_VERIFY_FAILED"))
  assertEquals(1, count("install")); assertEquals(1, count("verify"))
  for (stage in listOf("persist", "authority-init", "authority-migrate", "whitelist", "refresh")) assertEquals(stage, 0, count(stage))
 }
 @Test fun failedAuthorityRemainsUnverifiedAfterSuccessfulInstall() {
  Fixture.authority = false
  val outcome = install(); assertTrue(outcome.ok); assertFalse(outcome.verified)
  assertTrue(outcome.detail!!, outcome.detail.startsWith("UNVERIFIED:AUTHORITY:"))
  assertEquals(1, count("install")); assertEquals(1, count("persist")); assertEquals(1, count("authority-init"))
  assertEquals(0, count("authority-migrate")); assertEquals(0, count("whitelist")); assertEquals(1, count("refresh"))
 }
 @Test fun upgradeWhitelistFailureRemainsUnverified() {
  Fixture.whitelist = false
  val outcome = install(UltraEnvironmentInstaller.Intent.UpgradeToBundledBuild)
  assertTrue(outcome.ok); assertFalse(outcome.verified); assertEquals(1, count("install"))
  assertTrue(outcome.detail!!, outcome.detail.startsWith("UNVERIFIED:AUTHORIZATION:"))
 }
 @Test fun reuseRunningPreservesReadOnlyReuseSemantics() {
  val outcome = install(UltraEnvironmentInstaller.Intent.ReuseRunning)
  assertTrue(outcome.summary, outcome.ok); assertTrue(outcome.verified)
  assertEquals(listOf("environment", "whitelist", "refresh"), Fixture.calls)
 }
 @Test fun softwareRefreshKeepsItsNativeModeAndPostVerification() {
  success(install(UltraEnvironmentInstaller.Intent.RefreshToBundledBuild))
  assertEquals(listOf("Refresh"), Fixture.installModes); assertEquals(1, count("verify")); assertEquals(1, count("persist"))
 }
 @Test fun scopeChangesDuringPreparationPreventSubmission() {
  for (kind in listOf("boot", "activation", "removal", "quiesce", "switch", "interrupt")) {
   reset(); Fixture.afterPrepare = { when (kind) {
    "boot" -> Fixture.boot = "new-boot"
    "activation" -> ModeRuntime.activation = Any()
    "removal" -> UltraRootKeyStore.current = false
    "quiesce" -> LiteImplantQuiesceGate.blocked = true
    "switch" -> WorkModeSwitchSession.executing = true
    "interrupt" -> Thread.currentThread().interrupt()
   } }
   val outcome = install(); assertFalse(kind + outcome.summary, outcome.ok); assertEquals(kind, 0, count("install"))
  }
 }
 @Test fun expiredDeadlineAndInterruptedQueueSubmitNoWork() {
  val expired = PageReadDeadline.onWorker(System.nanoTime() - 1L) { install() }
  assertFalse(expired.ok); assertEquals("INSTALL_QUEUE_DEADLINE_EXCEEDED", expired.sdkError)
  assertEquals(0, count("install")); assertEquals(0, count("prepare"))
  reset(); Thread.currentThread().interrupt()
  val cancelled = install(); assertFalse(cancelled.ok); assertEquals("INSTALL_QUEUE_INTERRUPTED", cancelled.sdkError)
  assertEquals(0, count("install")); assertEquals(0, count("prepare"))
 }
 @Test fun deadlineExpiringDuringPreparationStillPreventsSubmission() {
  val deadline = System.nanoTime() + 20_000_000L
  Fixture.afterPrepare = { while (System.nanoTime() < deadline) Thread.onSpinWait() }
  val outcome = PageReadDeadline.onWorker(deadline) { install() }
  assertFalse(outcome.ok); assertEquals(0, count("install"))
 }
 @Test fun preparationCancellationRemainsCancellationBeforeAnySubmission() {
  Fixture.cancelPreparation = true
  try { install(); fail("Expected preparation cancellation") }
  catch (error: UltraInstallPreparationCancelled) { assertEquals("fixture-cancel", error.cancellation.message) }
  assertEquals(0, count("install")); assertEquals(0, count("verify"))
 }
 @Test fun scopeChangeAfterSubmissionReturnsUnverifiedWithoutReplay() {
  Fixture.afterInstall = { Fixture.boot = "next-boot" }
  val outcome = install(); assertTrue(outcome.ok); assertFalse(outcome.verified)
  assertEquals("UNVERIFIED:INSTALL_BOOT_CHANGED", outcome.detail)
  assertEquals(1, count("install")); assertEquals(0, count("verify")); assertEquals(0, count("persist"))
 }
 private fun whileQueued(change: () -> Unit, client: UltraRuntimeClient = UltraRuntimeClient()): UltraEnvironmentInstaller.Outcome {
  val field = UltraEnvironmentInstaller::class.java.getDeclaredField("installLock").apply { isAccessible = true }
  val lock = field.get(null) as java.util.concurrent.locks.ReentrantLock
  val result = java.util.concurrent.atomic.AtomicReference<UltraEnvironmentInstaller.Outcome>()
  val failure = java.util.concurrent.atomic.AtomicReference<Throwable>()
  lock.lock()
  val worker = Thread { try { result.set(install(client = client)) } catch (error: Throwable) { failure.set(error) } }
  try {
   worker.start()
   val deadline = System.nanoTime() + 3_000_000_000L
   while (!lock.hasQueuedThread(worker) && worker.isAlive && System.nanoTime() < deadline) Thread.yield()
   assertTrue("request must reach the real installation lock", lock.hasQueuedThread(worker))
   change()
  } finally { lock.unlock() }
  worker.join(3000)
  assertFalse("queued worker completed", worker.isAlive)
  failure.get()?.let { throw AssertionError("queued worker failed", it) }
  return checkNotNull(result.get())
 }
 @Test fun queuedActivationChangeRetiresTheOriginalRequestBeforePreparation() {
  val outcome = whileQueued({ ModeRuntime.activation = Any() })
  assertFalse(outcome.ok); assertEquals("INSTALL_MODE_CHANGED", outcome.reason)
  assertEquals(emptyList<String>(), Fixture.calls)
 }
 @Test fun queuedKnownBootChangeRetiresTheOriginalRequestBeforePreparation() {
  val outcome = whileQueued({ Fixture.boot = "queued-next-boot" })
  assertFalse(outcome.ok); assertEquals("INSTALL_BOOT_CHANGED", outcome.reason)
  assertEquals(emptyList<String>(), Fixture.calls)
 }
 @Test fun queuedInstallationGenerationChangeDoesNotRebindTheOldRequest() {
  val outcome = whileQueued({ UltraRootKeyStore.generation++ })
  assertFalse(outcome.ok); assertEquals("INSTALL_IDENTITY_CHANGED", outcome.reason)
  assertEquals(emptyList<String>(), Fixture.calls)
 }
 @Test fun queuedOriginalClientSourceRetirementSubmitsNoNewRequest() {
  val source = java.util.concurrent.atomic.AtomicBoolean(true)
  val outcome = whileQueued({ source.set(false) }, UltraRuntimeClient().scoped(source::get))
  assertFalse(outcome.ok); assertEquals("INSTALL_IDENTITY_CHANGED", outcome.reason)
  assertEquals(emptyList<String>(), Fixture.calls)
 }
 @Test fun initiallyRetiredOriginalClientSubmitsNoPreparationOrInstall() {
  val outcome = install(client = UltraRuntimeClient().scoped { false })
  assertFalse(outcome.ok); assertEquals("INSTALL_IDENTITY_CHANGED", outcome.reason)
  assertEquals(emptyList<String>(), Fixture.calls)
 }
 @Test fun missingBootObservationDoesNotSuppressTheRealInstall() {
  Fixture.boot = null; success(install())
 }
 @Test fun transientMissingBootDuringPreparationDoesNotSuppressTheRealInstall() {
  Fixture.afterPrepare = { Fixture.boot = null }; success(install())
 }
 @Test fun newlyAvailableBootDuringPreparationDoesNotRetireAnUnknownOrigin() {
  Fixture.boot = null; Fixture.afterPrepare = { Fixture.boot = "available-boot" }; success(install())
 }
 @Test fun modernUpgradeReadbackKeepsTheSelectedLegacyClientSource() {
  val source = java.util.concurrent.atomic.AtomicBoolean(true)
  Fixture.beforeVerify = { source.set(false) }
  val outcome = install(UltraEnvironmentInstaller.Intent.UpgradeToBundledBuild,
   UltraRuntimeClient("selected-legacy").scoped(source::get))
  assertTrue(outcome.ok); assertFalse(outcome.verified)
  assertEquals(false, Fixture.verifySourceCurrent); assertEquals(1, count("install"))
  assertEquals(0, count("verify")); assertEquals(0, count("persist"))
  assertEquals("UNVERIFIED:INSTALL_IDENTITY_CHANGED", outcome.detail)
 }
 @Test fun legacyFreshProbeKeepsTheSelectedOriginalSourceBeforeDispatch() {
  val source = java.util.concurrent.atomic.AtomicBoolean(true)
  Fixture.beforeFresh = { source.set(false) }
  val outcome = install(UltraEnvironmentInstaller.Intent.UpgradeToBundledBuild,
   UltraRuntimeClient("selected-legacy").scoped(source::get))
  assertTrue(outcome.ok); assertFalse(outcome.verified); assertEquals(1, count("install"))
  assertEquals(0, count("fresh")); assertEquals(0, count("verify")); assertEquals(0, count("persist"))
 }
 @Test fun finalRefreshKeepsTheOriginalSourceBeforeDispatch() {
  val source = java.util.concurrent.atomic.AtomicBoolean(true)
  Fixture.beforeRefresh = { source.set(false) }
  val outcome = install(client = UltraRuntimeClient().scoped(source::get))
  assertTrue(outcome.ok); assertFalse(outcome.verified); assertEquals(1, count("install"))
  assertEquals(0, count("refresh")); assertEquals("UNVERIFIED:INSTALL_IDENTITY_CHANGED", outcome.detail)
 }
 @Test fun pendingAndUnknownNativeInstallRemainOriginalAndNeverReplayAfterSourceRetirement() {
  for ((error, code) in listOf("EINPROGRESS" to -115, "PENDING" to -115, "MAPLESU_BRIDGE_UNPARSEABLE" to -1000)) {
   reset(); val source = java.util.concurrent.atomic.AtomicBoolean(true)
   Fixture.installError = error; Fixture.installCode = code; Fixture.afterInstall = { source.set(false) }
   val outcome = install(client = UltraRuntimeClient().scoped(source::get))
   assertFalse(outcome.ok); assertFalse(outcome.verified); assertTrue(outcome.submissionUnknown)
   assertEquals(error, outcome.sdkError); assertEquals(code, outcome.sdkErrorCode)
   assertEquals("fixture-native-reason", outcome.reason)
   assertEquals(1, count("install")); assertEquals(0, count("verify"))
  }
 }

}
'''

BOUNDARY = r'''package dev.maplesu.manager.runtime.ultra
import android.content.Context
import org.json.JSONObject
import java.util.concurrent.CancellationException
object Fixture {
 val calls = mutableListOf<String>(); val installModes = mutableListOf<String>()
 var boot: String? = "fixture-boot"; var ownerPresent = true; var ownerFail = false; var changeOwnerEveryQuery = false
 var installError = "OK"; var installCode = 0; var missingReply = false; var throwAfterSubmission = false
 var verify = true; var authority = true; var whitelist = true; var cancelPreparation = false
 var afterPrepare: (() -> Unit)? = null; var afterInstall: (() -> Unit)? = null
 var epoch = 1L
 var beforeVerify: (() -> Unit)? = null; var beforeFresh: (() -> Unit)? = null; var beforeRefresh: (() -> Unit)? = null
 var verifySourceCurrent: Boolean? = null
 fun reset() {
  beforeVerify = null; beforeFresh = null; beforeRefresh = null; verifySourceCurrent = null
  calls.clear(); installModes.clear(); boot = "fixture-boot"; ownerPresent = true; ownerFail = false; changeOwnerEveryQuery = false
  installError = "OK"; installCode = 0; missingReply = false; throwAfterSubmission = false
  verify = true; authority = true; whitelist = true; cancelPreparation = false; afterPrepare = null; afterInstall = null; epoch = 1L
 }
 fun receipt(operation: String, error: String = "OK", code: Int = 0, data: JSONObject = JSONObject()) =
  checkNotNull(NativeReceipt.parse(JSONObject().put("backend", "maplesu_ultra").put("operation", operation)
   .put("ok", error == "OK" && code == 0).put("sdkError", error).put("sdkErrorCode", code)
   .put("reason", "fixture-native-reason").put("data", data).toString()))
}
class UltraRuntimeClient(val legacyCredentialFingerprint: String? = null, private val sourceCurrent: () -> Boolean = { true }) {
 companion object { const val BACKEND = "maplesu_ultra" }
 data class ManagerOwnerIdentity(val fullUid: Int, val epoch: Long, val hostInstance: String)
 data class ManagerOwnerIdentityResult(val identity: ManagerOwnerIdentity?)
 fun scopeCurrent() = sourceCurrent()
 fun scoped(current: () -> Boolean) = UltraRuntimeClient(legacyCredentialFingerprint) { scopeCurrent() && current() }
 fun queryManagerOwnerIdentity(): ManagerOwnerIdentityResult {
  Fixture.calls += "owner"; if (Fixture.changeOwnerEveryQuery) Fixture.epoch++
  return ManagerOwnerIdentityResult(if (Fixture.ownerPresent && !Fixture.ownerFail) ManagerOwnerIdentity(10001, Fixture.epoch, "ab".repeat(16)) else null)
 }
 fun environmentState(): NativeReceipt { Fixture.calls += "environment"; return Fixture.receipt("get_environment_state", data = JSONObject().put("state", "Running")) }
 fun installEnvironment(mode: String, exploit: String): NativeReceipt {
  Fixture.calls += "install"; Fixture.installModes += mode; Fixture.afterInstall?.invoke()
  if (Fixture.throwAfterSubmission) throw IllegalStateException("fixture-after-submission")
  return if (Fixture.missingReply) NativeReceipt.bridgeFailure("install_maplesu_environment", "MAPLESU_BRIDGE_UNPARSEABLE", "fixture-no-reply")
   else Fixture.receipt("install_maplesu_environment", Fixture.installError, Fixture.installCode)
 }
}
object UltraEnvironmentAutoSetup { fun currentBootId() = Fixture.boot }
class UltraLegacyCredential(val fingerprint: String) {
 companion object { fun read(context: Context): UltraLegacyCredential? { Fixture.calls += "legacy-read"; return null } }
 fun isCurrent(context: Context) = true
}
object UltraPolicyBackendDeployment {
 fun prepare(context: Context, client: UltraRuntimeClient): String? {
  Fixture.calls += "prepare"; if (Fixture.cancelPreparation) throw CancellationException("fixture-cancel")
  Fixture.afterPrepare?.invoke(); return null
 }
}
object UltraInstalledIdentityProbe {
 fun normalizeSha(value: String?) = value
 fun readAndVerify(context: Context, client: UltraRuntimeClient): IdentityObservation {
  Fixture.beforeVerify?.invoke(); Fixture.verifySourceCurrent = client.scopeCurrent()
  if (!client.scopeCurrent()) return IdentityObservation(InstalledIdentity.unknown(), IdentityVerification(false, "FIXTURE_READBACK_SCOPE_CHANGED", null))
  Fixture.calls += "verify"
  return IdentityObservation(InstalledIdentity("ab".repeat(32), "/fixture/helper", 7L, null, Fixture.boot, Source.Readback),
   IdentityVerification(Fixture.verify, if (Fixture.verify) null else "FIXTURE_VERIFY_FAILED", "fixture-build"))
 }
 fun persist(context: Context, identity: InstalledIdentity): Boolean { Fixture.calls += "persist"; return true }
}
object UltraSelfWhitelist {
 data class Result(val inList: Boolean, val added: Boolean, val alreadyPresent: Boolean, val attempted: Boolean,
  val listVerified: Boolean, val failure: String? = null) {
  val succeeded get() = inList && listVerified && failure == null
  val summary get() = "fixture-whitelist:$succeeded"
 }
 fun onEnvironmentInstalled(context: Context, client: UltraRuntimeClient, current: () -> Boolean): Result {
  Fixture.calls += "whitelist"; return Result(Fixture.whitelist, true, false, true, Fixture.whitelist, if (Fixture.whitelist) null else "FIXTURE_WHITELIST_FAILED")
 }
}
object UltraEnvironmentProbe {
 fun refresh(context: Context, expectedCurrent: () -> Boolean = { true }) { Fixture.beforeRefresh?.invoke(); if (expectedCurrent()) Fixture.calls += "refresh" }
 fun observeFresh(context: Context, expectedCurrent: () -> Boolean = { true }) { Fixture.beforeFresh?.invoke(); if (expectedCurrent()) Fixture.calls += "fresh" }
}
object UltraAuthorization { class Scope(val client: UltraRuntimeClient, val current: () -> Boolean, val authority: () -> Boolean) }
object UltraSdkLogging { fun redact(value: String?) = value.orEmpty() }
class UltraAuthorizationResult { companion object { fun parse(value: JSONObject?): UltraAuthorizationResult? = null } }
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--source-root", type=Path)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    runtime = ROOT / "manager/src/main/java/dev/maplesu/manager/runtime"
    ultra = runtime / "ultra"
    installer = args.source_root / "UltraEnvironmentInstaller.kt" if args.source_root else ultra / "UltraEnvironmentInstaller.kt"
    inputs = [installer, runtime / "BoundedPageRead.kt", runtime / "AuthorizationTransactionLock.kt",
        ultra / "UltraEnvironmentAction.kt", ultra / "UltraEnvironmentIdentity.kt", ultra / "UltraReceipt.kt",
        ultra / "UltraSuChannel.kt", ultra / "UltraSdkSession.kt"]
    digests = {str(p.resolve()): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    receipt, channel, identity, session = [(ultra / name).read_text(encoding="utf-8-sig") for name in
        ("UltraReceipt.kt", "UltraSuChannel.kt", "UltraEnvironmentIdentity.kt", "UltraSdkSession.kt")]
    fixtures = {
        "Context.kt": "package android.content\nopen class Context { val applicationContext get() = this }\n",
        "Log.kt": "package android.util\nobject Log { fun w(tag: String, message: String): Int = 0; fun i(tag: String, message: String): Int = 0 }\n",
        "Mode.kt": "package dev.maplesu.manager.workmode\nobject ModeRuntime { var activation: Any = Any() }\n",
        "Quiesce.kt": "package dev.maplesu.manager.workmode.superuser\nobject LiteImplantQuiesceGate { var blocked = false; fun isBlocked() = blocked }\n",
        "Switch.kt": "package dev.maplesu.manager.workmode.ui\nobject WorkModeSwitchSession { var executing = false }\n",
        "Key.kt": "package dev.maplesu.manager.modules\nimport android.content.Context\nobject UltraRootKeyStore { var current = true; var generation = 0; fun captureOwnerMarker(context: Context): () -> Boolean { val expected = generation; return { current && generation == expected } } }\n",
        "StoredInputs.kt": "package dev.maplesu.manager.compat\nobject StoredInputs { fun receiptBackend(value: String) = value; fun error(value: String) = value }\n",
        "NativeReceipt.kt": "package dev.maplesu.manager.runtime.ultra\nimport org.json.*\nimport java.net.URLEncoder\n" + block(receipt, "data class NativeReceipt(") + "\n" + receipt[receipt.index("internal fun receiptErrorName("):receipt.index("/** The five outcomes")],
        "IdentityTypes.kt": "package dev.maplesu.manager.runtime.ultra\n" + identity[identity.index("enum class Source"):identity.index("object UltraInstalledIdentityProbe")],
        "SuExecResult.kt": "package dev.maplesu.manager.runtime.ultra\n" + block(channel, "data class SuExecResult("),
        "Credentials.kt": "package dev.maplesu.manager.runtime.ultra\nimport android.content.Context\nimport dev.maplesu.manager.workmode.ModeRuntime\nobject UltraSdkCredentials {\nfun client(context: Context) = UltraRuntimeClient()\n" + block(block(session, "internal object UltraSdkCredentials"), "fun captureOwnerMarker(") + "\n}\n",
        "Authority.kt": '''package dev.maplesu.manager.runtime.authorization
import android.content.Context
import dev.maplesu.manager.runtime.ultra.*
object SuperuserControl {
 data class Result(val succeeded: Boolean, val code: String? = null, val detail: String = "")
 fun initializeForInstallationIfAbsent(context: Context, scope: UltraAuthorization.Scope): Result {
  Fixture.calls += "authority-init"; return Result(Fixture.authority, if (Fixture.authority) null else "FIXTURE_AUTHORITY_FAILED")
 }
 fun migrate(context: Context, scope: UltraAuthorization.Scope): Result { Fixture.calls += "authority-migrate"; return Result(true) }
}
''',
        "DiagBoundary.kt": "package dev.maplesu.manager.runtime\nimport android.content.Context\nobject DurableLog { fun journal(context: Context, step: String, message: String, attemptId: String? = null) {} }\n",
        "GateBoundary.kt": "package dev.maplesu.manager.runtime.ultra\nimport android.content.Context\ninternal object UltraHookAutoSetupGate { fun blocked(context: Context) = false; fun note(context: Context, path: String, detail: String = \"\") = \"\" }\n",
        "SdkStorageBoundary.kt": BOUNDARY,
        "UltraInstallerDirectScopeTest.kt": TESTS,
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
        "-classpath", cp, "-d", classes, *inputs[:4], *generated],
        [jdk_tool(), "-Xmx128m", "-XX:+UseSerialGC", "-Xint", "-Dfile.encoding=UTF-8", "-cp", cp, "org.junit.runner.JUnitCore",
        "dev.maplesu.manager.runtime.ultra.UltraInstallerDirectScopeTest"]]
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
        runnerSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), helperSha256=hashlib.sha256(HELPER.read_bytes()).hexdigest(),
        tests=len(re.findall(r"@Test\s+fun\s+", TESTS)), completeProductionInstaller=True,
        publicProductionContextEntry=True, sdkStorageIdentityReadbackAuthorityAreFixtures=True,
        productionDeadlineLockAndMarker=True, deviceAccess=False, gradleUsed=False,
        commands=[list(map(str, command)) for command in commands])
    (out / "result.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    print(log)
    print(json.dumps({key: value for key, value in record.items() if key not in {"commands", "sourceSha256", "generatedSha256"}}, indent=2))
    return 0 if record["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
