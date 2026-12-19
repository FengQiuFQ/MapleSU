"""Run the complete production startup recovery entry with controlled Android/SDK edges."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from native_toolchain import jdk_tool
sys.path.insert(0, str(ROOT / "tools/specgen"))
from specgen.product import cached_jar


def body(text, marker):
    start = text.index(marker)
    opening = text.index("{", start)
    tokens = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]')
    depth = 0
    for token in tokens.finditer(text, opening):
        if token[0] == "{":
            depth += 1
        elif token[0] == "}":
            depth -= 1
            if depth == 0:
                return text[start:token.end()]
    raise AssertionError(marker)


def bind(path):
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--application-source", type=Path,
        default=ROOT / "manager/src/main/java/com/maplesu/core/KernelSUApplication.kt")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    generated = out / "sources"
    generated.mkdir()
    runtime = ROOT / "manager/src/main/java/dev/maplesu/manager/runtime"
    warmup = runtime / "ultra/UltraStartupWarmup.kt"
    deadline = runtime / "BoundedPageRead.kt"
    inputs = [args.application_source.resolve(), warmup, deadline, Path(__file__).resolve()]
    before = [bind(path) for path in inputs]

    def write(name, text):
        (generated / name).write_text(text, encoding="utf-8")

    method = body(inputs[0].read_text(encoding="utf-8-sig"), "    private suspend fun recoverUltraEnvironment()")
    write("KernelSUApplication.kt", '''package com.maplesu.core
import android.util.Log
import dev.maplesu.manager.workmode.ModeRuntime
import kotlinx.coroutines.ensureActive
internal class KernelSUApplication {
    companion object { const val TAG = "StartupRecoveryFixture" }
    private val ultraStartupTriggeredAt = java.util.concurrent.atomic.AtomicLong(1L)
    private val ultraRecoveryRequestedAt = java.util.concurrent.atomic.AtomicLong(1L)
    suspend fun exercise(requestedAt: Long = android.os.SystemClock.elapsedRealtime()) {
        ultraRecoveryRequestedAt.set(requestedAt)
        recoverUltraEnvironment()
    }
''' + method + "\n}\n")
    shutil.copyfile(warmup, generated / "UltraStartupWarmup.kt")
    shutil.copyfile(deadline, generated / "BoundedPageRead.kt")
    write("Android.kt", '''package android.os
object SystemClock { var now = 20_000L; fun elapsedRealtime() = now }
''')
    write("Log.kt", '''package android.util
object Log {
    val lines = mutableListOf<String>()
    fun i(tag: String, message: String): Int { lines += message; return 0 }
    fun w(tag: String, message: String, error: Throwable): Int { lines += "$message $error"; return 0 }
}
''')
    write("Mode.kt", '''package dev.maplesu.manager.workmode
import dev.maplesu.manager.workmode.detect.ModeState
enum class WorkMode { LITE, KSU }
data class Trace(val id: String, val ok: Boolean?)
data class Detection(val trace: List<Trace>, val state: ModeState)
object ModeRuntime {
    var active: WorkMode? = WorkMode.LITE
    var activation: Any = Any()
    var latestDetection: Detection? = Detection(listOf(Trace("S1", false)), ModeState.OWN)
    var detectionComplete = true
    var detectionFailure: Throwable? = null
}
''')
    write("Detect.kt", '''package dev.maplesu.manager.workmode.detect
enum class ModeState { FOREIGN_SU, OWN }
''')
    write("Quiesce.kt", '''package dev.maplesu.manager.workmode.superuser
object LiteImplantQuiesceGate { fun isBlocked() = false }
''')
    write("Switch.kt", '''package dev.maplesu.manager.workmode.ui
object WorkModeSwitchSession { const val executing = false }
''')
    write("Bootstrap.kt", '''package dev.maplesu.manager.workmode.boot
object ModeBootstrap { fun retryEnvironmentDetection() { dev.maplesu.manager.runtime.ultra.Edge.retries++ } }
''')
    write("Gate.kt", '''package com.maplesu.core
object ModeComponentIds { const val APP_ULTRA_AUTOPAIR = "fixture.autopair" }
object ModeGateFormat { enum class Reason { NOT_APPLICABLE } }
object ModeGate { fun allow(id: String) {}; fun skip(id: String, reason: ModeGateFormat.Reason) {} }
''')
    write("Install.kt", '''package dev.maplesu.manager.installer
enum class InstallTargetMode { ULTRA }
object InstallerServiceClient {
    fun lastTaskId(context: Any): String? = "fixture-task"
    fun installTargetOf(context: Any, task: String) = InstallTargetMode.ULTRA
}
''')
    write("Deployment.kt", '''package dev.maplesu.manager.runtime
object RuntimeDeployment { fun resumeBootSdk(context: Any) { dev.maplesu.manager.runtime.ultra.Edge.resumes++ } }
object DurableLog { fun journal(context: Any?, step: String, message: String, attemptId: String? = null) {} }
''')
    write("SdkEdges.kt", '''package dev.maplesu.manager.runtime.ultra
import dev.maplesu.manager.runtime.PageReadDeadline
import java.util.concurrent.TimeoutException
object Edge {
    var probes = 0; var setups = 0; var publishers = 0; var pairs = 0
    var identities = 0; var retries = 0; var resumes = 0; var maintenance = 0
    var suspended = false; var paired = false
    var beforeProbe: () -> Unit = {}; var beforeSetup: () -> Unit = {}
    var observedPublisherDeadline: Long? = null
    var setupFailure: Throwable? = null
    fun reset() {
        probes=0;setups=0;publishers=0;pairs=0;identities=0;retries=0;resumes=0;maintenance=0
        suspended=false;paired=false;beforeProbe={};beforeSetup={};observedPublisherDeadline=null;setupFailure=null
    }
    fun publisher() {
        observedPublisherDeadline = PageReadDeadline.currentNanos()
        if (Thread.currentThread().isInterrupted) throw java.util.concurrent.CancellationException("SDK_INTERRUPTED")
        if (observedPublisherDeadline?.let { it-System.nanoTime() <= 0L } == true)
            throw TimeoutException("SDK_PAGE_DEADLINE_EXPIRED")
        publishers++
    }
}
object UltraEnvironmentProbe {
    enum class State { Running, Unknown }
    data class Snapshot(val rootAvailable: Boolean = false, val state: State = State.Unknown,
        val managerOwnerIdentity: Any? = null)
    fun refresh(context: Any, force: Boolean) { Edge.probes++; Edge.beforeProbe() }
    fun currentSnapshot(context: Any) = Snapshot()
}
object UltraSdkCredentials {
    fun suspended(context: Any) = Edge.suspended
    fun captureOwnerMarker(context: Any): () -> Boolean = { true }
    fun client(context: Any) = Client()
}
class Client {
    fun moduleList() = Receipt()
    fun installedEnvironmentVersion() = Receipt()
    fun suUidProfiles() = Profiles()
    fun queryManagerOwnerIdentity() = Owner()
}
class Receipt { val succeeded = true; fun array(name: String): List<Any>? = emptyList(); fun string(name: String): String? = "fixture-version" }
class Profiles { val ok = true }
class Owner { val identity: Any? = null }
object UltraEnvironmentAutoSetup {
    data class Result(val installed: Boolean, val reason: String, val installationFailed: Boolean = false)
    fun currentBootId(): String? = "fixture-current-boot"
    fun hasPostBootUltraSwitchRecovery(context: Any) = false
    fun hasVerifiedUltraIdentity(context: Any) = true
    fun ensure(context: Any): Result {
        Edge.setups++
        try { Edge.beforeSetup(); Edge.publisher() }
        catch (error: Throwable) { Edge.setupFailure=error; throw error }
        return Result(true, "FIXTURE_PUBLISH_RETURNED")
    }
}
object UltraAutoPair {
    data class Result(val paired: Boolean, val state: String, val reason: String, val detail: String? = null)
    fun ensure(context: Any, maintenance: Boolean): Result { Edge.pairs++; return Result(Edge.paired, "fixture", "FIXTURE_PAIR") }
}
object UltraIdentityRecovery { fun recover(context: Any): String { Edge.identities++; return "RECOVERY_OWNER_VERIFIED" } }
object UltraSdkSession {
    data class Ready(val ready: Boolean)
    fun current(context: Any): Any? = null
    fun ensure(context: Any) = Ready(true)
    fun captureOwnerMarker(context: Any): () -> Boolean = { true }
}
object UltraSdkLogging { fun redact(value: String) = value }
object UltraPairingMaintenance { fun request(context: Any) { Edge.maintenance++ } }
''')
    write("RecoveryDeadlineIsolationTest.kt", '''package com.maplesu.core
import dev.maplesu.manager.runtime.PageReadDeadline
import dev.maplesu.manager.runtime.BoundedPageRead
import dev.maplesu.manager.runtime.ultra.Edge
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import kotlinx.coroutines.*
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
class RecoveryDeadlineIsolationTest {
    @Before fun reset() {
        Edge.reset(); android.os.SystemClock.now=20_000L
        ModeRuntime.active=WorkMode.LITE; ModeRuntime.activation=Any()
        android.util.Log.lines.clear(); Thread.interrupted()
    }
    private suspend fun recover(requestedAt: Long = android.os.SystemClock.now): Throwable? =
        runCatching { KernelSUApplication().exercise(requestedAt) }.exceptionOrNull()
    @Test fun queuedLongerThanTenSecondsStillReachesOnePublisher() = runBlocking {
        val failure = recover(1L)
        assertNull("Queue age is bookkeeping, not a whole-install admission budget: $failure", failure)
        assertEquals(1, Edge.setups); assertEquals(1, Edge.publishers)
        assertNull(Edge.observedPublisherDeadline)
    }
    @Test fun setupContinuesAfterTheFormerRequestBudgetIsSpent() = runBlocking {
        Edge.beforeSetup = {
            PageReadDeadline.currentNanos()?.let { deadline ->
                while(deadline-System.nanoTime()>0L) Thread.sleep(1)
            }
        }
        val failure = recover(android.os.SystemClock.now-9_960L)
        assertNull(failure)
        assertEquals("Elapsed startup work must not reject its single publisher", 1, Edge.publishers)
        assertNull(Edge.setupFailure)
    }
    @Test fun ordinaryRecoveryDoesNotInjectAPageDeadlineIntoPublisher() = runBlocking {
        assertNull(recover())
        assertEquals(1, Edge.publishers)
        assertNull("A startup mutation is not a page read", Edge.observedPublisherDeadline)
    }
    @Test fun anExplicitExpiredReadContextStillRejectsBeforePublication() = runBlocking {
        val failure = withContext(PageReadDeadline.context(0L)) { recover() }
        assertEquals(0, Edge.publishers)
        assertTrue(failure is java.util.concurrent.TimeoutException || Edge.setupFailure is java.util.concurrent.TimeoutException)
    }
    @Test fun realPageReadStillOwnsItsTimeoutBudget() = runBlocking {
        val failure = runCatching {
            BoundedPageRead<Unit>(15L).read("fixture-page") { awaitCancellation() }
        }.exceptionOrNull()
        assertTrue(failure is java.util.concurrent.TimeoutException)
        assertEquals("PAGE_QUERY_TIMEOUT:15ms", failure!!.message)
        assertEquals(0, Edge.publishers)
    }
    @Test fun cancellationDuringLiveObservationSkipsSetupAndPublisher() = runBlocking {
        val outer = SupervisorJob()
        val failure = try {
            runCatching { withContext(outer) {
                val recoveryJob=currentCoroutineContext().job
                Edge.beforeProbe={ recoveryJob.cancel(CancellationException("fixture lifecycle cancellation")) }
                KernelSUApplication().exercise()
            } }.exceptionOrNull()
        } finally { outer.cancel() }
        assertTrue(failure is CancellationException)
        assertEquals(1, Edge.probes); assertEquals(0, Edge.setups); assertEquals(0, Edge.publishers)
    }
    @Test fun threadInterruptionDuringLiveObservationSkipsInstallation() = runBlocking {
        var failure: Throwable? = null; var interruptPreserved=false
        try {
            Edge.beforeProbe={ Thread.currentThread().interrupt() }
            failure=recover()
            interruptPreserved=Thread.currentThread().isInterrupted
        } finally { Thread.interrupted() }
        assertTrue(failure is java.util.concurrent.CancellationException)
        assertTrue(interruptPreserved)
        assertEquals(1, Edge.probes); assertEquals(0, Edge.setups); assertEquals(0, Edge.publishers)
    }
    @Test fun setupInterruptionRetainsCancellationAndNeverPublishes() = runBlocking {
        var failure: Throwable? = null; var interruptPreserved=false
        try {
            Edge.beforeSetup={ throw InterruptedException("fixture setup interrupted") }
            failure=recover(); interruptPreserved=Thread.currentThread().isInterrupted
        } finally { Thread.interrupted() }
        assertTrue(failure is java.util.concurrent.CancellationException)
        assertTrue(interruptPreserved)
        assertEquals(1, Edge.setups); assertEquals(0, Edge.publishers)
    }
    @Test fun suspendedRecoveryPreservesWarmupAdmissionAndSkipsInstallation() = runBlocking {
        Edge.suspended=true
        assertNull(recover())
        assertEquals(0, Edge.setups); assertEquals(0, Edge.publishers); assertEquals(0, Edge.identities)
    }
    @Test fun kernelSuModePreservesWarmupAdmissionAndSkipsInstallation() = runBlocking {
        ModeRuntime.active=WorkMode.KSU
        assertNull(recover())
        assertEquals(0, Edge.setups); assertEquals(0, Edge.publishers); assertEquals(0, Edge.identities)
    }
}
''')
    coordinates = [("org.jetbrains.kotlin", "kotlin-stdlib", "2.4.20"),
        ("org.jetbrains", "annotations", "13.0"),
        ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "1.11.0"),
        ("junit", "junit", "4.13.2"), ("org.hamcrest", "hamcrest-core", "1.3")]
    dependencies = [cached_jar(*item) for item in coordinates]
    compiler = cached_jar("org.jetbrains.kotlin", "kotlin-compiler-embeddable", "2.4.20")
    java = str(jdk_tool())
    output_jar = out / "recovery-tests.jar"
    cp = os.pathsep.join(map(str, dependencies))
    commands = [("compile", [str(java), "-Xms16m", "-Xmx256m", "-XX:+UseSerialGC", "-cp",
        os.pathsep.join(map(str, [compiler, *dependencies])), "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
        "-no-stdlib", "-no-reflect", "-nowarn", "-jvm-target", "21", "-classpath", cp,
        "-d", str(output_jar), *map(str, sorted(generated.glob("*.kt")))]),
        ("test", [str(java), "-Xms16m", "-Xmx128m", "-XX:+UseSerialGC", "-cp", str(output_jar)+os.pathsep+cp,
        "org.junit.runner.JUnitCore", "com.maplesu.core.RecoveryDeadlineIsolationTest"])]
    steps=[];output=""
    for label, argv in commands:
        result=subprocess.run(argv,cwd=ROOT,capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=55)
        output=result.stdout+result.stderr
        (out/(label+".log")).write_text(output,encoding="utf-8")
        steps.append(dict(label=label,exitCode=result.returncode,argv=argv))
        print(label,result.returncode,output,flush=True)
        if result.returncode: break
    stable=before==[bind(path) for path in inputs]
    passed=len(steps)==2 and all(step["exitCode"]==0 for step in steps) and stable
    ok=re.search(r"OK \((\d+) tests?\)",output)
    failed=re.search(r"Tests run: (\d+),\s+Failures: (\d+)",output)
    record=dict(schema="maplesu-startup-recovery-deadline-isolation/1",utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        passed=passed,tests=int(ok[1]) if ok else int(failed[1]) if failed else None,
        failures=0 if ok else int(failed[2]) if failed else None,inputs=before,inputsUnchanged=stable,steps=steps,
        generated=[bind(path) for path in sorted(generated.glob("*.kt"))],
        boundary="Complete extracted production KernelSUApplication.recoverUltraEnvironment; full real UltraStartupWarmup and PageReadDeadline/BoundedPageRead. Android clock/log, mode observations, Owner/SDK/native transport, setup installer and publisher are controlled edge fixtures. Publisher count proves original entry reaches that edge once, not actual native publication or device recovery. No Gradle, APK, native SDK build or device operations.")
    (out/"RESULT.json").write_text(json.dumps(record,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    return 0 if passed else 1

if __name__=="__main__": raise SystemExit(main())
