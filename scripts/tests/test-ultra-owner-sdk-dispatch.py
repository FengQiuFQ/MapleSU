"""Replay the real current-Owner detector before optional Root/health succeeds."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tools/specgen")]
from native_toolchain import jdk_tool
from specgen.product import cached_jar


def body(text, marker):
    start = text.index(marker)
    opening = text.index("{", start)
    tokens = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]')
    depth = 0
    for token in tokens.finditer(text, opening):
        depth += (token[0] == "{") - (token[0] == "}")
        if depth == 0:
            return text[start:token.end()]
    raise AssertionError(marker)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--production-root", type=Path, default=ROOT)
    parser.add_argument("--kotlin-version", default="2.4.20", help="Host compiler override only")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    generated = out / "sources"
    generated.mkdir()
    production = args.production_root.resolve()
    main = production / "manager/src/main/java/dev/maplesu/manager/workmode"
    sources = [main / "WorkMode.kt", *[main / "detect" / name for name in (
        "DetectionFacts.kt", "DetectionRules.kt", "ModeState.kt", "RecoveryReadiness.kt",
        "Probes.kt", "ModeDetector.kt", "EnvironmentDetectionProjection.kt")],
        main / "detect/probes/UltraEnvironmentAdapter.kt",
        *[ROOT / "manager/src/test/java/dev/maplesu/manager/workmode/detect" / name for name in (
            "UltraOwnerSdkDispatchTest.kt", "UltraColdStartDetectorTest.kt", "ForeignKsuDetectionTest.kt")]]
    settings_path = production / "manager/src/main/java/com/maplesu/core/ui/screen/settings/UltraEnvironmentSettings.kt"
    root_path = production / "manager/src/main/java/dev/maplesu/manager/runtime/RootManagement.kt"
    repository_path = production / "manager/src/main/java/com/maplesu/core/data/repository/SuperUserRepositoryImpl.kt"
    settings = settings_path.read_text(encoding="utf-8-sig")
    fixtures = {
        "Schema.kt": """package dev.maplesu.manager.workmode.control.schema
import dev.maplesu.manager.workmode.WorkMode
class InstalledFile
class SwitchHeadView
data class ModeEntry(val suffix:String, val settingsRevision:Long=0, val snapshot:String?=null)
data class ModesFile(val last:String?=null, val sharedRevision:Long=0, val modes:List<ModeEntry> = emptyList())
fun ModesFile.currentMode():WorkMode? = null
object SwitchHeadViewCodec { fun parse(value:String):SwitchHeadView = error("Unexpected Root control read") }
""",
        "Codec.kt": """package dev.maplesu.manager.workmode.control
object ControlJsonCodec { inline fun <reified T> decodeOrNull(value:String):T? = error("Unexpected Root control read") }
""",
        "Android.kt": """package android.content
open class Context { val applicationContext:Context get() = this }
""",
        "Process.kt": """package android.os
object Process { fun myUid() = 10401 }
""",
        "Ultra.kt": """package dev.maplesu.manager.runtime.ultra
object UltraEnvironmentProbe {
 enum class State { Running, NotInstalled, Fault, Unknown, NoKey }
 data class Snapshot(val state:State=State.Unknown, val managerOwnerIdentity:UltraRuntimeClient.ManagerOwnerIdentity?=null,
  val kernelRootVerified:Boolean=false, val legacyCredentialFingerprint:String?=null)
 var current=Snapshot()
 fun currentSnapshot(c:android.content.Context):Snapshot = current
 fun observeFresh(c:android.content.Context,priorOwnerObservation:Snapshot?=null):Snapshot = error("Unexpected native probe")
 fun observeFreshIdentity(c:android.content.Context):Snapshot = error("Unexpected native probe")
}
class UltraRuntimeClient { data class ManagerOwnerIdentity(val fullUid:Int, val epoch:Long, val hostInstance:String) }
object UltraEnvironmentUpgrade { fun installedKernelKnown(c:android.content.Context) = false }
object UltraSdkCredentials {
 var suspended=false;var hook=false
 fun suspended(c:android.content.Context) = suspended
 fun hookWithoutSdk(c:android.content.Context) = hook
}
""",
        "Hook.kt": """package dev.maplesu.manager.runtime
object HookRootExecutor { fun production(c:android.content.Context) = this; fun available() = false }
""",
        "Outcome.kt": """package dev.maplesu.manager.workmode.detect
import dev.maplesu.manager.workmode.WorkMode
enum class EnvironmentVerdict { KSU_NORMAL, NOT_INSTALLED, INHERITED, ULTRA, UNKNOWN }
data class Trigger(val code:String)
data class EnvironmentCheckOutcome(val verdict:EnvironmentVerdict, val mode:WorkMode?, val snapshot:Any?=null,
 val ultraOwnerIdentity:Any?=null, val bootId:String="current-boot", val code:String="fixture",
 val detail:String="", val inherited:Boolean=false, val probes:List<String> = emptyList(),
 val trigger:Trigger?=null, val elapsedMillis:Long=0)
""",
    }
    root = root_path.read_text(encoding="utf-8-sig")
    fixtures["RootRoute.kt"] = """package dev.maplesu.manager.runtime
import dev.maplesu.manager.workmode.WorkMode
object RootManagement {
""" + root[root.index("    internal fun startRouted("):root.index("\n    fun openShell(")] + "\n}\n"
    fixtures["RepositoryRoute.kt"] = """package com.maplesu.core.data.repository
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.ModeRuntime
class AppInfo
class SuperUserModeUnresolvedException:IllegalStateException()
object ModeBootstrap { var probes=0; fun detectAfterRootGranted(c:Any,delayMillis:Long) { probes++ } }
class RepositoryRoute {
 val ksuApp=Any(); var sdkCalls=0; var ksuCalls=0
 val nativeError=IllegalStateException("sdkErrorCode=-19999;errno=71")
 private suspend fun loadLiteAppList():Result<Pair<List<AppInfo>,List<Int>>> { sdkCalls++; return Result.failure(nativeError) }
 private suspend fun loadKsuAppList():Result<Pair<List<AppInfo>,List<Int>>> { ksuCalls++; error("Unexpected KSU") }
 suspend fun read() = readAppList()
""" + body(repository_path.read_text(encoding="utf-8-sig"), "    private suspend fun readAppList()") + "\n}\n"
    fixtures["ModeRuntime.kt"] = """package dev.maplesu.manager.workmode
object ModeRuntime { var active:WorkMode?=null;var activation:Any=Any() }
"""
    fixtures["EntryRouteRegression.kt"] = """package dev.maplesu.manager.workmode.detect
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.runtime.RootManagement
import com.maplesu.core.data.repository.RepositoryRoute
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
class EntryRouteRegression {
 @Test fun selectedOwnerActuallyDispatchesTheRepositoryAndShell() = runBlocking {
  val result=DetectionRules.decide(DetectionFacts(LocalFacts("boot",0),lite=LiteFacts(managerOwnerBound=true)))
  ModeRuntime.active=result.state.activeMode
  val repository=RepositoryRoute()
  assertSame(repository.nativeError,repository.read().exceptionOrNull())
  assertEquals(1,repository.sdkCalls);assertEquals(0,repository.ksuCalls)
  var dispatches=0
  val original=IllegalStateException("SDK_ROOT_RECEIPT:-19914")
  val actual=assertThrows(IllegalStateException::class.java) {
   RootManagement.startRouted(ModeRuntime.active,false,openSdk={dispatches++;throw original},openKsu={error("Unexpected KSU")})
  }
  assertSame(original,actual);assertEquals(1,dispatches)
 }
}
"""
    label_marker = ("internal enum class EnvironmentStateLabel" if "internal enum class EnvironmentStateLabel" in settings
                    else "private fun envStateLabelRes(")
    labels = settings[settings.index(label_marker):settings.index("@Composable\nprivate fun envTagColorsMiuix")]
    installed_getter = settings[settings.index("    internal val installationKnown:"):settings.index("    private var observationDetail")]
    fixtures["SettingsLabels.kt"] = """package com.maplesu.core.ui.screen.settings
import dev.maplesu.manager.runtime.ultra.UltraEnvironmentProbe
import dev.maplesu.manager.runtime.ultra.UltraSdkCredentials
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import org.junit.Assert.*
import org.junit.Test
object R { object string { const val jailbreak_mode=1;const val ui_d_env_state_running=2
 const val ui_d_env_state_not_installed=3;const val ui_d_env_state_fault=4;const val ui_d_env_state_unknown=5
 const val home_environment_cached_title=6 } }
class UltraEnvironmentPanel(val state:UltraEnvironmentProbe.State,
 val jailbreakRuntime:Boolean=false,val versionObservedNow:Boolean=false) {
 private val context=android.content.Context()
 private val panelActivation=ModeRuntime.activation
""" + installed_getter + "}\n" + labels + """
class SettingsOwnerLabelRegression {
 private fun panel(state:UltraEnvironmentProbe.State,installed:Boolean):UltraEnvironmentPanel {
  ModeRuntime.activation=Any();ModeRuntime.active=if(installed)WorkMode.LITE else null
  UltraEnvironmentProbe.current=UltraEnvironmentProbe.Snapshot()
  UltraSdkCredentials.suspended=false;UltraSdkCredentials.hook=false
  return UltraEnvironmentPanel(state)
 }
 @Test fun installedIdentityDoesNotBecomeAbsentWhenUserspaceIsMissing() {
  for(state in listOf(UltraEnvironmentProbe.State.NotInstalled,UltraEnvironmentProbe.State.Unknown,UltraEnvironmentProbe.State.NoKey)) {
   val current=panel(state,true)
   assertEquals(state.name,R.string.home_environment_cached_title,envStateLabelRes(current))
   assertEquals(state,current.state)
  }
 }
 @Test fun currentFaultStillWinsAndAbsentIdentityStillShowsAbsence() {
  assertEquals(R.string.ui_d_env_state_fault,envStateLabelRes(panel(UltraEnvironmentProbe.State.Fault,true)))
  assertEquals(R.string.ui_d_env_state_not_installed,envStateLabelRes(panel(UltraEnvironmentProbe.State.NotInstalled,false)))
 }
 @Test fun retiredPanelDoesNotInheritANewActivation() {
  val retired=panel(UltraEnvironmentProbe.State.NotInstalled,true)
  assertTrue(retired.installationKnown)
  ModeRuntime.activation=Any()
  assertFalse(retired.installationKnown)
  assertTrue(UltraEnvironmentPanel(UltraEnvironmentProbe.State.Unknown).installationKnown)
 }
 @Test fun removedOwnerAndExplicitSuspensionRetireInstallationPresentation() {
  val current=panel(UltraEnvironmentProbe.State.Unknown,false)
  val owner=UltraRuntimeClient.ManagerOwnerIdentity(10401,8,"ab".repeat(16))
  UltraEnvironmentProbe.current=UltraEnvironmentProbe.Snapshot(managerOwnerIdentity=owner)
  assertTrue(current.installationKnown)
  UltraEnvironmentProbe.current=UltraEnvironmentProbe.Snapshot()
  assertFalse(current.installationKnown)
  UltraEnvironmentProbe.current=UltraEnvironmentProbe.Snapshot(managerOwnerIdentity=owner.copy(fullUid=110401))
  assertFalse(current.installationKnown)
  ModeRuntime.active=WorkMode.LITE
  assertTrue(current.installationKnown)
  UltraSdkCredentials.suspended=true;assertFalse(current.installationKnown)
  UltraSdkCredentials.suspended=false;UltraSdkCredentials.hook=true;assertFalse(current.installationKnown)
  UltraSdkCredentials.hook=false;ModeRuntime.active=WorkMode.KSU;assertFalse(current.installationKnown)
 }
}
"""
    for name, text in fixtures.items():
        path = generated / name
        path.write_text(text, encoding="utf-8")
        sources.append(path)
    inputs = [*sources, settings_path, root_path, repository_path]
    before = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    deps = [cached_jar(*item) for item in [
        ("org.jetbrains.kotlin", "kotlin-stdlib", args.kotlin_version),
        ("org.jetbrains", "annotations", "13.0"),
        ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "1.11.0"),
        ("junit", "junit", "4.13.2"), ("org.hamcrest", "hamcrest-core", "1.3")]]
    compiler = cached_jar("org.jetbrains.kotlin", "kotlin-compiler-embeddable", args.kotlin_version)
    cp = os.pathsep.join(map(str, deps))
    jar = out / "tests.jar"
    java = str(jdk_tool())
    commands = [
        ("compile", [java, "-Xmx256m", "-cp", os.pathsep.join(map(str, [compiler, *deps])),
            "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib", "-no-reflect", "-nowarn",
            "-jvm-target", "17", "-classpath", cp, "-d", str(jar), *map(str, sources)]),
        ("test", [java, "-Xmx128m", "-cp", str(jar) + os.pathsep + cp, "org.junit.runner.JUnitCore",
            "dev.maplesu.manager.workmode.detect.UltraOwnerSdkDispatchTest",
            "dev.maplesu.manager.workmode.detect.UltraColdStartDetectorTest",
            "dev.maplesu.manager.workmode.detect.ForeignKsuDetectionTest",
            "dev.maplesu.manager.workmode.detect.EntryRouteRegression",
            "com.maplesu.core.ui.screen.settings.SettingsOwnerLabelRegression"]),
    ]
    steps = []
    output = ""
    for label, command in commands:
        result = subprocess.run(command, cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace", timeout=55)
        output = result.stdout + result.stderr
        (out / (label + ".log")).write_text(output, encoding="utf-8")
        steps.append(dict(phase=label, exitCode=result.returncode, argv=command))
        print(label, result.returncode, output, flush=True)
        if result.returncode:
            break
    stable = before == {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    ok = re.search(r"OK \((\d+) tests?\)", output)
    receipt = dict(passed=bool(ok) and stable, inputsUnchanged=stable, sources=before, steps=steps,
        hostKotlinVersion=args.kotlin_version, settingsLabelSource=label_marker,
        boundary="Complete production detector, rules, facts and mode mapping. Probe inputs are controlled; optional Root/control storage is a throwing boundary. No SDK native operation, APK rendering or device success is inferred.")
    (out / "RESULT.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
