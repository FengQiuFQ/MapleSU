"""Compile the full policy preparation entry and retain publisher failure receipts.

Android, SDK transport, module-tool assets and preference storage are host fixtures.
Receipt parsing, root completion markers and policy asset verification are production.
"""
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

ULTRA = ROOT / "manager/src/main/java/dev/maplesu/manager/runtime/ultra"
RUNTIME = ULTRA.parent

FIXTURES = {
    "Context.kt": '''package android.content
class ApplicationInfo(val nativeLibraryDir: String)
class Context(val applicationInfo: ApplicationInfo)
''',
    "BuildConfig.kt": '''package com.maplesu.core
object BuildConfig {
    var ULTRA_POLICY_BACKEND_SHA256: String = ""
    var ULTRA_POLICY_BACKEND_BYTES: Long = 0
}
''',
    "ModuleToolDeployment.kt": '''package dev.maplesu.manager.modules
import android.content.Context
object ModuleToolDeployment {
    var parseCalls = 0
    fun script(context: Context): String = "host-module-tools-script"
    fun parse(lines: List<String>) {
        check(lines.contains("MAPLESU_TOOL_SEPOLICY:updated fixture"))
        check(lines.contains("MAPLESU_TOOL_KSUD:updated fixture"))
        parseCalls++
    }
}
''',
    "StoredInputs.kt": '''package dev.maplesu.manager.compat
// Compatibility migration is outside these current-backend receipt cases.
object StoredInputs {
    fun receiptBackend(value: String): String = value
    fun error(value: String): String = value
}
''',
    "Boundaries.kt": '''package dev.maplesu.manager.runtime.ultra
import android.content.Context
import com.maplesu.core.BuildConfig
import java.net.URLDecoder
import org.json.JSONObject

internal object UltraEnvironmentProbe {
    var running = true
    fun isRunning() = running
}
internal object UltraSdkLogging {
    // No private values are present; redaction behavior is outside this test.
    fun redact(value: String?): String = value.orEmpty()
}
internal object UltraEnvironmentUpgrade {
    var attempts = 0
    var stored: String? = null
    var failStorage = false
    fun recordPreparationReceipt(context: Context, diagnostic: String) {
        attempts++
        if (failStorage) error("fixture preference storage failure")
        stored = diagnostic
    }
}
internal class UltraRuntimeClient(val publisherReceipt: NativeReceipt, val asset: ByteArray) {
    var rootCalls = 0
    var publishCalls = 0
    var helperSubmissions = 0
    var rootReceipt: NativeReceipt? = null
    fun runRootCommand(command: String): NativeReceipt {
        rootCalls++
        check(command.contains("host-module-tools-script"))
        rootReceipt?.let { return it }
        val nonce = Regex("MAPLESU_ROOT_EXIT:([a-zA-Z0-9-]{1,64}):%s")
            .find(command)!!.groupValues[1]
        val output = "MAPLESU_TOOL_SEPOLICY:updated fixture\\n" +
            "MAPLESU_TOOL_KSUD:updated fixture\\n\\nMAPLESU_ROOT_EXIT:$nonce:0\\n"
        return NativeReceipt.rootCommand(SuExecResult(0, output))
    }
    fun decodeText(value: String?): String? = value?.let { URLDecoder.decode(it, "UTF-8") }
    fun publishPolicyBackend(sha256: String, verifiedBytes: ByteArray): NativeReceipt {
        publishCalls++
        check(sha256 == BuildConfig.ULTRA_POLICY_BACKEND_SHA256)
        check(verifiedBytes.contentEquals(asset))
        return publisherReceipt
    }
    fun installEnvironment(): Nothing {
        helperSubmissions++
        error("helper submission must stay outside preparation")
    }
    companion object { const val BACKEND = "maplesu_ultra" }
}
''',
    "PreparationReceiptTest.kt": '''package dev.maplesu.manager.runtime.ultra
import android.content.ApplicationInfo
import android.content.Context
import com.maplesu.core.BuildConfig
import dev.maplesu.manager.modules.ModuleToolDeployment
import java.nio.file.Files
import java.security.MessageDigest
import org.json.JSONObject
import kotlin.system.exitProcess

private fun eq(expected: Any?, actual: Any?, label: String) {
    check(expected == actual) { "$label expected=<$expected> actual=<$actual>" }
}
private fun publisher(error: String, code: Int, reason: String, digest: String? = null): NativeReceipt {
    val data = JSONObject()
    if (digest != null) data.put("sha256", digest)
    return checkNotNull(NativeReceipt.parse(JSONObject()
        .put("schemaVersion", 1).put("backend", UltraRuntimeClient.BACKEND)
        .put("bridgeVersion", 1).put("operation", "publish_policy_backend")
        .put("ok", code == 0).put("sdkError", error).put("sdkErrorCode", code)
        .put("reason", reason).put("operationCompleted", code == 0).put("data", data).toString()))
}
private fun runCase(error: String, code: Int, reason: String, digestMode: String = "none",
                    storageThrows: Boolean = false, expectRecorded: Boolean = true, running: Boolean = true) {
    val directory = Files.createTempDirectory("policy-preparation-").toFile()
    val asset = ByteArray(96) { (it * 7 + 11).toByte() }
    val sha = MessageDigest.getInstance("SHA-256").digest(asset)
        .joinToString("") { "%02x".format(it.toInt() and 255) }
    BuildConfig.ULTRA_POLICY_BACKEND_SHA256 = sha
    BuildConfig.ULTRA_POLICY_BACKEND_BYTES = asset.size.toLong()
    val digest = when (digestMode) { "correct" -> sha; "wrong" -> "0".repeat(64); else -> null }
    val receipt = publisher(error, code, reason, digest)
    val client = UltraRuntimeClient(receipt, asset)
    UltraEnvironmentProbe.running = running
    UltraEnvironmentUpgrade.attempts = 0
    UltraEnvironmentUpgrade.stored = null
    UltraEnvironmentUpgrade.failStorage = storageThrows
    ModuleToolDeployment.parseCalls = 0
    try {
        directory.resolve("libmaplesu_policy_boot.so").writeBytes(asset)
        val outcome = UltraPolicyBackendDeployment.prepare(Context(ApplicationInfo(directory.path)), client)
        eq(if (expectRecorded) "POLICY_BACKEND_PUBLICATION_FAILED" else null, outcome, "prepare outcome")
        eq(1, client.rootCalls, "module tool transport count")
        eq(1, ModuleToolDeployment.parseCalls, "real root marker reached tool parser")
        eq(1, client.publishCalls, "publisher calls / no automatic retry")
        eq(0, client.helperSubmissions, "helper submissions")
        eq(if (expectRecorded) 1 else 0, UltraEnvironmentUpgrade.attempts, "diagnostic attempts")
        if (!expectRecorded || storageThrows) {
            eq(null, UltraEnvironmentUpgrade.stored, "stored diagnostic")
        } else {
            val diagnostic = JSONObject(checkNotNull(UltraEnvironmentUpgrade.stored))
            check(diagnostic.opt("sdkErrorCode") is Number) { "sdkErrorCode lost numeric type" }
            check(diagnostic.opt("ok") is Boolean) { "ok lost boolean type" }
            check(diagnostic.opt("operationCompleted") is Boolean) { "completion lost boolean type" }
            eq(receipt.operation, diagnostic.opt("operation"), "operation retained")
            eq(error, diagnostic.opt("sdkError"), "error retained")
            eq(code, diagnostic.getInt("sdkErrorCode"), "numeric code retained")
            eq(reason, diagnostic.opt("reason"), "reason retained")
            eq(receipt.ok, diagnostic.getBoolean("ok"), "ok retained")
            eq(receipt.operationCompleted, diagnostic.getBoolean("operationCompleted"), "completion retained")
        }
    } finally {
        directory.resolve("libmaplesu_policy_boot.so").delete()
        check(directory.delete())
    }
}
private fun originalRootFailure() {
    val facts = JSONObject().put("error", -19999).put("phase", 7).put("systemError", 95)
        .put("rootPhase", "task_state").put("rootAttempted", true)
    val original = checkNotNull(NativeReceipt.parse(JSONObject()
        .put("schemaVersion", 1).put("backend", UltraRuntimeClient.BACKEND)
        .put("operation", "run_root_cmd").put("ok", false)
        .put("sdkError", "ERR_MODULE_TEST_CHANNEL").put("sdkErrorCode", -19999)
        .put("reason", "task-state capability failed").put("operationCompleted", false)
        .put("data", JSONObject().put("rootCommand", facts)).toString()))
    val client = UltraRuntimeClient(publisher("OK", 0, "not-called"), byteArrayOf())
    client.rootReceipt = original
    UltraEnvironmentProbe.running = false
    UltraEnvironmentUpgrade.failStorage = false
    UltraEnvironmentUpgrade.stored = null
    ModuleToolDeployment.parseCalls = 0
    val outcome = checkNotNull(UltraPolicyBackendDeployment.prepare(Context(ApplicationInfo("not-read")), client))
    check(outcome.startsWith("MODULE_TOOLS_TRANSPORT:ERR_MODULE_TEST_CHANNEL:"))
    check(outcome.contains("sdkCode=-19999") && outcome.contains("systemError=95") &&
        outcome.contains("rootPhase=task_state"))
    eq(1, client.rootCalls, "failed Root is called once")
    eq(0, client.publishCalls, "failed Root stops backend publication")
    eq(0, client.helperSubmissions, "failed Root stops helper submission")
    eq(0, ModuleToolDeployment.parseCalls, "failed Root does not claim tool publication")
    val saved = JSONObject(checkNotNull(UltraEnvironmentUpgrade.stored))
    eq(-19999, saved.getInt("sdkErrorCode"), "native Root failure kept")
    eq(95, saved.getJSONObject("rootCommand").getInt("systemError"), "native errno kept")
    eq(false, saved.getBoolean("operationCompleted"), "unknown completion kept")
}
fun main() {
    val tests: List<Pair<String, () -> Unit>> = listOf(
        "original task-state Root failure stops install without replay" to { originalRootFailure() },
        "publisher deadline retains typed receipt" to {
            runCase("MAPLESU_SDK_DEADLINE_EXCEEDED", -1007, "deadline-at-publisher")
        },
        "publisher identity change retains typed receipt" to {
            runCase("SDK_IDENTITY_SCOPE_CHANGED", -1001, "identity-at-publisher")
        },
        "publisher native -19915 retains typed receipt" to {
            runCase("ERR_SET_FILE_SELINUX", -19915, "native-label-at-publisher")
        },
        "publisher success is silent" to {
            runCase("OK", 0, "publisher-completed", "correct", expectRecorded = false)
        },
        "first install publishes without a cached Running environment" to {
            runCase("OK", 0, "publisher-completed", "correct", expectRecorded = false, running = false)
        },
        "nonrunning cache preserves real publisher failure" to {
            runCase("ERR_SET_FILE_SELINUX", -19915, "native-label-first-install", running = false)
        },
        "publisher wrong digest records original success receipt" to {
            runCase("OK", 0, "publisher-completed", "wrong")
        },
        "diagnostic storage exception preserves publication failure" to {
            runCase("ERR_SET_FILE_SELINUX", -19915, "native-label-storage-fails", storageThrows = true)
        },
    )
    var failed = 0
    tests.forEach { (name, test) ->
        try { test(); println("PASS: $name") }
        catch (failure: Throwable) { failed++; println("FAIL: $name: ${failure.message}") }
    }
    println("RESULT tests=${tests.size} passed=${tests.size - failed} failed=$failed")
    if (failed != 0) exitProcess(1)
}
''',
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def declaration(path, start, end):
    text = path.read_text(encoding="utf-8-sig")
    first = text.index(start)
    last = text.index(end, first) + len(end)
    return text[first:last] + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--deployment-source", type=Path, default=ULTRA / "UltraPolicyBackendDeployment.kt")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    inputs = out / "inputs"
    inputs.mkdir()
    originals = [args.deployment_source.resolve(), ULTRA / "UltraPolicyBackendArtifact.kt",
                 RUNTIME / "UltraRootCommandReceipt.kt", ULTRA / "UltraReceipt.kt",
                 ULTRA / "UltraAuthorizationResult.kt", RUNTIME / "RootExecutionRouter.kt",
                 ULTRA / "UltraSuChannel.kt", Path(__file__).resolve()]
    before = {str(p): digest(p) for p in originals}
    sources = []
    for path in originals[:5]:
        target = inputs / path.name
        target.write_bytes(path.read_bytes())
        sources.append(target)
    extracted = {
        "UltraRootCommandResult.kt": "package dev.maplesu.manager.runtime\n" + declaration(
            originals[5], "data class UltraRootCommandResult(", "\n)"),
        "SuExecResult.kt": "package dev.maplesu.manager.runtime.ultra\n" + declaration(
            originals[6], "data class SuExecResult(", "\n}"),
    }
    for name, text in {**FIXTURES, **extracted}.items():
        target = inputs / name
        target.write_text(text, encoding="utf-8")
        sources.append(target)
    deps = [cached_jar(*item) for item in [
        ("org.jetbrains.kotlin", "kotlin-stdlib", "2.4.20"),
        ("org.jetbrains", "annotations", "13.0"),
        ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "1.11.0"),
        ("org.json", "json", "20240303")]]
    compiler = cached_jar("org.jetbrains.kotlin", "kotlin-compiler-embeddable", "2.4.20")
    java = str(jdk_tool())
    classes = out / "classes"
    classes.mkdir()
    cp = os.pathsep.join(map(str, deps))
    compile_command = [str(java), "-Xmx256m", "-cp", os.pathsep.join(map(str, [compiler] + deps)),
                       "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib", "-no-reflect",
                       "-nowarn", "-jvm-target", "21", "-classpath", cp, "-d", str(classes),
                       *map(str, sources)]
    compiled = subprocess.run(compile_command, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=55)
    (out / "compile.log").write_text(compiled.stdout + compiled.stderr, encoding="utf-8")
    execution = None
    if compiled.returncode == 0:
        execution = subprocess.run([str(java), "-Xmx128m", "-Dfile.encoding=UTF-8", "-cp",
                                    os.pathsep.join([str(classes), cp]),
                                    "dev.maplesu.manager.runtime.ultra.PreparationReceiptTestKt"],
                                   capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=55)
        (out / "test.log").write_text(execution.stdout + execution.stderr, encoding="utf-8")
    after = {str(p): digest(p) for p in originals}
    output = "" if execution is None else execution.stdout + execution.stderr
    counts = re.search(r"RESULT tests=(\d+) passed=(\d+) failed=(\d+)", output)
    result = {
        "recordedAt": datetime.now(timezone.utc).isoformat(),
        "compileExitCode": compiled.returncode,
        "testExitCode": None if execution is None else execution.returncode,
        "counts": None if counts is None else dict(zip(["tests", "passed", "failed"], map(int, counts.groups()))),
        "sourceSha256": before, "sourceUnchanged": before == after,
        "compiledInputSha256": {p.name: digest(p) for p in sources},
        "dependencySha256": {str(p): digest(Path(p)) for p in [compiler, *deps, java]},
        "productionFullFiles": [p.name for p in originals[:5]],
        "productionExtracts": {"UltraRootCommandResult": "complete declaration from RootExecutionRouter.kt",
                               "SuExecResult": "complete declaration from UltraSuChannel.kt"},
        "fixtures": list(FIXTURES), "deviceAccess": False, "gradleBuild": False,
        "scope": "Full prepare entry with real receipt, root-marker and file-integrity logic; Android, SDK/root transport, tool assets, compatibility migration, logging and preference storage are fixtures. No actual helper or native publication is claimed.",
    }
    (out / "RESULT.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(compiled.stdout + compiled.stderr + output)
    print(json.dumps({k: result[k] for k in ["compileExitCode", "testExitCode", "counts", "sourceUnchanged"]}))
    raise SystemExit(compiled.returncode or (execution.returncode if execution else 1) or (0 if before == after else 2))


if __name__ == "__main__":
    main()
