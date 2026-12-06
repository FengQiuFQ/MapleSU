"""Verify current KernelSU identity receipts without relying on an Android build tree."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from native_toolchain import jdk_tool
sys.path.insert(0, str(ROOT / "tools/specgen"))
from specgen.product import cached_jar


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    out = parser.parse_args().out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    base = ROOT / "manager/src/main/java/dev/maplesu/manager"
    sources = [base / name for name in [
        "workmode/WorkMode.kt", "workmode/detect/ModeState.kt",
        "workmode/detect/RecoveryReadiness.kt", "workmode/detect/DetectionFacts.kt",
        "workmode/detect/DetectionRules.kt", "workmode/detect/probes/KsuKernelProbeAdapter.kt",
        "workmode/detect/ModeDetector.kt", "workmode/detect/Probes.kt",
        "workmode/detect/probes/ForeignKsuProbe.kt", "workmode/control/ControlJson.kt",
        "runtime/RootServiceBootstrap.kt", "runtime/ultra/UltraStartupWarmup.kt",
        "installer/InstallTargetMode.kt", "installer/InstallerServiceLaunchPolicy.kt",
        "workmode/control/schema/ModesFile.kt", "workmode/control/schema/InstalledFile.kt",
        "workmode/control/schema/SwitchHeadView.kt", "workmode/switch/SwitchStateNames.kt"]]
    test_root = ROOT / "manager/src/test/java/dev/maplesu/manager"
    sources += [test_root / name for name in [
        "workmode/detect/probes/KsuProbeMappingTest.kt", "workmode/detect/probes/ForeignKsuProbeTest.kt",
        "workmode/detect/ForeignKsuDetectionTest.kt", "workmode/detect/KsuProbeTraceTest.kt",
        "runtime/RootServiceBootstrapTest.kt", "installer/InstallerServiceLaunchPolicyTest.kt"]]
    # Compile the actual dependency-free result types. A hand-maintained stub
    # lost backend identity and stopped testing the production result adapter.
    router = base / "runtime/RootExecutionRouter.kt"
    router_text = router.read_text(encoding="utf-8")
    result_types = router_text[router_text.index("enum class RootBackend {"):
                               router_text.index("data class RootCapability(")]
    fixtures = {
        "NativeBoundary.kt": """package dev.maplesu.manager.ksu
object KsuBackends {
    fun natives() = NativeBoundary
}
object NativeBoundary {
    val available = false
    fun currentInfo(): IntArray? = null
}
""",
        "AndroidBoundary.kt": "package android.content\nclass ApplicationInfo { val nativeLibraryDir = \"\" }; open class Context { val applicationInfo = ApplicationInfo() }\n",
        "LogBoundary.kt": "package android.util\nobject Log { fun i(tag: String, message: String) = 0 }\n",
        "StoredInputsBoundary.kt": "package dev.maplesu.manager.compat\nobject StoredInputs { fun control(raw: String) = raw }\n",
        "RuntimeBoundary.kt": "package dev.maplesu.manager.runtime\n" + result_types + """
object PageReadDeadline { fun limitNanos(timeoutMillis: Long) = System.nanoTime() + timeoutMillis * 1_000_000L }
""",
    }
    boundaries = []
    for name, source in fixtures.items():
        path = out / name
        path.write_bytes(source.encode("utf-8"))
        boundaries.append(path)
    digests = {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in [*sources, router]}
    deps = [cached_jar(*item) for item in [
        ("org.jetbrains.kotlin", "kotlin-stdlib", "2.4.20"), ("org.jetbrains", "annotations", "13.0"),
        ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "1.11.0"),
        ("org.jetbrains.kotlinx", "kotlinx-serialization-core-jvm", "1.11.0"),
        ("org.jetbrains.kotlinx", "kotlinx-serialization-json-jvm", "1.11.0"),
        ("junit", "junit", "4.13.2"), ("org.hamcrest", "hamcrest-core", "1.3")]]
    compiler = cached_jar("org.jetbrains.kotlin", "kotlin-compiler-embeddable", "2.4.20")
    java = str(jdk_tool())
    classes = out / "classes"
    classes.mkdir(exist_ok=True)
    cp = os.pathsep.join(map(str, [classes, *deps]))
    commands = [("compile", [java, "-Xmx256m", "-cp", os.pathsep.join(map(str, [compiler, *deps])),
        "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib", "-no-reflect", "-jvm-target", "21",
        "-classpath", cp, "-d", str(classes), *map(str, [*sources, *boundaries])]),
        ("test", [java, "-Xmx128m", "-cp", cp, "org.junit.runner.JUnitCore",
                  "dev.maplesu.manager.workmode.detect.probes.KsuProbeMappingTest",
                  "dev.maplesu.manager.workmode.detect.probes.ForeignKsuProbeTest",
                  "dev.maplesu.manager.workmode.detect.ForeignKsuDetectionTest",
                  "dev.maplesu.manager.workmode.detect.KsuProbeTraceTest",
                  "dev.maplesu.manager.runtime.RootServiceBootstrapTest",
                  "dev.maplesu.manager.installer.InstallerServiceLaunchPolicyTest"])]
    steps = []
    for label, command in commands:
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=55)
        output = result.stdout + result.stderr
        (out / (label + ".log")).write_bytes(output)
        steps.append(dict(label=label, exitCode=result.returncode))
        print(label, result.returncode, output.decode("utf-8", "replace"), flush=True)
        if result.returncode:
            break
    stable = all(hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == digest for path, digest in digests.items())
    passed = len(steps) == 2 and all(step["exitCode"] == 0 for step in steps) and stable
    (out / "RESULT.json").write_text(json.dumps(dict(passed=passed, inputsUnchanged=stable,
        sources=digests, steps=steps, boundaryFixtures=list(fixtures),
        deviceAccess=False, gradleUsed=False), indent=2) + "\n", encoding="utf-8")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
