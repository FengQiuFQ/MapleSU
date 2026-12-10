"""Test KMI, page and CFI selection against an unchanged production host runtime."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools/specgen"))
from specgen.product import cached_jar


def identity(path):
    path = Path(path).resolve(strict=True)
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return dict(path=str(path), bytes=path.stat().st_size, sha256=digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-receipt", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    built = json.loads(args.runtime_receipt.read_bytes())
    assert built["status"] == "PASS" and built["inputsUnchanged"]
    for row in built["sourceInputs"] + built["dependencies"]:
        assert identity(row["path"]) == row, row["path"]
    runtime = built["runtime"]
    assert identity(runtime["jar"]["path"]) == runtime["jar"]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    classes = out / "classes"
    classes.mkdir()
    tests = ROOT / "manager/src/test/java/dev/maplesu/manager/ultrakernel"
    sources = [ROOT / "image-core/src/test/java/dev/maplesu/image/UltraInitBootProducerTest.java",
               tests / "UltraInitBootVariantSelectionTest.kt", tests / "UltraKernelKallsymsLayoutTest.kt",
               tests / "UltraKernelEmptyRamdiskTest.kt"]
    before = [identity(path) for path in sources]
    stdlib, annotations, coroutines, junit, hamcrest, compiler = [cached_jar(*entry) for entry in (
        ("org.jetbrains.kotlin", "kotlin-stdlib", "2.4.20"), ("org.jetbrains", "annotations", "13.0"),
        ("org.jetbrains.kotlinx", "kotlinx-coroutines-core-jvm", "1.11.0"),
        ("junit", "junit", "4.13.2"), ("org.hamcrest", "hamcrest-core", "1.3"),
        ("org.jetbrains.kotlin", "kotlin-compiler-embeddable", "2.4.20"))]
    java = Path(runtime["java"]["path"])
    cp = os.pathsep.join(map(str, (classes, runtime["jar"]["path"], runtime["classpath"], junit, hamcrest)))
    jar = out / "tests.jar"
    commands = [
        [str(java.with_name("javac.exe" if os.name == "nt" else "javac")), "-cp", cp,
         "-d", str(classes), str(sources[0])],
        [str(java), "-Xmx512m", "-cp", os.pathsep.join(map(str, (compiler, stdlib, annotations, coroutines))),
         "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib", "-no-reflect", "-jvm-target", "17",
         "-Xfriend-paths=" + runtime["jar"]["path"], "-classpath", cp, "-d", str(jar),
         *map(str, sources[1:])],
        [str(java), "-Xmx512m", "-cp", str(jar) + os.pathsep + cp, "org.junit.runner.JUnitCore",
         "dev.maplesu.manager.ultrakernel.UltraInitBootVariantSelectionTest",
         "dev.maplesu.manager.ultrakernel.UltraKernelEmptyRamdiskTest"],
    ]
    receipt = dict(runtimeReceipt=identity(args.runtime_receipt), sources=before, commands=[],
                   scope="Production Flow/catalog with synthetic image fixtures", deviceExecuted=False)
    for index, command in enumerate(commands):
        result = subprocess.run(command, capture_output=True, timeout=180)
        log = out / ("step-%d.log" % index)
        log.write_bytes(result.stdout + result.stderr)
        receipt["commands"].append(dict(argv=command, exitCode=result.returncode, log=identity(log)))
        print(log.read_text(encoding="utf-8", errors="replace"), end="", flush=True)
        if result.returncode:
            break
    receipt["sourceUnchanged"] = before == [identity(path) for path in sources]
    receipt["passed"] = len(receipt["commands"]) == len(commands) and all(
        row["exitCode"] == 0 for row in receipt["commands"]) and receipt["sourceUnchanged"]
    (out / "RESULT.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
