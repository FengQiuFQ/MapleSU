#!/usr/bin/env python3
"""Replay the exact native capability and managed SDK branch at fixture APIs."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]


def body(source, signature):
    start = source.index(signature)
    brace = source.index("{", start)
    depth, end = 1, brace + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sources = [ROOT / "runtime/ultra/identity/kernel/manager_management.c",
               ROOT / "runtime/maplesu-sdk/sdk/src/module/idx070/module_root.cpp",
               HERE / "managed_task_state_install_fixture.cpp", Path(__file__),
               ROOT / "runtime/ultra/authorization/request_protocol.h",
               ROOT / "runtime/maplesu-sdk/sdk/include/maplesu_request_private.h",
               ROOT / "runtime/maplesu-sdk/sdk/include/maplesu_root_private.h",
               ROOT / "runtime/maplesu-sdk/include/module_err_def.h"]
    before = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in sources}
    native = body(sources[0].read_text(encoding="utf-8"), "u64 msu_management_capabilities(void)")
    managed = body(sources[1].read_text(encoding="utf-8"), "static KModErr set_current_root_impl(")
    managed = body(managed, "if (managed)")
    fixture = sources[2].read_text(encoding="utf-8").replace("// EXACT_NATIVE_CAPABILITIES", native)
    fixture = fixture.replace("// EXACT_MANAGED_ROOT_BRANCH", managed)
    generated = out / "managed_task_state_install.cpp"
    generated.write_text(fixture, encoding="utf-8", newline="\n")
    runs = []
    for verified in (0, 1):
        executable = out / f"managed-task-state-{verified}.exe"
        command = [str(args.compiler), "-std=c++20", "-O1", "-g", "-static",
                   f"-DMSU_MANAGEMENT_TASK_STATE_VERIFIED={verified}", "-DCONFIG_PROC_FS=1", "-DCONFIG_SECURITY=1",
                   "-I" + str(ROOT / "runtime/maplesu-sdk/sdk/include"),
                   "-I" + str(ROOT / "runtime/maplesu-sdk/include"), str(generated), "-o", str(executable)]
        built = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        (out / f"build-{verified}.log").write_text(built.stdout + built.stderr, encoding="utf-8")
        row = dict(taskStateCompiled=verified, compileCommand=command, buildExitCode=built.returncode)
        if not built.returncode:
            result = subprocess.run([str(executable)], capture_output=True, text=True, timeout=15)
            (out / f"run-{verified}.log").write_text(result.stdout + result.stderr, encoding="utf-8")
            row.update(exitCode=result.returncode, output=result.stdout + result.stderr)
        runs.append(row)
    unchanged = all(hashlib.sha256(Path(path).read_bytes()).hexdigest() == digest for path, digest in before.items())
    report = dict(passed=unchanged and all(row.get("exitCode") == 0 for row in runs),
                  inputs=before, inputsUnchanged=unchanged, runs=runs,
                  scope="Exact native capability body and managed SDK branch; native request APIs are fixtures; no device execution")
    (out / "RESULT.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
