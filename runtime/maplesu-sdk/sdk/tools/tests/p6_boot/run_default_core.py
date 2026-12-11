#!/usr/bin/env python3
"""Run the complete helper default-core TU with explicit vendor/native seams."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[5]
SDK = ROOT / "runtime/maplesu-sdk/sdk"
IMAGE = "sha256:272ada1e61c525116032246df2a790d1ccec1804b7a9e0b09203c5e650dcb78e"
NDK_BIN = Path("D:/Maple_Env/Android/Sdk/ndk/26.1.10909125/toolchains/llvm/prebuilt/windows-x86_64/bin")


def identity(path):
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def source_inputs(seeds, include_dirs):
    """Record direct TUs and their repository-owned quoted-include closure."""
    pending, seen = list(seeds), {}
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        data = path.read_bytes()
        seen[path] = {"path": str(path), "bytes": len(data),
                      "sha256": hashlib.sha256(data).hexdigest()}
        for name in re.findall(r'^\s*#\s*include\s*"([^"]+)"', data.decode("utf-8-sig"), re.M):
            for directory in (path.parent, *include_dirs):
                included = (directory / name).resolve()
                if included.is_file() and included.is_relative_to(ROOT):
                    pending.append(included)
                    break
    return [seen[path] for path in sorted(seen, key=str)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="New evidence directory; it must not exist")
    parser.add_argument("--image", default=IMAGE, help="Local Linux C++ compiler image")
    parser.add_argument("--bootstrap-source", type=Path, help="Captured production TU for a baseline replay")
    args = parser.parse_args()
    out = args.out.resolve()
    if out.is_relative_to(ROOT):
        parser.error("--out must be outside the read-only production source tree")
    out.mkdir(parents=True, exist_ok=False)
    temporary = out / "tmp"
    temporary.mkdir()
    environment = dict(os.environ)
    for name in ("TMP", "TEMP", "TMPDIR"):
        environment[name] = str(temporary)
    inputs, commands, generated, failure = [], [], [], None
    completed = False
    bootstrap = args.bootstrap_source.resolve() if args.bootstrap_source else SDK / "src/helper/bootstrap_runtime.cpp"
    lifecycle = SDK / "src/maplesu/install/lifecycle.h"
    include_dirs = [SDK / "src/helper", SDK / "include",
                    ROOT / "runtime/maplesu-sdk/include", HERE]
    seeds = [Path(__file__).resolve(), bootstrap, lifecycle,
             SDK / "src/helper/helper_text.cpp", SDK / "src/helper/helper_policy.cpp",
             SDK / "src/helper/helper_session.cpp", ROOT / "scripts/tests/test-su-runtime-sync-gateway.py",
             HERE / "worker_boundary.cpp", HERE / "worker_boundary.h",
             HERE / "test_default_core.cpp", HERE / "default_core_vendor.h",
             SDK / "include/maplesu_storage_worker_private.h"]

    def run(name, argv):
        command = {"name": name, "argv": list(map(str, argv)), "exitCode": None}
        commands.append(command)
        try:
            result = subprocess.run(command["argv"], cwd=ROOT, capture_output=True, text=True,
                                    encoding="utf-8", errors="replace", env=environment, timeout=90)
            command["exitCode"] = result.returncode
            text = result.stdout + result.stderr
        except (OSError, subprocess.TimeoutExpired) as error:
            command["error"] = str(error)
            text = str(error) + "\n"
            if isinstance(error, subprocess.TimeoutExpired):
                for value in (error.stdout, error.stderr):
                    if value:
                        text += value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value
        (out / (name + ".log")).write_text(text, encoding="utf-8")
        print(name, command["exitCode"], text[-3000:], flush=True)
        return command["exitCode"] == 0

    try:
        inputs = source_inputs(seeds, include_dirs)
        (out / "INPUTS.json").write_text(json.dumps(inputs, indent=2) + "\n", encoding="utf-8")
        version_match = re.search(r'kSdkVersionText\[\] = "(\d+)\.(\d+)\.(\d+)"',
                                  lifecycle.read_text(encoding="utf-8-sig"))
        if version_match is None:
            raise ValueError("Current lifecycle SDK version declaration missing")
        version = version_match.groups()
        version_header = out / "helper_sdk_version.h"
        version_header.write_text("#pragma once\n#define MAPLESU_HELPER_SDK_VERSION "
                                  "maplesu::sdk::MapleSUSdkVersion{" +
                                  ",".join(version) + "}\n", encoding="utf-8")
        original = bootstrap.read_text(encoding="utf-8-sig")
        substitutions = {
            '#include "../maplesu/install/installation_state.h"': '#include "default_core_vendor.h"',
            '#include "../maplesu/module/runtime.h"':
                '#include "/repo/runtime/maplesu-sdk/sdk/src/maplesu/module/runtime.h"',
        }
        mirror = original
        for old, new in substitutions.items():
            if mirror.count(old) != 1:
                raise ValueError("Expected one production include: " + old)
            mirror = mirror.replace(old, new, 1)
        mirror_path = out / "bootstrap_runtime.cpp"
        mirror_path.write_text(mirror, encoding="utf-8")
        extractor_spec = importlib.util.spec_from_file_location("gateway_body_extractor",
            ROOT / "scripts/tests/test-su-runtime-sync-gateway.py")
        extractor = importlib.util.module_from_spec(extractor_spec)
        extractor_spec.loader.exec_module(extractor)
        publisher = out / "helper_stage_publish.cpp"
        publisher.write_text('#include "private/helper_core.h"\n' + extractor.body(
            (SDK / "src/helper/helper_session.cpp").read_text(encoding="utf-8-sig"),
            'int helper_session_publish(') + '\n', encoding="utf-8")
        generated = [identity(version_header), identity(mirror_path), identity(publisher)]
        container = ["docker", "--context", "default", "run", "--rm", "--pull", "never",
                     "--network", "none", "--read-only",
                     "--tmpfs", "/tmp:rw,exec,size=32m", "--tmpfs", "/data:rw,exec,size=32m",
                     "-e", "ASAN_OPTIONS=detect_leaks=1:abort_on_error=1",
                     "-e", "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1",
                     "--mount", f"type=bind,source={ROOT},target=/repo,readonly",
                     "--mount", f"type=bind,source={out},target=/work",
                     "-w", "/work", "--entrypoint", "/bin/sh", args.image]
        prefix = "/repo/runtime/maplesu-sdk/sdk/"
        tests = prefix + "tools/tests/p6_boot/"
        compile_args = ["g++", "-std=c++20", "-O1", "-Wall", "-Wextra", "-Werror",
                        "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                        "-fno-omit-frame-pointer", "-fno-pie", "-no-pie",
                        "-ffunction-sections", "-fdata-sections",
                        "-I/work", "-I" + prefix + "src/helper", "-I" + prefix + "include",
                        "-I/repo/runtime/maplesu-sdk/include", "-I" + tests,
                        tests + "test_default_core.cpp", tests + "worker_boundary.cpp",
                        "/work/bootstrap_runtime.cpp", prefix + "src/helper/helper_text.cpp",
                        "/work/helper_stage_publish.cpp",
                        prefix + "src/helper/helper_policy.cpp",
                        "-Wl,--gc-sections", "-o", "/work/default-core"]
        host_compiled = run("host-compile", [*container, "-c", 'exec "$@"', "sh", *compile_args])
        if host_compiled:
            run("cases", [*container, "-c", "exec /work/default-core"])
        # Compile the original production TU with its original installation header.
        # A failed host assertion remains recorded even if this independent check passes.
        run("android-compile", [NDK_BIN / "clang++.exe", "--target=aarch64-linux-android21",
            "-std=c++20", "-Oz", "-Wall", "-Wextra", "-Werror", "-fPIC", "-fexceptions",
            "-I" + str(out), *["-I" + str(path) for path in include_dirs[:3]],
            "-c", bootstrap, "-o", out / "bootstrap_runtime.android.o"])
        completed = len(commands) == 3 and all(command["exitCode"] == 0 for command in commands)
    except Exception as error:
        failure = {"type": type(error).__name__, "detail": str(error)}
        print(json.dumps(failure), file=sys.stderr, flush=True)
    finally:
        stable = bool(inputs)
        for record in inputs:
            path = Path(record["path"])
            if not path.is_file() or identity(path) != record:
                stable = False
        receipt = {
            "passed": completed and stable and failure is None,
            "sourceInputsStable": stable, "commands": commands, "failure": failure,
            "inputs": inputs, "generated": generated,
            "scope": (
                "Complete production bootstrap_runtime.cpp logic with only VendorAttempt/Result/ErrnoGuard "
                "header seam and the module/runtime.h include mapped to the same production header. "
                "Actual WorkerScope header, helper_text.cpp, helper_policy.cpp, exact helper_session_publish body "
                "and real file/rename/fsync operations; injected "
                "kernel/storage/module/vendor/native policy and C++ SU transaction/receipt boundaries. ASan/UBSan Linux host "
                "cases and separate original production TU Android API21 compile. No complete SDK/helper "
                "link, device execution, boot, native policy effect or full kernel/session qualification."
            ),
            "inputCoverage": "Direct TUs, runner, fixtures and repository-owned quoted-header closure; "
                             "container and NDK system headers are toolchain inputs.",
            "deviceTested": False, "sdkBuilt": False, "apkBuilt": False,
        }
        (out / "RESULT.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
