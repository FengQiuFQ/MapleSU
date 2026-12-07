"""Host test for the kernel-side standard-su compatibility block (no LKM build).

The production block between MSU_SU_COMPAT_BLOCK_START and
MSU_SU_COMPAT_BLOCK_END in `module/maplesu_boot_sdk.c` is extracted verbatim and
compiled against the fixture in `tests/boot_sdk_sucompat_test.c`. The fixture
supplies only the kernel boundary (nofault readers, a bounded user address
table, task/cred offsets); the allowlist state machine, the validators and the
execve redirect decision are the production code.

Structural assertions cover the "no trace for unauthorised applications"
contract: the block must not name a mount, a path, a label or a write primitive,
and the control path must never copy to user memory.

Run: python -m unittest jailbreak-providers/root-loader/tests/test_boot_sdk_sucompat.py
or  python jailbreak-providers/root-loader/tests/run_boot_sdk_sucompat_test.py --out DIR
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
LOADER = HERE.parent
ROOT = LOADER.parents[1]
MODULE = LOADER / "module" / "maplesu_boot_sdk.c"
HEADER = LOADER / "boot_sdk_abi.h"
START = "/* MSU_SU_COMPAT_BLOCK_START"
END = "/* MSU_SU_COMPAT_BLOCK_END */"

# Anything that would put a durable artefact, a label or a file beside the hook.
FORBIDDEN_IN_BLOCK = (
    "mount", "umount", "chcon", "setxattr", "security.selinux", "mkdir",
    "ln -s", "symlink", "fastboot", "init_boot", "dd if=", "mkfs",
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def strip_comments(text):
    """Remove /* */ and // comments so the structural scan sees only code."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def block(source):
    start = source.index(START)
    end = source.index(END) + len(END)
    return source[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    options = parser.parse_args()
    output = options.out.resolve()
    output.mkdir(parents=True, exist_ok=True)

    source = MODULE.read_text(encoding="utf-8")
    extracted = block(source)
    (output / "sucompat_block.inc").write_text(extracted + "\n", encoding="utf-8")
    shutil.copyfile(HEADER, output / "boot_sdk_abi.h")

    receipt = {
        "schema": "maplesu-su-compat-host-v1",
        "source": str(MODULE.relative_to(ROOT)),
        "sourceSha256": digest(MODULE),
        "extractedSha256": hashlib.sha256(extracted.encode("utf-8")).hexdigest(),
        "structural": {},
        "executions": [],
    }

    # Structural: no durable artefact, no path literal, no writer in the block.
    # Comments describe the design (and name the paths they compare against), so
    # the scan runs on comment-stripped code exactly like the L3 gate does.
    code = strip_comments(extracted)
    lowered = code.lower()
    found = [needle for needle in FORBIDDEN_IN_BLOCK if needle in lowered]
    receipt["structural"]["forbiddenTokens"] = found
    receipt["structural"]["noForbiddenToken"] = not found
    receipt["structural"]["noAbsolutePath"] = "/system/" not in code and "/data/" not in code
    # The control path must never write to the caller's address space; only the
    # exec redirect copies the helper path below the user stack.
    control = code[code.index("msu_su_compat_control"):code.index("msu_su_compat_redirect")]
    redirect = code[code.index("msu_su_compat_redirect"):code.index("msu_su_compat_uid_authorized")]
    receipt["structural"]["controlCopiesToUser"] = "copy_out" in control
    receipt["structural"]["redirectCopiesToUser"] = "copy_out" in redirect
    receipt["structural"]["controlIsPureStateMachine"] = "copy_out" not in control
    # The L3 op-5 authority (the Manager-endpoint-independent admission) reads the
    # same published bank; it is a bounded scan with no user copy and no write.
    accessor = code[code.index("msu_su_compat_uid_authorized"):code.index("msu_su_compat_retire")]
    receipt["structural"]["accessorIsPureLookup"] = (
        "copy_out" not in accessor and "copy_in" not in accessor
        and "copy_to_user" not in accessor and "copy_from_user" not in accessor)
    receipt["structural"]["accessorReadsPublishedBank"] = (
        "msu_su_enabled" in accessor and "msu_su_active" in accessor
        and "msu_su_banks" in accessor)
    # ABI v2: both exec spellings are redirected and the record/path bounds are
    # the documented ones. A stale 96-byte path cannot describe a real
    # nativeLibraryDir, and an execve-only hook leaves one Android spelling
    # unredirected, so both statements are part of the host contract.
    header = HEADER.read_text(encoding="utf-8")
    def abi_macro(name):
        match = re.search(r"#define\s+%s\s+(\d+)u" % name, header)
        assert match is not None, name
        return int(match.group(1))
    receipt["abi"] = {
        "suVersion": abi_macro("MSU_BOOT_SDK_SU_VERSION"),
        "pathBytes": abi_macro("MSU_BOOT_SDK_SU_PATH_BYTES"),
        "maxEntries": abi_macro("MSU_BOOT_SDK_SU_MAX_ENTRIES"),
        "maxBatch": abi_macro("MSU_BOOT_SDK_SU_MAX_BATCH"),
    }
    receipt["structural"]["redirectCoversExecve"] = "msu_su_compat_redirect(" in code
    receipt["structural"]["redirectCoversExecveat"] = (
        "msu_su_compat_redirect_execveat" in code and "sdk_execveat" in source)
    receipt["structural"]["execveatKeepsDirfd"] = (
        "frame[0]" in redirect and "frame[4]" in redirect)
    # KSU-aligned pre-exec escape (MSU_SU_ESCAPE): the escaped exec must apply the
    # escape BEFORE the original syscall (KernelSU's escape_with_root_profile order),
    # and a returned exec (failure) must abort the record and terminate the task --
    # never return to userspace holding the escaped root credential.
    escape = code[code.index("msu_su_compat_escaped_exec"):] if "msu_su_compat_escaped_exec" in code else ""
    begin_at = escape.find("msu_l3_su_escape_begin")
    exec_at = escape.find("msu_sdk_call_original")
    receipt["structural"]["escapeCallsTheCore"] = begin_at >= 0
    receipt["structural"]["escapeBeforeExec"] = 0 <= begin_at < exec_at
    receipt["structural"]["failedEscapedExecAborts"] = "msu_l3_su_escape_abort" in escape
    receipt["structural"]["failedEscapedExecTerminates"] = "task_dead(9" in escape
    receipt["structural"]["escapeNeedsTaskDeath"] = "if (task_dead)" in escape
    abi_v2 = (receipt["abi"]["suVersion"] == 2 and receipt["abi"]["pathBytes"] == 256
              and receipt["abi"]["maxEntries"] == 32 and receipt["abi"]["maxBatch"] == 8)

    compiler = Path("C:/msys64/ucrt64/bin/gcc.exe")
    if not compiler.is_file():
        compiler = Path(shutil.which("gcc") or "")
    assert compiler.is_file(), "no host C compiler"
    os.environ["PATH"] = str(compiler.parent) + os.pathsep + os.environ.get("PATH", "")
    binary = output / "sucompat.exe"
    compile_command = [
        str(compiler), "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
        # The production block is compiled with MSU_SU_COMPAT=1 by the L3 builder;
        # the host build enables the same block plus the escape path (whose core
        # functions are stubbed by the fixture) so the ordering is executable here.
        "-DMSU_SU_COMPAT=1", "-DMSU_SU_ESCAPE_HOST_TEST=1",
        "-I" + str(output), "-I" + str(LOADER),
        str(HERE / "boot_sdk_sucompat_test.c"), "-o", str(binary),
    ]
    compiled = subprocess.run(compile_command, capture_output=True, text=True, timeout=120)
    receipt["executions"].append({"name": "compile", "argv": compile_command,
                                  "returncode": compiled.returncode,
                                  "stdout": compiled.stdout, "stderr": compiled.stderr})
    if compiled.returncode == 0:
        ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=120)
        receipt["executions"].append({"name": "run", "argv": [str(binary)],
                                      "returncode": ran.returncode,
                                      "stdout": ran.stdout, "stderr": ran.stderr})
        try:
            receipt["checks"] = json.loads(ran.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            receipt["checks"] = None
    passed = (not found and receipt["structural"]["noAbsolutePath"]
              and receipt["structural"]["controlIsPureStateMachine"]
              and receipt["structural"]["redirectCopiesToUser"]
              and receipt["structural"]["accessorIsPureLookup"]
              and receipt["structural"]["accessorReadsPublishedBank"]
              and receipt["structural"]["redirectCoversExecve"]
              and receipt["structural"]["redirectCoversExecveat"]
              and receipt["structural"]["execveatKeepsDirfd"]
              and receipt["structural"]["escapeCallsTheCore"]
              and receipt["structural"]["escapeBeforeExec"]
              and receipt["structural"]["failedEscapedExecAborts"]
              and receipt["structural"]["failedEscapedExecTerminates"]
              and receipt["structural"]["escapeNeedsTaskDeath"]
              and abi_v2
              and all(item["returncode"] == 0 for item in receipt["executions"])
              and (receipt.get("checks") or {}).get("failures") == 0)
    receipt["passed"] = bool(passed)
    (output / "RESULT.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"passed": receipt["passed"], "checks": receipt.get("checks"),
                      "structural": receipt["structural"],
                      "receipt": str(output / "RESULT.json")}))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
