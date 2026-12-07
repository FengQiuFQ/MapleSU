"""Host test for the kernel-side per-application module-mount hide block.

The production block between MSU_MODULE_UMOUNT_BLOCK_START and
MSU_MODULE_UMOUNT_BLOCK_END in `module/maplesu_boot_sdk.c` is extracted verbatim
and compiled against the fixture in `tests/boot_sdk_umount_test.c`. The fixture
supplies only the kernel boundary (fake task/cred/nsproxy memory, nofault
readers, instrumented kern_path/path_umount/path_put and cred borrow); the
published banks, the RESET/ADD/COMMIT state machine, the validators, the
application-UID / private-namespace decision and the re-entrancy guard are the
production code.

Structural assertions cover the "no user memory, no allocation, no mount
creation" contract and the fail-closed publication order.

Run: python jailbreak-providers/root-loader/tests/run_boot_sdk_umount_test.py --out DIR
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
START = "/* MSU_MODULE_UMOUNT_BLOCK_START"
END = "/* MSU_MODULE_UMOUNT_BLOCK_END */"

# The hook path must not name a user copy, an allocation, a mount *creation*
# primitive or a path literal: it only walks and detaches entries the Manager
# published, with the kernel's own helpers.
FORBIDDEN_IN_BLOCK = (
    "kmalloc", "kzalloc", "vmalloc", "kmem_cache", "copy_from_user",
    "copy_to_user", "copy_in(", "copy_out(", "kern_path_create", "do_mount",
    "vfs_mount", "filp_open", "msleep", "schedule_timeout", "/data/",
    "/system/", "/vendor/",
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def block(source):
    start = source.index(START)
    end = source.index(END) + len(END)
    return source[start:end]


def header_macro(name):
    match = re.search(r"#define\s+%s\s+(\d+)u" % name, HEADER.read_text(encoding="utf-8"))
    assert match is not None, name
    return int(match.group(1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    options = parser.parse_args()
    output = options.out.resolve()
    output.mkdir(parents=True, exist_ok=True)

    source = MODULE.read_text(encoding="utf-8")
    extracted = block(source)
    (output / "umount_block.inc").write_text(extracted + "\n", encoding="utf-8")
    shutil.copyfile(HEADER, output / "boot_sdk_abi.h")

    receipt = {
        "schema": "maplesu-module-umount-host-v1",
        "source": str(MODULE.relative_to(ROOT)),
        "sourceSha256": digest(MODULE),
        "extractedSha256": hashlib.sha256(extracted.encode("utf-8")).hexdigest(),
        "structural": {},
        "abi": {},
        "executions": [],
    }

    code = strip_comments(extracted)
    lowered = code.lower()
    found = [needle for needle in FORBIDDEN_IN_BLOCK if needle in lowered]
    receipt["structural"]["forbiddenTokens"] = found
    receipt["structural"]["noForbiddenToken"] = not found
    receipt["structural"]["noPathLiteral"] = not any(
        needle in code for needle in ("/data/", "/system/", "/vendor/"))

    # The writer publishes only on COMMIT. The control function is split at its
    # action branches: RESET and ADD must not store the published index/enabled.
    control = code[code.index("msu_module_umount_control"):code.index("msu_umount_current_uid")]
    reset = control[control.index("ACTION_RESET"):control.index("ACTION_ADD")]
    add = control[control.index("ACTION_ADD"):control.index("ACTION_COMMIT")]
    commit = control[control.index("ACTION_COMMIT"):]
    receipt["structural"]["resetDoesNotPublish"] = (
        "__atomic_store_n(&msu_umount_active" not in reset
        and "__atomic_store_n(&msu_umount_enabled" not in reset)
    receipt["structural"]["addDoesNotPublish"] = (
        "__atomic_store_n(&msu_umount_active" not in add
        and "__atomic_store_n(&msu_umount_enabled" not in add)
    receipt["structural"]["commitPublishes"] = (
        "msu_umount_active" in commit and "msu_umount_enabled" in commit)

    # The reader: application-uid gate + private-namespace gate + bounded loop,
    # with the root credential borrowed before the loop and restored after it.
    worker = code[code.index("msu_module_umount_after_setresuid"):code.index("msu_module_umount_configure")]
    receipt["structural"]["workerHasUidGate"] = "msu_umount_application_uid" in worker
    receipt["structural"]["workerHasPrivateNamespaceGate"] = (
        "msu_umount_private_namespace" in worker)
    receipt["structural"]["workerBorrowsCredsBeforeLoop"] = (
        worker.index("take_root_creds") < worker.index("for (n = 0; n < count; ++n)"))
    receipt["structural"]["workerRestoresCreds"] = "restore_creds" in worker
    receipt["structural"]["workerUsesMntDetach"] = "MSU_UMOUNT_MNT_DETACH" in worker
    namespace = code[code.index("msu_umount_private_namespace"):
                     code.index("msu_umount_parent_uid")]
    receipt["structural"]["workerRequiresExclusiveNsproxy"] = (
        "MSU_BS_NSPROXY_COUNT" in namespace and "refs != 1u" in namespace)
    receipt["structural"]["workerRequiresParentUid"] = "msu_umount_parent_uid" in worker
    receipt["structural"]["hookWorkSwitchExists"] = "MSU_MODULE_UMOUNT_WORK" in source
    receipt["structural"]["workerBoundedByPublishedCount"] = "count > MSU_UMOUNT_MAX_ENTRIES" in worker
    receipt["structural"]["noSleepInHookPath"] = not any(
        needle in lowered for needle in ("msleep", "schedule_timeout", "ssleep"))

    receipt["abi"] = {
        "version": header_macro("MSU_BOOT_SDK_UMOUNT_VERSION"),
        "actionReset": header_macro("MSU_BOOT_SDK_UMOUNT_ACTION_RESET"),
        "actionAdd": header_macro("MSU_BOOT_SDK_UMOUNT_ACTION_ADD"),
        "actionCommit": header_macro("MSU_BOOT_SDK_UMOUNT_ACTION_COMMIT"),
        "maxEntries": header_macro("MSU_BOOT_SDK_UMOUNT_MAX_ENTRIES"),
        "maxBatch": header_macro("MSU_BOOT_SDK_UMOUNT_MAX_BATCH"),
        "pathBytes": header_macro("MSU_BOOT_SDK_UMOUNT_PATH_BYTES"),
        "capability": header_macro("MSU_BOOT_SDK_CAP_MODULE_UMOUNT"),
        "command": 4,
    }
    abi_ok = (receipt["abi"]["version"] == 1 and receipt["abi"]["actionReset"] == 1
              and receipt["abi"]["actionAdd"] == 2 and receipt["abi"]["actionCommit"] == 3
              and receipt["abi"]["maxEntries"] == 64 and receipt["abi"]["maxBatch"] == 8
              and receipt["abi"]["pathBytes"] == 256 and receipt["abi"]["capability"] == 16)
    receipt["structural"]["abiMatchesManagerCodec"] = abi_ok

    compiler = Path("C:/msys64/ucrt64/bin/gcc.exe")
    if not compiler.is_file():
        compiler = Path(shutil.which("gcc") or "")
    assert compiler.is_file(), "no host C compiler"
    # cc1.exe resolves its DLLs from the compiler's own bin directory.
    os.environ["PATH"] = str(compiler.parent) + os.pathsep + os.environ.get("PATH", "")
    binary = output / "umount.exe"
    compile_command = [
        str(compiler), "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
        "-I" + str(output), "-I" + str(LOADER),
        str(HERE / "boot_sdk_umount_test.c"), "-o", str(binary),
    ]
    compiled = subprocess.run(compile_command, capture_output=True, text=True, timeout=180)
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
    structural_ok = all(value for key, value in receipt["structural"].items()
                        if isinstance(value, bool)) and not receipt["structural"]["forbiddenTokens"]
    passed = (structural_ok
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
