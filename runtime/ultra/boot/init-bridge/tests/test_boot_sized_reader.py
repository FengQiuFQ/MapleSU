"""Real boot_events.c with fixed-size/EOF consumers and mocked syscall/VFS edges.

The same fixed-size consumer compiles against a predecessor without a stat
probe, so a missing append is a behavior failure rather than a missing symbol.
This fixture does not execute Android init or establish target ABI/CFI support.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("boot_events_fixture", HERE / "test_boot_events.py")
common = importlib.util.module_from_spec(spec)
spec.loader.exec_module(common)

CASES = r'''
static int finish(void) {
    fixture_current = &init_task;
    if (events.state == EVENTS_BOUND) {
        CHECK(rc_file.refs == 1);
        CHECK(rc_file.f_op->release(&rc_inode, &rc_file) == -EIO);
        fops_put(rc_file.f_op);
    }
    run_queued_work();
    CHECK(msu_boot_events_stop() == 0 && !queued_work);
    CHECK(init_task.refs == 1 && !bridge_module.refs);
    CHECK(!metadata_file.refs && !module_file.refs && rc_file.refs == 1);
    CHECK(!registered_probes[0] && !registered_probes[1]);
    return 0;
}
static int consume(bool iter, bool sized, bool read_first) {
    reset_boot(iter); module_enabled = true; CHECK(arm() == 0);
    if (read_first) CHECK(bind_file() == 0 && events.state == EVENTS_BOUND);
    struct stat value = {0};
    if (sized) {
        stat_nested = true;
        CHECK(fixture_fstat(7, &value) == 0 && stat_calls == 1);
        if (stat_probe()) CHECK(stat_nested_calls == 1); /* Same-owner passthrough: no recursion. */
    }
    if (!read_first) CHECK(bind_file() == 0);
    char output[2048], expected[2048];
    size_t base = sizeof original_bytes - 1, rc = events.rc_bytes;
    size_t total = base + rc + sizeof module_bytes - 1, used = 0;
    memcpy(expected, original_bytes, base);
    memcpy(expected + base, events.rc, rc);
    memcpy(expected + base + rc, module_bytes, sizeof module_bytes - 1);
    expected[total] = 0;
    native_chunk = 3;
    /* The consumer trusts the real fstat result, exactly as a sized file read. */
    while (!sized || used < (size_t)value.st_size) {
        size_t count = sized ? min((size_t)value.st_size - used, 7) : 7;
        ssize_t got = read_file(output + used, count);
        CHECK(got >= 0 && got <= (ssize_t)count);
        if (!got) break;
        used += (size_t)got; CHECK(used < sizeof output);
    }
    fprintf(stderr, "consumer=%s reader=%s native=%zu advertised=%lld received=%zu expected=%zu emitted=%zu\n",
        sized ? "sized" : "eof", iter ? "read_iter" : "read", base, (long long)value.st_size, used, total, events.emitted);
    CHECK(used == total);
    CHECK(!memcmp(output, expected, total));
    CHECK(events.emitted == rc + sizeof module_bytes - 1);
    CHECK(strstr(expected + base, "--boot-event post-fs-data") != NULL);
    CHECK(module_opens == 3 && module_reads == 1 && !metadata_file.refs && !module_file.refs);
    CHECK(events.module_rc == NULL && read_file(output, sizeof output) == 0);
    return finish();
}
static int repeated_stat(bool iter) {
    reset_boot(iter); module_enabled = true; CHECK(arm() == 0);
    struct stat first = {0}, repeated = {0};
    CHECK(fixture_fstat(7, &first) == 0);
    CHECK(first.st_size == (loff_t)(sizeof original_bytes - 1 + events.rc_bytes + sizeof module_bytes - 1));
    CHECK(events.state == EVENTS_BOUND && rc_file.f_pos == 0);
    CHECK(fixture_fstat(7, &repeated) == 0 && repeated.st_size == first.st_size && module_reads == 1);
    char output[8]; CHECK(read_file(output, 3) == 3 && rc_file.f_pos == 3);
    run_queued_work(); CHECK(removals == 1 && stat_probe() && !events.registered);
    CHECK(fixture_fstat(7, &repeated) == 0 && repeated.st_size == first.st_size);
    CHECK(stat_calls == 3 && module_reads == 1 && events.next == 3);
    return finish();
}
static int scoped_stat(int which) {
    reset_boot(false); CHECK(arm() == 0);
    struct stat value = {0}; struct inode other_inode = rc_inode;
    struct file other_file = rc_file; other_file.inode = &other_inode;
    other_file.f_path.name = "/system/etc/init/other.rc"; fd_files[8] = &other_file;
    if (which == 0) fixture_current = &other_task;
    if (which == 1) { init_task.pid = 2; }
    if (which == 2) rc_file.f_pos = 1;
    CHECK(fixture_fstat(which == 3 ? 8 : 7, &value) == 0);
    CHECK(value.st_size == rc_inode.size && rc_file.f_op == &native_ops && events.state == EVENTS_ARMED);
    CHECK(!copy_from_calls && !copy_to_calls && !module_opens);
    init_task.pid = 1; fixture_current = &init_task; rc_file.f_pos = 0;
    CHECK(fixture_fstat(7, &value) == 0 && events.state == EVENTS_BOUND);
    CHECK(value.st_size == rc_inode.size + (loff_t)events.rc_bytes);
    if (which == 0) fixture_current = &other_task;
    if (which == 1) init_task.pid = 2;
    int copies = copy_to_calls;
    CHECK(fixture_fstat(which == 3 ? 8 : 7, &value) == 0);
    if (which == 0 || which == 1 || which == 3) {
        CHECK(value.st_size == other_inode.size && copy_to_calls == copies);
    }
    init_task.pid = 1; fixture_current = &init_task;
    CHECK(other_file.refs == 1 && other_file.f_op == &native_ops);
    return finish();
}
static int stat_failure(int which) {
    reset_boot(false); CHECK(arm() == 0); struct stat value = {12345};
    if (which == 0) stat_error = -EIO;
    if (which == 2) copy_from_error = -EFAULT;
    if (which == 3) copy_to_error = -EFAULT;
    if (which == 4) { stat_size_override = true; stat_size = rc_inode.size + 1; }
    long expected = which == 0 ? -EIO : which == 1 ? -EBADF : 0;
    CHECK(fixture_fstat(which == 1 ? 15 : 7, &value) == expected && stat_calls == 1);
    CHECK(rc_file.refs == 1 && fget_calls == 1 && fput_calls == (which == 1 ? 0 : 1));
    if (which <= 1) {
        CHECK(value.st_size == 12345 && events.state == EVENTS_ARMED && !copy_from_calls && !copy_to_calls);
    } else {
        CHECK(events.state == EVENTS_BOUND);
        CHECK(value.st_size == rc_inode.size + (which == 4 ? 1 : 0));
        CHECK(copy_to_calls == (which == 3 ? 1 : 0));
        CHECK(diagnostic_count("stage=size-copy error=-14") == (which == 4 ? 0 : 1));
    }
    return finish();
}
static int changed_inode(void) {
    reset_boot(false); CHECK(arm() == 0 && bind_file() == 0);
    ++rc_inode.size; struct stat value = {0};
    CHECK(fixture_fstat(7, &value) == 0 && value.st_size == rc_inode.size);
    CHECK(copy_from_calls == 1 && !copy_to_calls && !module_opens);
    return finish();
}
static int registration_failure(void) {
    reset_boot(false); second_probe_error = -EPERM;
    CHECK(arm() == -EPERM && registrations == 2 && removals == 1);
    CHECK(events.state == EVENTS_OFF && !events.owner && !events.rc_bytes);
    CHECK(!events.registered && !stat_probe() && !events.registration_ref);
    CHECK(!bridge_module.refs && init_task.refs == 1 && !queued_work);
    return finish();
}
static int lifecycle(int which) {
    reset_boot(false); CHECK(arm() == 0);
    struct stat value = {0}; CHECK(fixture_fstat(7, &value) == 0 && events.state == EVENTS_BOUND);
    CHECK(queued_work && !removals && stat_probe());
    if (which != 0) {
        run_queued_work(); CHECK(removals == 1 && stat_probe() && events.state == EVENTS_BOUND);
        CHECK(fixture_fstat(7, &value) == 0 && copy_to_calls == 2);
    }
    if (which == 2) {
        CHECK(msu_boot_events_stop() == -EBUSY && removals == 2 && !stat_probe() && !queued_work);
    }
    CHECK(rc_file.f_op->release(&rc_inode, &rc_file) == -EIO);
    CHECK(queued_work && events.state == EVENTS_CLOSED && init_task.refs == 1);
    if (which != 2) {
        CHECK(stat_probe() != NULL); run_queued_work(); CHECK(!stat_probe() && removals == 2);
    }
    fops_put(rc_file.f_op);
    return finish();
}
int main(int argc, char **argv) {
    CHECK(argc == 2);
    const char *name = argv[1];
    if (!strcmp(name, "sized-read")) return consume(false, true, false);
    if (!strcmp(name, "sized-read-iter")) return consume(true, true, false);
    if (!strcmp(name, "eof-read")) return consume(false, false, false);
    if (!strcmp(name, "eof-read-iter")) return consume(true, false, false);
    if (!strcmp(name, "read-before-stat-read")) return consume(false, true, true);
    if (!strcmp(name, "read-before-stat-iter")) return consume(true, true, true);
    if (!strcmp(name, "repeat-after-read")) return repeated_stat(false);
    if (!strcmp(name, "repeat-after-read-iter")) return repeated_stat(true);
    if (!strcmp(name, "other-task")) return scoped_stat(0);
    if (!strcmp(name, "same-owner-noninit")) return scoped_stat(1);
    if (!strcmp(name, "armed-nonzero-position")) return scoped_stat(2);
    if (!strcmp(name, "other-file")) return scoped_stat(3);
    if (!strcmp(name, "original-fstat-error")) return stat_failure(0);
    if (!strcmp(name, "missing-fd")) return stat_failure(1);
    if (!strcmp(name, "copy-from-error")) return stat_failure(2);
    if (!strcmp(name, "copy-to-error")) return stat_failure(3);
    if (!strcmp(name, "native-stat-size-mismatch")) return stat_failure(4);
    if (!strcmp(name, "bound-inode-size-changed")) return changed_inode();
    if (!strcmp(name, "second-probe-registration-error")) return registration_failure();
    if (!strcmp(name, "close-before-work")) return lifecycle(0);
    if (!strcmp(name, "close-after-work")) return lifecycle(1);
    if (!strcmp(name, "stop-bound-before-close")) return lifecycle(2);
    fprintf(stderr, "unknown fixture case: %s\n", name); return 2;
}
'''

RAW_CASES = r'''
static struct msu_resident_slot *slot;
static int raw_case(bool iter, int state) {
    reset_boot(iter); memset(&boot_resident, 0, sizeof boot_resident);
    void *allocation = malloc(sizeof *slot + 63); CHECK(allocation != NULL);
    slot = (void *)(((uintptr_t)allocation + 63) & ~(uintptr_t)63); memset(slot, 0, sizeof *slot);
    uintptr_t first = (uintptr_t)msu_boot_events_bind_boot_resident;
    uintptr_t last = first + 1, points[] = {(uintptr_t)&events, (uintptr_t)&boot_resident};
    size_t sizes[] = {sizeof events, sizeof boot_resident};
    for (size_t i = 0; i < 2; ++i) {
        if (points[i] < first) first = points[i];
        if (points[i] + sizes[i] > last) last = points[i] + sizes[i];
    }
    CHECK((uintptr_t)slot < first || (uintptr_t)slot >= last);
    slot->boot_magic = MSU_RESIDENT_BOOT_MAGIC; slot->state = MSU_RESIDENT_INITIALIZING;
    CHECK(msu_boot_events_bind_boot_resident(slot, (void *)first, last - first) == 0);
    CHECK(arm() == 0 && registrations == 2);
    struct stat value = {0};
    CHECK(fixture_fstat(7, &value) == 0 && value.st_size == rc_inode.size);
    CHECK(bind_file() == 0 && events.state == EVENTS_ARMED && !copy_to_calls && !queued_work);
    slot->memory = first; slot->allocation_bytes = last - first;
    slot->state = state == 0 ? MSU_RESIDENT_READY : state == 1 ? MSU_RESIDENT_QUARANTINED : MSU_RESIDENT_READY;
    if (state == 2) ++slot->allocation_bytes;
    CHECK(fixture_fstat(7, &value) == 0);
    if (state == 0) {
        CHECK(value.st_size == rc_inode.size + (loff_t)events.rc_bytes && events.state == EVENTS_BOUND);
        CHECK(events.proxy.owner == NULL && !bridge_module.refs);
        char output[1024]; size_t used = 0;
        while (used < (size_t)value.st_size) {
            ssize_t got = read_file(output + used, min((size_t)value.st_size - used, 5));
            CHECK(got > 0); used += (size_t)got;
        }
        CHECK(used == sizeof original_bytes - 1 + events.rc_bytes);
        CHECK(!memcmp(output, original_bytes, sizeof original_bytes - 1));
        CHECK(!memcmp(output + sizeof original_bytes - 1, events.rc, events.rc_bytes));
        CHECK(rc_file.f_op->release(&rc_inode, &rc_file) == -EIO); fops_put(rc_file.f_op);
    } else {
        CHECK(value.st_size == rc_inode.size && !copy_to_calls && events.state == EVENTS_ARMED);
        CHECK(bind_file() == 0 && rc_file.f_op == &native_ops && !queued_work);
    }
    run_queued_work(); CHECK(msu_boot_events_stop() == 0 && removals == 2);
    CHECK(!registered_probes[0] && !registered_probes[1] && init_task.refs == 1);
    CHECK(!bridge_module.refs && !module_get_calls && !preinit_releases);
    free(allocation);
    return 0;
}
int main(int argc, char **argv) {
    CHECK(argc == 2);
    if (!strcmp(argv[1], "raw-ready-read")) return raw_case(false, 0);
    if (!strcmp(argv[1], "raw-ready-iter")) return raw_case(true, 0);
    if (!strcmp(argv[1], "raw-quarantined")) return raw_case(false, 1);
    if (!strcmp(argv[1], "raw-allocation-mismatch")) return raw_case(false, 2);
    return 2;
}
'''

NORMAL_CASES = (
    "sized-read", "sized-read-iter", "eof-read", "eof-read-iter",
    "read-before-stat-read", "read-before-stat-iter", "repeat-after-read", "repeat-after-read-iter",
    "other-task", "same-owner-noninit", "armed-nonzero-position", "other-file",
    "original-fstat-error", "missing-fd", "copy-from-error", "copy-to-error",
    "native-stat-size-mismatch", "bound-inode-size-changed", "second-probe-registration-error",
    "close-before-work", "close-after-work", "stop-bound-before-close",
)
RAW_NAMES = ("raw-ready-read", "raw-ready-iter", "raw-quarantined", "raw-allocation-mismatch")


def run_suite(out, boot_source=None, cases=None, raw=True):
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    boot_source = Path(boot_source or common.BRIDGE / "boot_events.c").resolve()
    inputs = [Path(__file__), HERE / "test_boot_events.py", boot_source, common.BRIDGE / "boot_events.h"]
    kernel = common.REPO / "runtime/ultra/identity/kernel"
    inputs += [kernel / name for name in ("manager_deployment_namespace.h", "manager_claim_loader.h", "manager_resident_abi.h")]
    before = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
    source = boot_source.read_text(encoding="utf-8-sig")
    (out / "boot_events.c").write_bytes(boot_source.read_bytes())
    for p in inputs[3:]:
        (out / p.name).write_bytes(p.read_bytes())
    for name in ("cred", "dcache", "err", "fs", "file", "fcntl", "slab", "irqflags", "kernel", "kprobes",
                 "limits", "module", "mutex", "pid", "preempt", "sched", "sched/task", "string", "uaccess", "uio", "workqueue", "types"):
        path = out / "linux" / (name + ".h")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("/* explicit mocked kernel boundary */\n")
    for name in ("ptrace", "stat"):
        path = out / "asm" / (name + ".h")
        path.parent.mkdir(exist_ok=True)
        path.write_text("/* explicit mocked ARM64 syscall boundary */\n")
    (out / "manager_dynamic_layout.h").write_text("/* explicit field boundary mock */\n")
    (out / "preinit.h").write_text("void msu_preinit_release(void);\n")
    env = dict(os.environ)
    if os.name == "nt":
        env["PATH"] = str(Path(common.CC).resolve().parent) + os.pathsep + env.get("PATH", "")
    result = {"inputs": before, "commands": [], "cases": [], "deviceTested": False,
              "scope": "real boot_events.c; mocked VFS/syscall and kernel scheduling; no Android init or target ABI/CFI execution"}
    prefix = "#define FIXTURE_HAS_STAT_PROBE " + str(int("struct kprobe stat_probe;" in source)) + "\n"
    shared = common.CASES.split("static int close_file(")[0]
    for mode, names, body in (("normal", cases or NORMAL_CASES, CASES), ("raw", RAW_NAMES if raw else (), RAW_CASES)):
        if not names:
            continue
        definitions = common.DEFINITIONS
        mode_prefix = ""
        if mode == "raw":
            mode_prefix = "#define MSU_BOOT_EVENTS_RAW_RESIDENT 1\n"
            definitions = definitions.replace("typedef unsigned int u32;", "typedef unsigned char u8;\ntypedef unsigned short u16;\ntypedef long long s64;\ntypedef unsigned int u32;")
        fixture = out / (mode + "-fixture.c")
        fixture.write_text(prefix + mode_prefix + definitions + '\n#include "boot_events.c"\n' + shared + body)
        binary = out / (mode + "-fixture.exe")
        argv = [common.CC, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-UNDEBUG", *common.HOST_FLAGS,
                "-I" + str(out), str(fixture), "-o", str(binary)]
        done = subprocess.run(argv, capture_output=True, text=True, timeout=25, env=env)
        (out / (mode + "-compile.log")).write_text(done.stdout + done.stderr)
        result["commands"].append({"argv": argv, "exit": done.returncode})
        if done.returncode:
            break
        for name in names:
            argv = [str(binary), name]
            done = subprocess.run(argv, capture_output=True, text=True, timeout=5, env=env)
            (out / (name + ".log")).write_text(done.stdout + done.stderr)
            result["cases"].append({"name": name, "argv": argv, "exit": done.returncode})
    result["sourceInputsStable"] = all(before[str(p)] == hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs)
    result["passedCases"] = sum(c["exit"] == 0 for c in result["cases"])
    result["passed"] = (result["sourceInputsStable"] and all(c["exit"] == 0 for c in result["commands"] + result["cases"])
                        and len(result["cases"]) == len(cases or NORMAL_CASES) + (len(RAW_NAMES) if raw else 0))
    (out / "RESULT.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


class SizedReaderChecks(unittest.TestCase):
    def test_real_sized_and_eof_consumers(self):
        with tempfile.TemporaryDirectory(prefix="bridge-sized-reader-") as directory:
            result = run_suite(directory)
            self.assertTrue(result["passed"], result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--boot-source", type=Path)
    parser.add_argument("--case", action="append", choices=NORMAL_CASES)
    parser.add_argument("--skip-raw", action="store_true")
    args = parser.parse_args()
    if args.out:
        result = run_suite(args.out, args.boot_source, args.case, not args.skip_raw)
        print(json.dumps({k: result[k] for k in ("passed", "passedCases", "cases", "sourceInputsStable")}, indent=2))
        raise SystemExit(0 if result["passed"] else 1)
    unittest.main(argv=[__file__])
