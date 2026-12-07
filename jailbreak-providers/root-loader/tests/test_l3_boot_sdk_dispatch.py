"""Gateway dispatch contract: status-view code must not touch boot-SDK control.

The `maplesu_policy_control` listener is the transport for `libmaplesu_policy.so
boot-sdk-info/boot-sdk-start` (CLI contract: prctl returns the control result and
the packet is written by `msu_boot_sdk_control`). A regression in the status-view
integration once left this path hanging/broken, so this test extracts the
production dispatch functions unchanged and proves:

* boot-SDK-tagged prctl calls dispatch to `msu_boot_sdk_control` exactly once and
  return its result unchanged;
* no status-view work runs for boot-SDK or policy-hook packets;
* status-tagged packets dispatch only to the status handler;
* the pre-handler redirects exactly the three recognised families and nothing
  else (an unknown packet falls through to the native prctl path).
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "jailbreak-providers/dirtyfrag/tests"))
from test_l3_arm import definition, host_compiler

POLICY = ROOT / "jailbreak-providers/root-loader/module/maplesu_policy_control.h"
ABIS = ROOT / "jailbreak-providers/root-loader"

FIXTURE = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef unsigned char u8;
typedef unsigned int u32;
typedef uint64_t u64;
typedef uintptr_t uptr;
#define MAPLESU_NULL ((void*)0)
#define MAPLESU_NOCFI
#define MAPLESU_KERNEL_VA_MIN 0UL  /* harness pointers are host addresses */
#define MAPLESU_L3_BOOT_SDK 1
struct kprobe;
struct pt_regs;
struct maplesu_pt_regs { u64 regs[31]; u64 sp,pc,pstate; };
#define CHECK(x) do { if(!(x)){fprintf(stderr,"CHECK line=%d: %s\n",__LINE__,#x);abort();} } while(0)
#include "policy_hook_abi.h"
#include "boot_sdk_abi.h"
#include "selinux_hide_abi.h"

static unsigned maplesu_policy_available = 1, maplesu_sdk_available = 1;
static unsigned sdk_calls, policy_calls, status_calls, retain_calls;
static int maplesu_policy_subject(void) { return 1; }
static int msu_policy_embedded_retain(void) { retain_calls++; return 0; }
static int maplesu_status_matches(const struct maplesu_pt_regs *a)
{
    return a && (u32)a->regs[0] == 4 && (u32)a->regs[1] == MSU_STATUS_OP &&
        (u32)a->regs[2] == MSU_STATUS_TAG_LO && (u32)a->regs[3] == MSU_STATUS_TAG_HI;
}
static int maplesu_sdk_matches(const struct maplesu_pt_regs *a)
{
    return a && (u32)a->regs[0] == 4 && (u32)a->regs[1] == MSU_BOOT_SDK_OP &&
        (u32)a->regs[2] == MSU_BOOT_SDK_TAG_LO && (u32)a->regs[3] == MSU_BOOT_SDK_TAG_HI;
}
static int maplesu_policy_matches(const struct maplesu_pt_regs *a)
{
    return a && (u32)a->regs[0] == 4 && (u32)a->regs[1] == MSU_POLICY_HOOK_OP &&
        (u32)a->regs[2] == MSU_POLICY_HOOK_TAG_LO && (u32)a->regs[3] == MSU_POLICY_HOOK_TAG_HI;
}
static int maplesu_status_control(uptr user) { status_calls++; return 55 + (int)(user != 0); }
static long msu_boot_sdk_control(uptr user) { sdk_calls++; return 77; }
static long msu_policy_ioctl(void *file, unsigned int command, unsigned long argument)
{
    (void)file; (void)command; (void)argument; policy_calls++; return 66;
}
"""

MAIN = r"""
static struct maplesu_pt_regs args_for(unsigned op, unsigned lo, unsigned hi, u64 packet)
{
    struct maplesu_pt_regs a;
    memset(&a, 0, sizeof(a));
    a.regs[0] = 4; a.regs[1] = op; a.regs[2] = lo; a.regs[3] = hi; a.regs[4] = packet;
    return a;
}
int main(void)
{
    struct maplesu_pt_regs args;
    struct maplesu_pt_regs frame;
    u64 packet = 0x1234;

    /* boot-SDK packet: exactly one sdk call, result propagated, no status work. */
    args = args_for(MSU_BOOT_SDK_OP, MSU_BOOT_SDK_TAG_LO, MSU_BOOT_SDK_TAG_HI, packet);
    CHECK(maplesu_policy_control(&args) == 77);
    CHECK(sdk_calls == 1 && status_calls == 0 && policy_calls == 0);

    /* policy-hook packet: exactly one ioctl call, no status work. */
    policy_calls = 0;
    args = args_for(MSU_POLICY_HOOK_OP, MSU_POLICY_HOOK_TAG_LO, MSU_POLICY_HOOK_TAG_HI, packet);
    CHECK(maplesu_policy_control(&args) == 66);
    CHECK(policy_calls == 1 && sdk_calls == 1 && status_calls == 0);

    /* status packet: only the status handler runs. */
    status_calls = 0;
    args = args_for(MSU_STATUS_OP, MSU_STATUS_TAG_LO, MSU_STATUS_TAG_HI, packet);
    CHECK(maplesu_policy_control(&args) == 56);
    CHECK(status_calls == 1 && sdk_calls == 1 && policy_calls == 1);

    /* Unknown packet: refused without dispatching anywhere. */
    args = args_for(1, 0x11111111u, 0x22222222u, packet);
    CHECK(maplesu_policy_control(&args) == -1);
    CHECK(status_calls == 1 && sdk_calls == 1 && policy_calls == 1);

    /* Pre-handler: redirect exactly the recognised families. */
    memset(&frame, 0, sizeof(frame));
    frame.regs[0] = (u64)&args;
    args = args_for(MSU_BOOT_SDK_OP, MSU_BOOT_SDK_TAG_LO, MSU_BOOT_SDK_TAG_HI, packet);
    frame.regs[0] = (u64)&args;
    retain_calls = 0;
    CHECK(maplesu_policy_control_pre(NULL, (struct pt_regs *)&frame) == 1);
    CHECK(frame.pc == (uptr)&maplesu_policy_control && retain_calls == 1);
    frame.pc = 0;
    args = args_for(MSU_STATUS_OP, MSU_STATUS_TAG_LO, MSU_STATUS_TAG_HI, packet);
    frame.regs[0] = (u64)&args;
    CHECK(maplesu_policy_control_pre(NULL, (struct pt_regs *)&frame) == 1);
    CHECK(frame.pc == (uptr)&maplesu_policy_control);
    frame.pc = 0;
    args = args_for(1, 0x11111111u, 0x22222222u, packet);
    frame.regs[0] = (u64)&args;
    CHECK(maplesu_policy_control_pre(NULL, (struct pt_regs *)&frame) == 0);
    CHECK(frame.pc == 0);
    /* A boot-SDK packet without the resident SDK listener is not silently
     * redirected; the CLI then sees the native prctl result, never a fake reply. */
    maplesu_sdk_available = 0;
    args = args_for(MSU_BOOT_SDK_OP, MSU_BOOT_SDK_TAG_LO, MSU_BOOT_SDK_TAG_HI, packet);
    frame.regs[0] = (u64)&args;
    CHECK(maplesu_policy_control_pre(NULL, (struct pt_regs *)&frame) == 0);
    return 0;
}
"""


class BootSdkDispatchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = host_compiler()
        if compiler is None:
            raise unittest.SkipTest("host compiler unavailable")
        source = POLICY.read_text(encoding="utf-8")
        body = "\n".join(definition(source, name) for name in
                         ("maplesu_policy_control", "maplesu_policy_control_pre"))
        harness = (FIXTURE.replace('http_placeholder', '') + body + MAIN)
        cls.tmp = tempfile.TemporaryDirectory(prefix="msu-boot-sdk-dispatch-")
        cls.addClassCleanup(cls.tmp.cleanup)
        path = Path(cls.tmp.name) / "dispatch.c"
        path.write_text(harness, encoding="utf-8")
        binary = Path(cls.tmp.name) / ("dispatch.exe" if os.name == "nt" else "dispatch")
        result = subprocess.run(
            [str(compiler), "-std=c11", "-I", str(ABIS), str(path), "-o", str(binary)],
            capture_output=True, text=True)
        if result.returncode:
            raise AssertionError(result.stderr)
        cls.binary = binary

    def test_boot_sdk_control_is_isolated_from_status_view(self):
        result = subprocess.run([str(self.binary)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
