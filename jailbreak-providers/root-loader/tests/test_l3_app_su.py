#!/usr/bin/env python3
"""Host test: the L3 op-5 (Manager-endpoint-independent) grant decision.

What this test is
-----------------
The two production halves are extracted verbatim and compiled together against a
kernel-boundary fixture:

  * `module/maplesu_l3.c`: the `maplesu_l3_pre` kprobe callback (the gate);
  * `module/maplesu_boot_sdk.c`: the `MSU_SU_COMPAT` block (the published
    allowlist, its RESET/ADD/COMMIT control machine and the
    `msu_su_compat_uid_authorized` accessor the callback asks).

The fixture supplies only what the kernel would: `__arm64_sys_getuid` becomes a
fake uid, the cred pool becomes one fixture pointer, `commit_creds` is recorded,
and the user-copy helpers are a bounded table. The allowlist state machine, the
accessor, the op dispatch and the credential decision are production code.

The contract this test proves for the kill-resilience design:
  1. an allowlisted application UID's op-5 request takes exactly one root cred and
     returns after the same handover + seccomp step as the endpoint's child;
  2. an ungranted / revoked / retired / out-of-range caller is refused without a
     handover (fail closed), and the frame is never written;
  3. the allowlist is replaced atomically (RESET/ADD without COMMIT leaves the
     previous list in force; COMMIT swaps both UIDs together);
  4. op 5 carries no token: its branch never reads the token (structural), and a
     module whose pool is empty/declines refuses even an allowlisted caller;
  5. the v2 ARM/SU ops keep their frozen semantics (regression).
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LOADER = ROOT / 'jailbreak-providers/root-loader'
L3_SOURCE = LOADER / 'module/maplesu_l3.c'
BOOT_SDK = LOADER / 'module/maplesu_boot_sdk.c'
ABI_HEADER = LOADER / 'boot_sdk_abi.h'
START = '/* MSU_SU_COMPAT_BLOCK_START'
END = '/* MSU_SU_COMPAT_BLOCK_END */'

sys.path.insert(0, str(ROOT / 'jailbreak-providers/dirtyfrag/tests'))
sys.path.insert(0, str(LOADER))
from test_l3_arm import definition, host_compiler, c_define       # noqa: E402
import build_root_module as builder                               # noqa: E402

# Every constant the extracted callback reads from its build. The values are read
# out of the production source, never typed here: a source edit moves the fixture
# with it, and the assertion against L3_ABI catches an unannounced renumbering.
ABI_DEFINES = (
    'MAPLESU_L3_OPTION', 'MAPLESU_L3_OP_ARM', 'MAPLESU_L3_OP_SU',
    'MAPLESU_L3_OP_APP_SU', 'MAPLESU_L3_APP_SU_TAG_LO',
    'MAPLESU_L3_APP_SU_TAG_HI', 'MAPLESU_L3_OP_ORIGIN',
    'MAPLESU_L3_ORIGIN_TAG_LO', 'MAPLESU_L3_ORIGIN_TAG_HI',
    'MAPLESU_L3_OWNER_MIN', 'MAPLESU_L3_OWNER_MAX',
    'MAPLESU_EPERM', 'MAPLESU_ENOMEM', 'MSU_POLICY_HOOK_OP',
    'MSU_POLICY_HOOK_TAG_LO', 'MSU_POLICY_HOOK_TAG_HI', 'MSU_STATUS_OP',
    'MSU_STATUS_TAG_LO', 'MSU_STATUS_TAG_HI',
)

FIXTURE_PRELUDE = r"""
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "boot_sdk_abi.h"

/* The kernel's 64-bit `unsigned long` on the Windows host ABI. */
typedef unsigned long long uptr;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned char u8;
#define MSU_PH_NOCFI
#define MAPLESU_NULL ((void *)0)
#define MAPLESU_KERNEL_VA_MIN 1ull
#define MAPLESU_TAG "maplesu_l3: "

/* The extracted callback reads this layout exactly like the kernel's pt_regs. */
struct pt_regs { u64 regs[31]; };
struct maplesu_pt_regs { u64 regs[31]; u64 sp, pc, pstate; };
struct kprobe { int pad; };
struct maplesu_selinux_state { u8 enforcing; };
static struct maplesu_selinux_state fixture_selinux;
static struct maplesu_selinux_state *maplesu_selinux = &fixture_selinux;

/* The boot-SDK block's boundary: nofault reads and bounded user copies.  The
 * accessor and control machine never touch either; the constants keep the block
 * compiling exactly as it does in the module. */
#define MSU_BS_TASK_CRED 2080u
#define MSU_BS_CRED_UID 8u
#define MSU_BS_REGS_X0 0u
#define MSU_BS_REGS_SP 248u
#define KERNEL_VA 0xffff000000000000ull
#define TASK_AT (KERNEL_VA + 0x10000ull)
#define CRED_AT (KERNEL_VA + 0x20000ull)
static u32 boundary_uid;
static uptr sdk_current_task(void) { return TASK_AT; }
static long read_kernel(void *dst, const void *src, unsigned long bytes)
{
    (void)bytes;
    if ((uptr)src == TASK_AT + MSU_BS_TASK_CRED) { *(uptr *)dst = CRED_AT; return 0; }
    if ((uptr)src == CRED_AT + MSU_BS_CRED_UID) { *(u32 *)dst = boundary_uid; return 0; }
    return -14;
}
static long copy_in(void *dst, const void *src, unsigned long bytes)
{ (void)dst; (void)src; (void)bytes; return -14; }
static long copy_out(void *dst, const void *src, unsigned long bytes)
{ (void)dst; (void)src; (void)bytes; return -14; }
static void zero(void *at, unsigned long bytes) { memset(at, 0, bytes); }

/* The L3 gate's boundary, extracted from the production source. */
static u32 fake_uid;
static uptr fake_pool_cred;
static unsigned handovers;
static unsigned seccomp_disables;
static unsigned denies;
static unsigned deny_errno;
static unsigned deny_uid;
static char last_printk[160];
static unsigned compat_grants;
static u32 maplesu_armed;
static u32 maplesu_ready;
static u64 maplesu_token;
static u32 maplesu_owner_uid;
static u32 maplesu_pool_count;
static u32 maplesu_arm_denied, maplesu_su_denied;
/* ABI v4 op-6 escaped-exec caller-identity claim: the production callback is
 * compiled with MAPLESU_L3_BOOT_SDK (they exist only on the boot-SDK carriers),
 * and the fixture supplies the three L3-core helpers it calls. */
static u32 maplesu_origin_denied;
static unsigned origin_claims, origin_writes, origin_denies;
static int origin_root_cred = 1;
static int origin_claim_result = 0;
static u32 origin_uid = 0;
static int origin_write_result = 0;
static uptr origin_write_at;
static u32 origin_write_value;

static uptr maplesu_current_task(void)
{
    /* The fixture's static task address; the claim stub ignores it. */
    return (uptr)0xffff00000000abcdull;
}
static int maplesu_module_root_cred(uptr task)
{
    (void)task;
    return origin_root_cred;
}
static int maplesu_su_origin_claim(uptr task, u32 *uid)
{
    (void)task;
    ++origin_claims;
    if (origin_claim_result) return -1;
    *uid = origin_uid;
    return 0;
}
static int maplesu_origin_uid_write(uptr destination, const u32 *uid)
{
    ++origin_writes;
    origin_write_at = destination;
    if (origin_write_result) return -1;
    origin_write_value = *uid;
    return 0;
}
static void reset_origin_fixture(void)
{
    origin_claims = origin_writes = origin_denies = 0;
    origin_root_cred = 1;
    origin_claim_result = 0;
    origin_uid = 0;
    origin_write_result = 0;
    origin_write_at = 0;
    origin_write_value = 0;
}

static u32 maplesu_caller_uid(const struct maplesu_pt_regs *frame)
{ (void)frame; return fake_uid; }
static uptr maplesu_pool_take(void)
{
    if (!fake_pool_cred) return 0;
    ++maplesu_pool_count;
    return fake_pool_cred;
}
static uptr committed_cred;
static void maplesu_handover(uptr cred) { ++handovers; committed_cred = cred; }
static void maplesu_root_seccomp_disable(void) { ++seccomp_disables; }
static int maplesu_deny(u32 *slot, u32 op, int error, u32 uid)
{
    (void)op;
    ++denies;
    if (slot) ++*slot;
    deny_errno = (unsigned)error;
    deny_uid = uid;
    return 0;
}
static long maplesu_status_control(uptr user)
{ (void)user; return 0; }
static int _printk(const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(last_printk, sizeof last_printk, format, arguments);
    va_end(arguments);
    if (strstr(last_printk, "sucompat granted")) ++compat_grants;
    return 0;
}

/* The production allowlist block, verbatim. */
#include "sucompat_block.inc"

/* The production callback, verbatim. */
#include "l3_pre.inc"

/* --- fixture drivers ----------------------------------------------------- */
static struct maplesu_pt_regs argp;
static struct maplesu_pt_regs frame;
static u64 saved_frame[sizeof(struct maplesu_pt_regs) / sizeof(u64)];

static void begin_call(u32 option, u32 op, u32 arg3, u32 arg4, u32 arg5, u32 uid)
{
    memset(&argp, 0, sizeof argp);
    memset(&frame, 0, sizeof frame);
    argp.regs[0] = option;
    argp.regs[1] = op;
    argp.regs[2] = arg3;
    argp.regs[3] = arg4;
    argp.regs[4] = arg5;
    frame.regs[0] = (uptr)&argp;
    memcpy(saved_frame, &frame, sizeof frame);
    fake_uid = uid;
    handovers = 0;
    seccomp_disables = 0;
    denies = 0;
    deny_errno = 0;
    deny_uid = 0xffffffffu;
    committed_cred = 0;
    last_printk[0] = 0;
    compat_grants = 0;
}

static int call_gate(void)
{ return maplesu_l3_pre(NULL, (struct pt_regs *)&frame); }

static int frame_unchanged(void)
{ return memcmp(&frame, saved_frame, sizeof frame) == 0; }

/* Publication through the PRODUCTION control machine (RESET/ADD/COMMIT). */
static struct msu_boot_sdk_su_compat record;
static void add_entry(u32 uid, const char *path)
{
    struct msu_boot_sdk_su_entry *entry = &record.entries[record.count++];
    entry->uid = uid;
    entry->length = (u32)strlen(path);
    memcpy(entry->path, path, entry->length + 1);
}
static int publish_one(u32 uid)
{
    record = (struct msu_boot_sdk_su_compat){0};
    record.version = MSU_BOOT_SDK_SU_VERSION;
    record.action = MSU_BOOT_SDK_SU_ACTION_RESET;
    if (msu_su_compat_control(&record)) return 1;
    record = (struct msu_boot_sdk_su_compat){0};
    record.version = MSU_BOOT_SDK_SU_VERSION;
    record.action = MSU_BOOT_SDK_SU_ACTION_ADD;
    add_entry(uid, "/data/app/x/base/lib/arm64/su");
    if (msu_su_compat_control(&record)) return 2;
    record = (struct msu_boot_sdk_su_compat){0};
    record.version = MSU_BOOT_SDK_SU_VERSION;
    record.action = MSU_BOOT_SDK_SU_ACTION_COMMIT;
    return msu_su_compat_control(&record) ? 3 : 0;
}
static void clear_list(void)
{
    record = (struct msu_boot_sdk_su_compat){0};
    record.version = MSU_BOOT_SDK_SU_VERSION;
    record.action = MSU_BOOT_SDK_SU_ACTION_RESET;
    (void)msu_su_compat_control(&record);
    record = (struct msu_boot_sdk_su_compat){0};
    record.version = MSU_BOOT_SDK_SU_VERSION;
    record.action = MSU_BOOT_SDK_SU_ACTION_COMMIT;
    (void)msu_su_compat_control(&record);
}

static unsigned checks, failures;
#define CHECK(value) do { ++checks; if (!(value)) { ++failures; \
    fprintf(stderr, "line %d: %s\n", __LINE__, #value); } } while (0)

int main(void)
{
    /* The production module only honours the list when both exec hooks are
     * resident (ABI v2); the fixture represents a fully bootstrapped module. */
    msu_su_hooks_ready = 1;
    /* 1. The boot-SDK accessor is the op-5 authority: exact uid membership. */
    CHECK(publish_one(10123u) == 0);
    CHECK(msu_su_compat_uid_authorized(10123u) == 1);
    CHECK(msu_su_compat_uid_authorized(10124u) == 0);
    CHECK(msu_su_compat_uid_authorized(0u) == 0);
    CHECK(msu_su_compat_uid_authorized(1000u) == 0);
    CHECK(msu_su_compat_uid_authorized(9999u) == 0);
    CHECK(msu_su_compat_uid_authorized(100000u) == 0);
    CHECK(msu_su_compat_uid_authorized(0xffffffffu) == 0);

    /* 2. An allowlisted UID's op-5 request takes exactly one cred. */
    maplesu_armed = 1; maplesu_ready = 1; maplesu_owner_uid = 10155u;
    fake_pool_cred = (uptr)0x1234;
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 10123u);
    CHECK(call_gate() == 0);
    CHECK(frame_unchanged());
    CHECK(handovers == 1);
    CHECK(committed_cred == fake_pool_cred);
    CHECK(seccomp_disables == 1);
    CHECK(denies == 0);
    CHECK(compat_grants == 1);
    CHECK(strstr(last_printk, "sucompat granted uid=10123") != NULL);
    CHECK(strstr(last_printk, "10123") != NULL);

    /* 3. An ungranted UID is refused without a handover. */
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 10200u);
    CHECK(call_gate() == 0);
    CHECK(frame_unchanged());
    CHECK(handovers == 0);
    CHECK(seccomp_disables == 0);
    CHECK(denies == 1);
    CHECK(deny_errno == 1);          /* -EPERM */
    CHECK(deny_uid == 10200u);       /* the refusal names the ungranted caller */

    /* 4. Root and system UIDs cannot use the app path (range is the allowlist's). */
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 0u);
    CHECK(call_gate() == 0); CHECK(handovers == 0); CHECK(denies == 1);
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 1000u);
    CHECK(call_gate() == 0); CHECK(handovers == 0); CHECK(denies == 1);

    /* 5. Wrong tags do not reach the op-5 branch: deny-by-default, no cred. */
    begin_call(4u, 5u, 0xdeadbeefu, 0x4d535533u, 0u, 10123u);
    CHECK(call_gate() == 0); CHECK(frame_unchanged());
    CHECK(handovers == 0); CHECK(denies == 1); CHECK(compat_grants == 0);
    begin_call(4u, 6u, 0x53555041u, 0x4d535533u, 0u, 10123u);
    CHECK(call_gate() == 0); CHECK(handovers == 0); CHECK(denies == 1);

    /* 6. Native PR_SET_DUMPABLE (zero arg3/arg4) is observed, never gated. */
    begin_call(4u, 5u, 0u, 0u, 0u, 10123u);
    CHECK(call_gate() == 0);
    CHECK(frame_unchanged());
    CHECK(handovers == 0); CHECK(denies == 0); CHECK(seccomp_disables == 0);
    begin_call(4u, 0u, 0u, 0u, 0u, 10123u);
    CHECK(call_gate() == 0);
    CHECK(handovers == 0); CHECK(denies == 0);

    /* 7. Revocation is a list replacement: after COMMIT the old uid is gone. */
    CHECK(publish_one(10124u) == 0);
    CHECK(msu_su_compat_uid_authorized(10123u) == 0);
    CHECK(msu_su_compat_uid_authorized(10124u) == 1);
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 10123u);
    CHECK(call_gate() == 0); CHECK(handovers == 0); CHECK(denies == 1);
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 10124u);
    CHECK(call_gate() == 0); CHECK(handovers == 1); CHECK(denies == 0);

    /* 8. A failed publication (RESET+ADD, no COMMIT) leaves the old list live. */
    record = (struct msu_boot_sdk_su_compat){0};
    record.version = MSU_BOOT_SDK_SU_VERSION;
    record.action = MSU_BOOT_SDK_SU_ACTION_RESET;
    CHECK(msu_su_compat_control(&record) == 0);
    record = (struct msu_boot_sdk_su_compat){0};
    record.version = MSU_BOOT_SDK_SU_VERSION;
    record.action = MSU_BOOT_SDK_SU_ACTION_ADD;
    add_entry(10125u, "/data/app/y/base/lib/arm64/su");
    CHECK(msu_su_compat_control(&record) == 0);
    CHECK(msu_su_compat_uid_authorized(10124u) == 1);   /* still the published list */
    CHECK(msu_su_compat_uid_authorized(10125u) == 0);
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 10124u);
    CHECK(call_gate() == 0); CHECK(handovers == 1);

    /* 9. Retiring the list (module cleanup) revokes every op-5 grant. */
    msu_su_compat_retire();
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 10124u);
    CHECK(call_gate() == 0);
    CHECK(handovers == 0); CHECK(denies == 1);
    CHECK(msu_su_compat_uid_authorized(10124u) == 0);

    /* 10. An empty list / empty pool refuses even an allowlisted caller. */
    CHECK(publish_one(10123u) == 0);
    fake_pool_cred = 0;
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 10123u);
    CHECK(call_gate() == 0);
    CHECK(handovers == 0);
    CHECK(denies == 1);
    CHECK(deny_errno == 12);         /* -ENOMEM */

    /* 11. The v2 ops are unchanged: SU needs the armed gate + token + owner uid. */
    fake_pool_cred = (uptr)0x5678;
    maplesu_token = 0x1122334455667788ull;
    maplesu_owner_uid = 10686u;
    begin_call(4u, 1u, (u32)maplesu_token, (u32)(maplesu_token >> 32), 0u, 10686u);
    CHECK(call_gate() == 0);
    CHECK(handovers == 1);
    CHECK(committed_cred == fake_pool_cred);
    begin_call(4u, 1u, (u32)maplesu_token, (u32)(maplesu_token >> 32), 0u, 10123u);
    CHECK(call_gate() == 0);
    CHECK(handovers == 0);
    begin_call(4u, 1u, (u32)maplesu_token ^ 1u, (u32)(maplesu_token >> 32), 0u, 10686u);
    CHECK(call_gate() == 0);
    CHECK(handovers == 0);
    maplesu_armed = 0;
    begin_call(4u, 1u, (u32)maplesu_token, (u32)(maplesu_token >> 32), 0u, 10686u);
    CHECK(call_gate() == 0);
    CHECK(handovers == 0);
    maplesu_armed = 1;
    begin_call(4u, 0u, 1u, 2u, 10123u, 0u);   /* ARM by uid 0 */
    fixture_selinux.enforcing = 0;
    CHECK(call_gate() == 0);

    /* 12. The op-5 path never reads the L3 token: a zero-token fixture still grants. */
    maplesu_token = 0;
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 10123u);
    CHECK(call_gate() == 0);
    CHECK(handovers == 1);
    CHECK(denies == 0);

    /* 13. ABI v4 op 6: the escaped standard-SU client claims its caller uid.
     * The claim is task+credential based, not ARM-readiness based, so it works
     * with the gate not ready (the delivered client never arms the gate). */
    maplesu_ready = 0;
    reset_origin_fixture();
    origin_uid = 10123u;
    begin_call(4u, 6u, 0x4f524947u, 0x2d33554du, 0x4000u, 0u);
    CHECK(call_gate() == 0);
    CHECK(frame_unchanged());
    CHECK(origin_claims == 1);
    CHECK(origin_writes == 1);
    CHECK(origin_write_at == 0x4000u);        /* the caller's own user pointer */
    CHECK(origin_write_value == 10123u);      /* exactly the recorded app uid */
    CHECK(handovers == 0);                     /* a claim never mints a credential */
    CHECK(denies == 0);
    /* A caller without the module's root credential marker is refused before the
     * record lookup: an app process cannot claim a record. */
    reset_origin_fixture();
    origin_root_cred = 0;
    begin_call(4u, 6u, 0x4f524947u, 0x2d33554du, 0x4000u, 0u);
    CHECK(call_gate() == 0);
    CHECK(origin_claims == 0); CHECK(origin_writes == 0); CHECK(denies == 1);
    /* No record for this task (already claimed / never escaped). */
    reset_origin_fixture();
    origin_claim_result = -1;
    begin_call(4u, 6u, 0x4f524947u, 0x2d33554du, 0x4000u, 0u);
    CHECK(call_gate() == 0);
    CHECK(origin_claims == 1); CHECK(origin_writes == 0); CHECK(denies == 1);
    /* The user write is the last step: a fault (e.g. a kernel pointer) refuses
     * the claim instead of half-applying it. */
    reset_origin_fixture();
    origin_write_result = -1;
    begin_call(4u, 6u, 0x4f524947u, 0x2d33554du, 0x4000u, 0u);
    CHECK(call_gate() == 0);
    CHECK(origin_claims == 1); CHECK(origin_writes == 1); CHECK(denies == 1);
    /* Wrong tags do not reach op 6: deny-by-default. */
    reset_origin_fixture();
    begin_call(4u, 6u, 0xdeadbeefu, 0x2d33554du, 0x4000u, 0u);
    CHECK(call_gate() == 0);
    CHECK(origin_claims == 0); CHECK(origin_writes == 0); CHECK(denies == 1);

    printf("{\"checks\":%u,\"failures\":%u,\"compatGrants\":%u,\"handovers\":%u,"
           "\"originClaims\":%u,\"originWrites\":%u}\n",
           checks, failures, compat_grants, handovers, origin_claims, origin_writes);
    return failures == 0 ? 0 : 1;
}
"""

# The kernel-boundary harness and the main() are split so the same production
# callback can also be compiled with the diagnostic switch
# (`-DMAPLESU_DIAG_NO_APP_SU=1`) and driven with a main that expects the op-5
# feature to be compiled out. That is the host-side proof that the diagnostic
# build used for a device panic bisect really disables the feature.
_FIXTURE_PARTS = FIXTURE_PRELUDE.split('\nint main(void)\n', 1)
FIXTURE_SETUP = _FIXTURE_PARTS[0] + '\n'
FIXTURE_MAIN = 'int main(void)\n' + _FIXTURE_PARTS[1]

DIAG_MAIN = r"""
int main(void)
{
    /* A diagnostic build compiles the op-5 branch out, so the identical call
     * that the production build grants must fall through to deny-by-default.
     * The fixture represents a fully bootstrapped module (both exec hooks). */
    msu_su_hooks_ready = 1;
    maplesu_armed = 1; maplesu_ready = 1; maplesu_owner_uid = 10686u;
    fake_pool_cred = (uptr)0x1234;
    CHECK(publish_one(10123u) == 0);
    /* The allowlist itself is still the boot-SDK block: only the op-5 reader is
     * compiled out, and the accessor still reports the membership. */
    CHECK(msu_su_compat_uid_authorized(10123u) == 1);
    begin_call(4u, 5u, 0x53555041u, 0x4d535533u, 0u, 10123u);
    CHECK(call_gate() == 0);
    CHECK(handovers == 0);
    CHECK(compat_grants == 0);
    CHECK(denies == 1);              /* the switch's deny-by-default case */
    CHECK(deny_errno == 1);          /* -EPERM */
    CHECK(deny_uid == 0xffffffffu);  /* the switch's deny branch names no uid */
    CHECK(seccomp_disables == 0);
    CHECK(committed_cred == 0);
    CHECK(frame_unchanged());

    /* The v2 ARM/SU path is untouched by the diagnostic switch. */
    maplesu_token = 0x1122334455667788ull;
    begin_call(4u, 1u, (u32)maplesu_token, (u32)(maplesu_token >> 32), 0u, 10686u);
    CHECK(call_gate() == 0);
    CHECK(handovers == 1);
    CHECK(committed_cred == fake_pool_cred);
    CHECK(seccomp_disables == 1);

    /* ABI v4 op 6 is a companion of the exec escape, not of op 5, so the
     * diagnostic build keeps the escaped client's one-shot identity claim. */
    maplesu_ready = 0;
    reset_origin_fixture();
    origin_uid = 10123u;
    begin_call(4u, 6u, 0x4f524947u, 0x2d33554du, 0x4000u, 0u);
    CHECK(call_gate() == 0);
    CHECK(origin_claims == 1);
    CHECK(origin_writes == 1);
    CHECK(origin_write_at == 0x4000u);
    CHECK(origin_write_value == 10123u);

    printf("{\"checks\":%u,\"failures\":%u}\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
"""


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def source_define(text, name):
    value = c_define(text, name)
    if value is None:
        raise AssertionError("missing #define " + name)
    return value


def source_macro(text, name):
    """A function-like `#define name(...)` including its line continuation."""
    match = re.search(r'(?m)^#define\s+' + re.escape(name) +
                      r'\([^)]*\)\s*\\\n[^\n]*', text)
    if match is None:
        raise AssertionError("missing function-like macro " + name)
    return match.group(0)


class AppSuKernelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.base = Path(cls.tmp.name)
        cls.l3_text = L3_SOURCE.read_text(encoding='utf-8')
        cls.sdk_text = BOOT_SDK.read_text(encoding='utf-8')
        # The other op namespaces the callback reads are their own ABI headers,
        # exactly as the module includes them.
        cls.abi_text = '\n'.join([cls.l3_text] + [
            p.read_text(encoding='utf-8') for p in (
                LOADER / 'policy_hook_abi.h',
                LOADER / 'selinux_hide_abi.h',
            )])
        # 1. The production ABI numbers this fixture compiles with.
        defines = '\n'.join('#define %s %s' % (name, source_define(cls.abi_text, name))
                            for name in ABI_DEFINES)
        defines += '\n' + source_macro(cls.abi_text, 'MAPLESU_L3_MAGIC')
        defines += '\n' + source_macro(cls.abi_text, 'MAPLESU_L3_TOKEN')
        # The op-6 claim branch exists only where the L3 boot SDK is the carrier;
        # defining it makes the fixture compile and drive that production branch.
        defines += '\n#define MAPLESU_L3_BOOT_SDK 1\n'
        defines += '#define MAPLESU_L3_ORIGIN_SLOTS 8u\n'
        # 2. The extracted boot-SDK block and callback, verbatim.
        start = cls.sdk_text.index(START)
        end = cls.sdk_text.index(END) + len(END)
        (cls.base / 'sucompat_block.inc').write_text(
            cls.sdk_text[start:end] + '\n', encoding='utf-8')
        shutil.copyfile(ABI_HEADER, cls.base / 'boot_sdk_abi.h')
        body = definition(cls.l3_text, 'maplesu_l3_pre')
        if body is None:
            raise AssertionError('maplesu_l3_pre is missing from maplesu_l3.c')
        (cls.base / 'l3_pre.inc').write_text(body + '\n', encoding='utf-8')
        (cls.base / 'fixture.c').write_text(
            defines + '\n' + FIXTURE_SETUP + FIXTURE_MAIN, encoding='utf-8')
        (cls.base / 'fixture-diag.c').write_text(
            defines + '\n' + FIXTURE_SETUP + DIAG_MAIN, encoding='utf-8')
        cls.cc = host_compiler()
        if cls.cc is None:
            raise unittest.SkipTest('host C compiler missing')
        # A mingw gcc needs the DLLs that live next to it; the repo's own host
        # runners do the same thing.
        os.environ['PATH'] = str(cls.cc.parent) + os.pathsep + os.environ.get('PATH', '')
        common = [str(cls.cc), '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                  '-Wno-unused-function', '-I' + str(cls.base), '-I' + str(LOADER)]
        cls.binary = cls.base / ('app-su.exe' if os.name == 'nt' else 'app-su')
        compiled = subprocess.run(common + [str(cls.base / 'fixture.c'),
                                            '-o', str(cls.binary)],
                                  capture_output=True, text=True, timeout=180)
        if compiled.returncode:
            raise AssertionError((compiled.stdout or '') + (compiled.stderr or ''))
        cls.result = subprocess.run([str(cls.binary)], capture_output=True,
                                    text=True, timeout=120)
        cls.receipt = json.loads(cls.result.stdout.strip().splitlines()[-1])
        cls.diag_binary = cls.base / ('app-su-diag.exe' if os.name == 'nt'
                                      else 'app-su-diag')
        compiled = subprocess.run(common + ['-DMAPLESU_DIAG_NO_APP_SU=1',
                                            str(cls.base / 'fixture-diag.c'),
                                            '-o', str(cls.diag_binary)],
                                  capture_output=True, text=True, timeout=180)
        if compiled.returncode:
            raise AssertionError((compiled.stdout or '') + (compiled.stderr or ''))
        cls.diag_result = subprocess.run([str(cls.diag_binary)], capture_output=True,
                                         text=True, timeout=120)
        cls.diag_receipt = json.loads(cls.diag_result.stdout.strip().splitlines()[-1])
        (cls.base / 'RESULT.json').write_text(json.dumps({
            'schema': 'maplesu-l3-app-su-host-v2',
            'sources': {str(p.relative_to(ROOT)): None for p in (L3_SOURCE, BOOT_SDK)},
            "defines": {name: source_define(cls.abi_text, name) for name in ABI_DEFINES},
            'production': {'exit': cls.result.returncode, 'stdout': cls.result.stdout,
                           'stderr': cls.result.stderr, 'checks': cls.receipt},
            'diagnosticNoAppSu': {'exit': cls.diag_result.returncode,
                                  'stdout': cls.diag_result.stdout,
                                  'stderr': cls.diag_result.stderr,
                                  'checks': cls.diag_receipt},
        }, indent=2) + '\n', encoding='utf-8')

    def test_all_checks_pass(self):
        self.assertEqual(self.result.returncode, 0, self.result.stdout + self.result.stderr)
        self.assertEqual(self.receipt['failures'], 0)
        self.assertGreater(self.receipt['checks'], 40)

    def test_diagnostic_switch_compiles_the_op5_grant_out(self):
        """`-DMAPLESU_DIAG_NO_APP_SU=1` really disables the feature it claims to."""
        self.assertEqual(self.diag_result.returncode, 0,
                         self.diag_result.stdout + self.diag_result.stderr)
        self.assertEqual(self.diag_receipt['failures'], 0)
        self.assertGreaterEqual(self.diag_receipt['checks'], 8)

    def test_abi_numbers_match_the_builder_table(self):
        """The fixture compiled what L3_ABI says the ABI is (single source of truth)."""
        self.assertEqual(builder.L3_ABI['opAppSu'],
                         int(source_define(self.l3_text, 'MAPLESU_L3_OP_APP_SU').rstrip('u')))
        self.assertEqual(builder.L3_ABI['appSuTagLo'],
                         int(source_define(self.l3_text,
                                           'MAPLESU_L3_APP_SU_TAG_LO').rstrip('uU'), 0))
        self.assertEqual(builder.L3_ABI['appSuTagHi'],
                         int(source_define(self.l3_text,
                                           'MAPLESU_L3_APP_SU_TAG_HI').rstrip('uU'), 0))
        self.assertEqual(builder.L3_ABI['version'],
                         int(source_define(self.l3_text, 'MAPLESU_L3_ABI_VERSION').rstrip('u')))
        self.assertEqual(builder.L3_ABI['opSu'],
                         int(source_define(self.l3_text, 'MAPLESU_L3_OP_SU').rstrip('u')))
        self.assertEqual(builder.L3_ABI['opArm'],
                         int(source_define(self.l3_text, 'MAPLESU_L3_OP_ARM').rstrip('u')))
        self.assertEqual(builder.L3_ABI['ownerRange'],
                         [int(source_define(self.l3_text, 'MAPLESU_L3_OWNER_MIN').rstrip('u')),
                          int(source_define(self.l3_text, 'MAPLESU_L3_OWNER_MAX').rstrip('u'))])

    def test_op5_branch_carries_no_token(self):
        """Structural: the op-5 decision cannot read the v2 token at all."""
        body = definition(self.l3_text, 'maplesu_l3_pre')
        branch_start = body.index('MAPLESU_L3_OP_APP_SU')
        branch_end = body.index('switch (op)')
        branch = strip_comments(body[branch_start:branch_end])
        self.assertNotIn('maplesu_token', branch)
        self.assertNotIn('MAPLESU_L3_TOKEN', branch)
        # The grant evidence line has no token argument either (checked on the
        # whole callback: no printk mentions one).
        for call in re.findall(r'_printk\s*\(([^;]*?)\);', strip_comments(body), re.S):
            self.assertNotIn('token', call.lower())

    def test_op5_is_deny_by_default_without_a_boot_sdk(self):
        """A module with no allowlist gets a local stub that can only refuse."""
        stub = re.search(r'#else\s*\n\s*static int msu_su_compat_uid_authorized'
                         r'\s*\(\s*unsigned int uid\s*\)\s*\{(.*?)\}', self.l3_text, re.S)
        self.assertIsNotNone(stub, 'the no-boot-SDK stub is missing')
        self.assertIn('return 0;', stub.group(1))

    def test_no_visible_artifact_is_created(self):
        """The compatibility block still names no mount/path/label/write primitive."""
        start = self.sdk_text.index(START)
        end = self.sdk_text.index(END) + len(END)
        code = strip_comments(self.sdk_text[start:end]).lower()
        for needle in ('mount', 'umount', 'chcon', 'setxattr', 'mkdir', 'symlink',
                       '/system/', '/data/'):
            self.assertNotIn(needle, code)


if __name__ == '__main__':
    unittest.main()
