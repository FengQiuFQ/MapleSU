/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MAPLESU_L3_SU_ABI_H
#define MAPLESU_L3_SU_ABI_H

#include <climits>
#include <cstdint>

/*
 * The delivered standard-SU client's view of the L3 prctl gate (ABI v3).
 *
 * Why this exists
 * ---------------
 * The route's preferred per-request decision is the Manager's `:root_directory`
 * endpoint: the delivered client starts the same-UID app_process helper, the
 * helper binds the endpoint, and the endpoint re-reads the Manager authority
 * (identity, gate, decision, commit window) before any child is forked. That is
 * the authoritative path and this client always tries it first.
 *
 * When the whole Manager application is force-stopped (or every one of its
 * processes is killed) there is no endpoint to reach. The boot-scoped
 * standard-SU allowlist the Manager published into the L3 module is still in
 * force, so the client asks the module directly with the op-5 call below: the
 * kernel checks the *current task's real uid* against that allowlist and, only
 * on a match, commits one of its pre-allocated kernel-root credentials to this
 * task. The client then runs the requested command exactly like the endpoint's
 * own root child does.
 *
 * Security properties this ABI is designed around:
 *  - there is no token and no secret in the request: the two tag words are
 *    public ABI constants, and the kernel logs no token for this op because
 *    there is none to log. Nothing a caller passes can widen the authority.
 *  - the authority is the boot-scoped allowlist, not the caller: an ungranted,
 *    revoked (list replaced without the uid) or ambiguous caller is refused.
 *  - success is never the prctl return value. `prctl(PR_SET_DUMPABLE, 5, ...)`
 *    is not a native option value, so the syscall answers -EINVAL; a kprobe
 *    cannot rewrite that. The only proof of a grant is the credential itself:
 *    `getuid() == 0 && geteuid() == 0` after the call, checked by the caller.
 *  - a v2 module does not know op 5 and answers it through its deny-by-default
 *    branch: older kernel artifacts fail closed instead of granting anything.
 *
 * The numbers are asserted against `jailbreak-providers/root-loader/build_root_module.py`
 * (L3_ABI), `module/maplesu_l3.c` and the boot-SDK accessor by the host tests;
 * they are one ABI, stated in three places, and a drift fails the build.
 */
namespace maplesu {

/*
 * The variadic argument type that carries a user pointer through `prctl`.
 *
 * bionic's `prctl` declares its last three arguments as `unsigned long`, which is
 * pointer-width on every supported Android ABI (LP64). The host tests compile the
 * extracted client block on an LLP64 host, where `unsigned long` is 32 bits; this
 * alias keeps the pointer argument pointer-width in both builds without changing
 * the bytes the arm64 client passes to the syscall.
 */
#if UINTPTR_MAX == 0xffffffffffffffffULL && ULONG_MAX != UINTPTR_MAX
using L3PrctlWord = unsigned long long;
#else
using L3PrctlWord = unsigned long;
#endif

/* PR_SET_DUMPABLE. The op is carried in arg2, which is why 5 can never be a
 * native call: the kernel accepts only 0 and 1 for this option. */
constexpr int L3_PRCTL_OPTION = 4;

/* ABI v3 op 5: an allowlisted application UID takes one kernel-root cred. */
constexpr unsigned L3_OP_APP_SU = 5u;

/* The op's public tag words ("APUS"/"MSU3"), distinct from every other op. */
constexpr unsigned L3_APP_SU_TAG_LO = 0x53555041u;
constexpr unsigned L3_APP_SU_TAG_HI = 0x4d535533u;

/*
 * ABI v4 op 6: the one-shot claim of the caller identity recorded by the
 * KernelSU-style pre-exec escape (see `jailbreak-providers/root-loader/module/
 * maplesu_l3.c`).
 *
 * Why it exists: when an allowlisted application executes a standard `su`
 * spelling, the L3 boot-SDK exec hook substitutes the Manager-delivered client
 * path AND commits one of the module's pre-allocated kernel-root credentials to
 * the calling task before the original exec - the `escape_with_root_profile()`
 * equivalent of the fixed KernelSU baseline, which is what makes the granted
 * exec executable at all (the platform may deny an app-domain exec of a file in
 * another app's install tree, EACCES). The successful exec keeps the task (and
 * therefore its kernel-side record), so the client claims the original real uid
 * here and restores its application identity before running the existing
 * Manager-endpoint / op-5 authorization path.
 *
 * Success is not `prctl()`'s return value (`arg2 = 6` is not a native
 * PR_SET_DUMPABLE value, so the syscall always answers -EINVAL); the kernel
 * writes the uid into `*destination` only for the escaped task and only once.
 * A process that is not the escaped task, an ungranted caller, or an old module
 * (v3 and earlier denies op 6 by default) writes nothing.
 */
constexpr unsigned L3_OP_CLAIM_ORIGIN = 6u;
constexpr unsigned L3_ORIGIN_TAG_LO = 0x4f524947u; /* "ORIG" */
constexpr unsigned L3_ORIGIN_TAG_HI = 0x2d33554du; /* "MU3-" */

/* The only UID range the allowlist can ever contain (Android app uids across users). */
constexpr unsigned L3_APP_UID_MIN = 10000u;
constexpr unsigned L3_APP_UID_MAX = 0x80000000u;

inline bool is_l3_app_uid(unsigned uid) noexcept {
    if (uid < L3_APP_UID_MIN || uid >= L3_APP_UID_MAX) return false;
    const unsigned app = uid % 100000u;
    return app >= 10000u && app <= 19999u;
}

/* L3 ABI version this client speaks; v2 gate requests are still valid. */
constexpr unsigned L3_ABI_VERSION = 4u;

}  // namespace maplesu

#endif  /* MAPLESU_L3_SU_ABI_H */
