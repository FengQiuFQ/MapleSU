/* SPDX-License-Identifier: GPL-3.0-only */
/*
 * Built-in legacy-hook-provider fallback for the temporary-jailbreak L3 module.
 *
 * The stock non-Native maplesu_boot_sdk.c (`MSU_BOOT_SDK_NATIVE` undefined) routes
 * selector-v2 requests to request_v2()/request_v2_management(), which obtain the
 * provider table through the *external* registry:
 *
 *     legacy_provider_get  = kallsyms("maplesu_legacy_hook_provider_get")
 *     legacy_provider_put  = kallsyms("maplesu_legacy_hook_provider_put")
 *
 * Those symbols exist only in the Native init-bridge host. On the temporary
 * jailbreak the lookups resolve to NULL, legacy_scope_begin() therefore returns
 * MAPLESU_REQUEST_STATUS_UNSUPPORTED and every management request (including
 * CRED_ROOT/TASK_STATE that the SDK's run_root_cmd needs) completes as FAULT ->
 * the SDK reports -19999. This file provides the missing in-module provider so
 * the SAME request_v2() path works with no wire change.
 *
 * Integration is deliberately two small hooks (see IMPLEMENTATION.md):
 *   1. maplesu_boot_sdk.c, at the legacy_provider_get/put RESOLVE site:
 *          if (!legacy_provider_get || !legacy_provider_put) {
 *              legacy_provider_get = msu_l3_legacy_provider_get;
 *              legacy_provider_put = msu_l3_legacy_provider_put;
 *          }
 *   2. call msu_l3_legacy_provider_install(&core) once, after the boot SDK has
 *      resolved its symbols and before the execve probe becomes READY.
 *
 * ABI note: `struct maplesu_legacy_hook_provider` and the wire structs come from
 * runtime/ultra/authorization/legacy_hook_private.h + request_protocol.h, which
 * the L3 build already stages into its output directory (boot_sdk_build.
 * stage_protocol); no new wire definition exists here.
 */
#ifndef MAPLESU_LEGACY_PROVIDER_L3_H
#define MAPLESU_LEGACY_PROVIDER_L3_H

#include "legacy_hook_private.h"

#define MSU_L3_PROVIDER_CORE_SCHEMA 1u

/*
 * Optional L3 core primitives supplied by the Lead's wiring layer. Every entry
 * may be NULL except `take_root_cred` + `commit_root_cred`, which are required
 * for a real CRED_ROOT; their absence degrades CRED_ROOT to -EOPNOTSUPP instead
 * of faking success. All calls happen in the redirected-syscall process context
 * that already runs request_v2()/legacy_scope_*; the provider itself performs
 * no allocation and no sleeping call.
 *
 *   gate_ready        L3 ARM/SU gate armed and its (token, owner) published.
 *                     When present, CRED_ROOT is refused unless it returns 1.
 *   random_u64        boot-unique host instance entropy; optional (addresses
 *                     and a counter are used when absent).
 *   take_root_cred    L3 cred-pool checkout: returns a kernel-root cred with the
 *                     private group marker and one extra usage reference
 *                     (maplesu_l3.c maplesu_pool_take wrapper).
 *   commit_root_cred  L3 handover: commit_creds(cred) (maplesu_l3.c
 *                     maplesu_handover wrapper). commit_creds always consumes the
 *                     reference, so returning nonzero must not free the cred.
 *   sleepable         optional in_task()/!in_atomic()/!irqs_disabled()
 *                     equivalent; when absent the provider trusts the existing
 *                     invariant that legacy_scope_* only runs from the
 *                     sdk_execve redirected syscall context.
 *   copy_from_user    nofault user copy used by CRED_CAPS (the request_v2 path
 *                     already resolved it as copy_from_user_nofault). Absent =>
 *                     CRED_CAPS returns -EOPNOTSUPP.
 *   replace_caps      optional CRED_CAPS implementation; absent =>
 *                     -EOPNOTSUPP.
 *   procattr_write    optional CRED_PROCATTR implementation writing `length`
 *                     bytes from the caller's user pointer to
 *                     /proc/thread-self/attr/{current,exec} for which==1/2;
 *                     `written` and `cred_changed` are outputs. Absent =>
 *                     -EOPNOTSUPP.
 */
struct msu_l3_provider_core {
    unsigned int schema;
    unsigned int reserved;
    int (*gate_ready)(void);
    unsigned long long (*random_u64)(void);
    unsigned long (*take_root_cred)(void);
    int (*commit_root_cred)(unsigned long cred);
    int (*sleepable)(void);
    int (*copy_from_user)(void *destination, const void *source, unsigned long bytes);
    int (*replace_caps)(const maplesu_caps_v3 *caps);
    int (*procattr_write)(unsigned int which, unsigned long user,
                          unsigned int length, long *written,
                          int *cred_changed);
};

/* Install the built-in provider (once). Returns 0, -EINVAL for a null/mismatched
 * core, -EBUSY if already installed. After success _available() reports 1 and
 * the get/put entries can be assigned at the boot-SDK RESOLVE site. */
int msu_l3_legacy_provider_install(const struct msu_l3_provider_core *core);

/* 1 once install() succeeded and the provider table is published. */
int msu_l3_legacy_provider_available(void);

/* Fallback resolver names matching what maplesu_boot_sdk.c resolves through
 * kallsyms. Signatures are exactly the legacy registry's:
 *   int  get(const struct maplesu_legacy_hook_provider **provider, void **lease)
 *   void put(void *lease)
 * They are only reachable after install(); before install get() returns -EAGAIN
 * so the caller's scope_begin() reports an honest negative status. */
int msu_l3_legacy_provider_get(const struct maplesu_legacy_hook_provider **provider,
                               void **lease);
void msu_l3_legacy_provider_put(void *lease);

/* Teardown for cleanup_module()/policy cleanup: retire every session/lease/table
 * entry, zero the host and close get(). Idempotent, allocation-free; call before
 * the execve kprobe is unregistered. */
void msu_l3_legacy_provider_cleanup(void);

/* Retire every session/lease owned by one exiting task (called from an
 * evidence/RC do_exit pre-handler while the module is installed). Pure static
 * table writes: no allocation, no sleeping, no other task's entry touched. */
void msu_l3_legacy_provider_task_exit(unsigned long task);

#endif /* MAPLESU_LEGACY_PROVIDER_L3_H */
