/* SPDX-License-Identifier: GPL-3.0-only */
#include "boot_sdk_protocol.h"
#include "boot_sdk_layout.h" /* measured from the target image */
#ifdef MSU_BOOT_SDK_NATIVE
#include "native_sdk.h"
#include "preinit.h"
#include "manager_resident_host.h"
#include "manager_installation_state.h"
#include "manager_management.h"
#include "manager_dynamic_layout.h"
#include <linux/semaphore.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/random.h>
#include <linux/workqueue.h>
#if MSU_INIT_BRIDGE_CFI_LEGACY
#include "native_legacy_cfi.h"
#endif
#include <linux/irqflags.h>
#include <linux/limits.h>
#include <linux/preempt.h>
#include <linux/string.h>
#define MSU_PH_NOCFI
#define MSU_SDK_U64_MAX U64_MAX
#else
#include "policy_hook_dispatch.h"
#define MSU_SDK_U64_MAX UINT64_MAX
#endif
#include "boot_sdk_allocator.h"
#include "request_protocol.h"
#include "legacy_hook_private.h"
#ifndef MSU_BS_ENVIRONMENT
#define MSU_BS_ENVIRONMENT 0
#endif
#ifndef MSU_BS_STATIC_BOOTSTRAP
#define MSU_BS_STATIC_BOOTSTRAP 1
#endif
/* Kernel-side standard-su compatibility (KSU style). Off unless the build
 * enables it: with the flag at 0 this file is byte-for-byte the previous
 * artifact and no L3 behavior changes. */
#ifndef MSU_SU_COMPAT
#define MSU_SU_COMPAT 0
#endif
/*
 * KSU-aligned pre-exec escape: before the redirected standard-SU exec the L3
 * core commits one of its pre-allocated kernel-root credentials to the calling
 * task (the `escape_with_root_profile()` equivalent; see maplesu_l3.c), exactly
 * as KernelSU does before its `execveat` call. Available only where the L3 boot
 * SDK is the carrier (the escape functions live in the L3 core object) and only
 * when the target exposes a task-death primitive for the failed-exec path.
 *
 * 0 is a diagnostic/bisect value: the redirect then keeps the pre-escape
 * behaviour (filename substitution + original syscall), so a build can isolate
 * the escape's effect on device.
 */
#ifndef MSU_SU_ESCAPE
#if MSU_SU_COMPAT && (defined(MAPLESU_L3_BOOT_SDK) || defined(MSU_SU_ESCAPE_HOST_TEST))
#define MSU_SU_ESCAPE 1
#else
#define MSU_SU_ESCAPE 0
#endif
#endif
/* Per-application module-mount hiding (KSU/FinaSU-style kernel umount at the
 * app credential transition). Built only for the L3 boot-SDK carriers, whose
 * Manager owns the module projection; the native init-bridge environment has
 * its own su_nonroot_* implementation. */
#ifndef MSU_MODULE_UMOUNT
#define MSU_MODULE_UMOUNT 0
#endif
/* 0 = hook-only kernel-stability bisect build: the setresuid probe redirects
 * and returns the original syscall result, but no mount work runs and the
 * control command stays unavailable. */
#ifndef MSU_MODULE_UMOUNT_WORK
#define MSU_MODULE_UMOUNT_WORK 1
#endif

typedef unsigned long uptr;
#ifndef MSU_BOOT_SDK_NATIVE
typedef unsigned int u32;
typedef unsigned long long u64;
#endif
struct kprobe;
struct pt_regs;
#ifdef MSU_BOOT_SDK_NATIVE
int msu_boot_sdk_avc_redirect(struct pt_regs *regs);
int msu_boot_sdk_pre(struct kprobe *p, struct pt_regs *regs);
int msu_boot_sdk_allocator_pre(struct kprobe *p, struct pt_regs *regs);
long msu_boot_sdk_control(uptr user);
int msu_boot_sdk_init(uptr (*lookup)(const char *), int (*subject)(void),
    int (*handover)(void));
void msu_boot_sdk_cleanup(void);
#define register_kprobe msu_sdk_native_register
#define unregister_kprobe msu_sdk_native_unregister
extern void msu_sdk_call_template(uptr target, const void *packet, void *reply);
#if MSU_INIT_BRIDGE_CFI_KCFI
/* Supply the compiler-owned assembly type-ID relocation at final linkage. */
__ADDRESSABLE(msu_sdk_call_template);
#endif
extern unsigned char msu_sdk_call_prefix[];
#define MSU_SDK_CODE_START msu_sdk_call_prefix
#if MSU_INIT_BRIDGE_CFI_LEGACY
#define MSU_SDK_CODE_ENTRY 0UL
#else
#define MSU_SDK_CODE_ENTRY ((uptr)msu_sdk_call_template - (uptr)MSU_SDK_CODE_START)
#endif
#else
extern int register_kprobe(void *);
extern void unregister_kprobe(void *);
extern unsigned char msu_sdk_call_template[];
#define MSU_SDK_CODE_START msu_sdk_call_template
#define MSU_SDK_CODE_ENTRY 0UL
#endif
#ifdef MAPLESU_L3_BOOT_SDK
extern void msu_l3_refresh_task_marks(void);
#endif
#ifdef MAPLESU_L3_LEGACY_PROVIDER
int msu_boot_sdk_exit_pre(struct kprobe *p, struct pt_regs *regs);
#endif
extern unsigned char msu_sdk_call_blr[], msu_sdk_call_template_end[];
extern unsigned char msu_sdk_original_return[];
extern long msu_sdk_call_original(uptr, const void *);
extern unsigned char msu_sdk_lookup_template[], msu_sdk_lookup_target[], msu_sdk_lookup_end[];
extern unsigned char msu_sdk_avc_template[], msu_sdk_avc_branch[], msu_sdk_avc_result[], msu_sdk_avc_end[];
extern unsigned char msu_sdk_avc_bridge[], msu_sdk_avc_original_return[];

#if MSU_BS_ENVIRONMENT
#define MSU_BS_IDLE_PAGES 64u
#else
#define MSU_BS_IDLE_PAGES 0u
#endif
#define MSU_BS_ARENA_PAGES (2u + MSU_BS_IDLE_PAGES)
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
extern unsigned char msu_sdk_legacy_metadata[], msu_sdk_legacy_carrier_end[];
/* This C definition has compiler-generated legacy membership. It calls its
 * module-owned assembly implementation directly; no copied target is claimed
 * as a compiler CFI member. The SDK's existing JIT assembly ABI is unchanged. */
static noinline void msu_sdk_legacy_invoke(uptr target, const void *packet, void *reply)
{
    msu_sdk_call_template(target, packet, reply);
}
static void (*volatile msu_sdk_legacy_call)(uptr, const void *, void *) = msu_sdk_legacy_invoke;
__ADDRESSABLE(msu_sdk_legacy_call);
#endif

static uptr (*lookup_name)(const char *);
static const char *sdk_allocator_name(unsigned int flags, int observer)
{
    if (flags & MSU_BOOT_SDK_ALLOCATOR_INIT_RANGE) return "__vmalloc_init_range";
    if ((flags & MSU_BOOT_SDK_ALLOCATOR_INNER) ||
        (observer && (flags & MSU_BOOT_SDK_ALLOCATOR_SEGMENTED)))
        return flags & MSU_BOOT_SDK_ALLOCATOR_NOPROF ? "___vmalloc_node_range_noprof" : "___vmalloc_node_range";
    return flags & MSU_BOOT_SDK_ALLOCATOR_NOPROF ? "__vmalloc_node_range_noprof" : "__vmalloc_node_range";
}
static MSU_PH_NOCFI uptr sdk_observation_entry(const char *name)
{
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
    return msu_init_bridge_observation_entry(name);
#else
    return lookup_name(name);
#endif
}
static int (*root_subject)(void);
static int (*root_handover)(void);
static long (*copy_in)(void *, const void *, unsigned long);
static long (*copy_out)(void *, const void *, unsigned long);
static long (*read_kernel)(void *, const void *, unsigned long);
static long (*write_kernel)(void *, const void *, unsigned long);
static void *(*allocate)(unsigned long);
struct sdk_pgprot { uptr pgprot; };
#ifdef MSU_BOOT_SDK_NATIVE
#define MSU_SDK_PGPROT pgprot_t
#else
#define MSU_SDK_PGPROT struct sdk_pgprot
#endif
static void *(*allocate_range)(unsigned long, unsigned long, uptr, uptr,
    unsigned int, MSU_SDK_PGPROT, unsigned long, int, const void *);
static void *(*allocate_segmented_range)(unsigned long, unsigned long,
    unsigned int, unsigned int, unsigned int, unsigned int, uptr, uptr,
    unsigned int, MSU_SDK_PGPROT, unsigned long, int, const void *);
static void (*release)(const void *);
#ifndef MSU_BOOT_SDK_NATIVE
static void (*random_bytes)(void *, unsigned long);
#endif
#ifdef MAPLESU_L3_LEGACY_PROVIDER
#include "maplesu_legacy_provider_l3.h"
/* Lead-wired procattr writer helpers, resolved in msu_boot_sdk_init(). */
static void *sdk_filp_open;
static void *sdk_vfs_write;
static void *sdk_filp_close;
extern unsigned long msu_sdk_call3(void *, unsigned long, unsigned long,
                                   unsigned long);
extern unsigned long msu_sdk_call4(void *, unsigned long, unsigned long,
                                   unsigned long, unsigned long);
extern int msu_l3_provider_gate_ready(void);
extern unsigned long msu_l3_provider_take_root_cred(void);
extern int msu_l3_provider_commit_root_cred(unsigned long cred);
#endif
static void (*flush_code)(uptr, uptr);
static int (*memory_ro)(uptr, int), (*memory_rw)(uptr, int);
static int (*memory_x)(uptr, int), (*memory_nx)(uptr, int);
#ifdef MSU_BOOT_SDK_NATIVE
static typeof(&prepare_creds) prepare_cred;
static typeof(&commit_creds) commit_cred;
static typeof(&__put_cred) drop_cred;
static typeof(&get_task_cred) hold_cred;
#else
static void *(*prepare_cred)(void);
static int (*commit_cred)(void *);
static void (*drop_cred)(void *);
static void *(*hold_cred)(void *);
#endif
static uptr native_execve, kernel_base, arena, avc_result;
static void *arena_raw;
#if MSU_SU_COMPAT || defined(MSU_BOOT_SDK_NATIVE)
static uptr native_execveat;
#ifndef MAPLESU_L3_BOOT_SDK
static unsigned char execveat_probe[MSU_BOOT_SDK_PROBE_BYTES] __attribute__((aligned(8)));
#endif
static u32 execveat_probe_installed;
#endif
#if MSU_SU_COMPAT
/* The KSU-aligned pre-exec escape terminates a task whose escaped exec failed
 * instead of returning to userspace with a root credential. `make_task_dead` is
 * the kernel's "this task cannot continue" primitive (5.10 - 6.18); `do_exit` is
 * the fallback spelling. Both are optional: without one the escape stays
 * disabled and the redirect behaves exactly as before this change. */
static void (*sdk_task_dead)(int);
#endif
#if MSU_BS_ENVIRONMENT
static uptr native_avc;
#endif
#ifndef MAPLESU_L3_BOOT_SDK
static unsigned char probe[MSU_BOOT_SDK_PROBE_BYTES] __attribute__((aligned(8)));
#endif
#if MSU_MODULE_UMOUNT
/* Per-application module-mount hiding: a third probe object sharing the same
 * measured pre-handler callback type (the handler dispatches on probe identity,
 * so the kernel still sees one KCFI callback type). The boundary symbols are
 * resolved by kallsyms at bootstrap; the initial mount namespace is read from
 * `init_nsproxy.mnt_ns`. */
#ifndef MAPLESU_L3_BOOT_SDK
static unsigned char setresuid_probe[MSU_BOOT_SDK_PROBE_BYTES] __attribute__((aligned(8)));
#endif
static u32 setresuid_probe_installed;
static u32 msu_umount_initialized;
static uptr native_setresuid;
static uptr umount_kern_path, umount_path_umount, umount_path_put;
static uptr umount_override_creds, umount_revert_creds;
static uptr umount_prepare_kernel_cred, umount_put_cred;
static uptr umount_init_nsproxy, umount_init_task;
static uptr umount_root_cred;
#endif
#ifdef MAPLESU_L3_LEGACY_PROVIDER
/* One additional pre-handler-only probe: retire a provider session/lease when
 * its owning task exits. No register/unregister import change (the execve probe
 * already imports both); the symbol is resolved by name from kallsyms. */
static unsigned char exit_probe[MSU_BOOT_SDK_PROBE_BYTES] __attribute__((aligned(8)));
static int exit_probe_installed;
#endif
/* The native dialect is issued only to an authenticated real-Root worker.
 * Every native packet still authenticates the current Root task. */
static char root_key[MSU_BOOT_SDK_KEY_BYTES + 1];
#ifndef MSU_BOOT_SDK_NATIVE
static char original_root_key[MSU_BOOT_SDK_KEY_BYTES + 1];
static u32 stage_busy;
#else
static int legacy_credential_error = -EAGAIN;
/* A JIT may leave its kernel stack through do_exit(). The gate has no mutex
 * owner; the task-owned packet below can release it from exit cleanup. */
static struct semaphore native_legacy_gate = __SEMAPHORE_INITIALIZER(native_legacy_gate, 1);
static DEFINE_RAW_SPINLOCK(native_legacy_packet_lock);
static struct {
    struct task_struct *task;
    void *lease;
    uptr held_cred;
    struct msu_legacy_resource_authority authority;
    bool abandoned;
} native_legacy_packet;
#endif
static u32 state, control_busy;
#ifdef MSU_BOOT_SDK_NATIVE
static int native_host_started;
#if !MSU_INIT_BRIDGE_CFI_LEGACY
static int arena_execmem;
static int arena_append64;
#endif
#endif
static struct {
    maplesu_metadata_v2 common;
    struct maplesu_legacy_hook_metadata_private legacy;
} sdk_request_descriptor;
#define sdk_request_metadata sdk_request_descriptor.common
static int (*legacy_provider_get)(const struct maplesu_legacy_hook_provider **, void **);
static void (*legacy_provider_put)(void *);
extern unsigned char msu_boot_sdk_legacy_scope_start[], msu_boot_sdk_legacy_scope_end[];
static int bootstrap_error, probe_installed;
static int sdk_dynamic_ready;
static unsigned int sdk_config_stage;
static uptr sdk_allocator_owner, sdk_allocator_args[8];
static unsigned int sdk_allocator_hits;
static unsigned int sdk_allocator_segmented;
#if MSU_BS_STATIC_BOOTSTRAP
static struct msu_boot_sdk_layout sdk_layout = {
    .task_cred=MSU_BS_TASK_CRED, .cred_suid=MSU_BS_CRED_SUID,
    .cred_securebits=MSU_BS_CRED_SECUREBITS, .cred_usage=MSU_BS_CRED_USAGE,
    .cred_usage_size=MSU_BS_CRED_USAGE_SIZE, .kp_addr=MSU_BS_KP_ADDR,
    .kp_name=MSU_BS_KP_NAME, .kp_pre=MSU_BS_KP_PRE, .regs_pc=MSU_BS_REGS_PC,
    .environment=MSU_BS_ENVIRONMENT,
};
static struct msu_sdk_vm sdk_vm = {
    MSU_BS_IMAGE_BYTES, 0, 0,
    MSU_BS_VM_ALIGN, MSU_BS_VM_GFP, MSU_BS_VM_PROT, MSU_BS_VM_PROT_SET, MSU_BS_VM_PROT_FLAG,
};
static u32 sdk_kallsyms = MSU_BS_KALLSYMS;
#else
static struct msu_boot_sdk_layout sdk_layout;
static struct msu_sdk_vm sdk_vm;
static u32 sdk_kallsyms;
#endif
#if MSU_BS_ENVIRONMENT
#if MSU_BS_STATIC_BOOTSTRAP
static u32 sdk_execve_offset = MSU_BS_EXECVE_OFFSET, sdk_filldir_offset = MSU_BS_FILLDIR_OFFSET;
static u32 sdk_audit_offset = MSU_BS_AUDIT_OFFSET, sdk_seccomp_offset = MSU_BS_SECCOMP_OFFSET;
#else
static u32 sdk_execve_offset, sdk_filldir_offset, sdk_audit_offset, sdk_seccomp_offset;
#endif
#endif
#undef MSU_BS_TASK_CRED
#undef MSU_BS_CRED_SUID
#undef MSU_BS_CRED_SECUREBITS
#undef MSU_BS_CRED_USAGE
#define MSU_BS_TASK_CRED sdk_layout.task_cred
#define MSU_BS_CRED_SUID sdk_layout.cred_suid
#define MSU_BS_CRED_SECUREBITS sdk_layout.cred_securebits
#define MSU_BS_CRED_USAGE sdk_layout.cred_usage
#undef MSU_BS_KP_NAME
#undef MSU_BS_KP_PRE
#undef MSU_BS_KP_ADDR
#undef MSU_BS_REGS_PC
#define MSU_BS_KP_NAME sdk_layout.kp_name
#define MSU_BS_KP_PRE sdk_layout.kp_pre
#define MSU_BS_KP_ADDR sdk_layout.kp_addr
#define MSU_BS_REGS_PC sdk_layout.regs_pc
/* AArch64 `struct pt_regs` field order is kernel UAPI: regs[31], sp, pc,
 * pstate. The builder measures syscall filename (regs[0]) and sp from the
 * image's BTF and refuses to derive the boot SDK facts when either moved, so a
 * pt_regs change cannot silently adopt this file's arithmetic. */
#ifndef MSU_BS_REGS_X0
#define MSU_BS_REGS_X0 0
#define MSU_BS_REGS_SP (MSU_BS_REGS_PC - 8)
#endif
#ifndef MSU_BS_CRED_UID
#define MSU_BS_CRED_UID (MSU_BS_CRED_SUID - 8)
#define MSU_BS_CRED_GID (MSU_BS_CRED_SUID - 4)
#endif
struct stage {
    uptr address;
    void *raw;
    u32 bytes, pages, written, quarantined;
#ifdef MSU_BOOT_SDK_NATIVE
    struct msu_legacy_resource_authority authority;
    struct task_struct *executing_task;
#endif
};
static struct stage stages[64];
#if MSU_BS_ENVIRONMENT
static void (*release_module)(const void *);
static MSU_PH_NOCFI void sdk_module_free(const void *);
#endif

static uptr sdk_current_task(void)
{
#ifdef MSU_BOOT_SDK_NATIVE
    return (uptr)current;
#else
    uptr task;
    __asm__ volatile("mrs %0, sp_el0" : "=r"(task));
    return task;
#endif
}
static uptr sdk_current_cred(void)
{
#ifdef MSU_BOOT_SDK_NATIVE
    return (uptr)msu_dynamic_current_cred();
#else
    return *(const volatile uptr *)(sdk_current_task() + MSU_BS_TASK_CRED);
#endif
}
static uptr sdk_untag_user(uptr addr)
{
    return !(addr & (1ULL << 55)) ? (addr & 0x00ffffffffffffffULL) : addr;
}
static uptr sdk_untag_kernel(uptr addr)
{
    return ((addr & (1ULL << 55)) && ((addr >> 56) >= 0xf0ULL))
        ? (addr | (0xffULL << 56)) : addr;
}
static void zero(void *at, unsigned long bytes)
{
    unsigned char *p = at;
    while (bytes--) *p++ = 0;
}
/* Published once, before READY. Unlike the legacy arena this descriptor belongs
 * to the resident module's static data and needs no LR-distance convention. */
static void request_v2_init(int audit_published)
{
    zero(&sdk_request_metadata, sizeof sdk_request_metadata);
    sdk_request_metadata.magic = MAPLESU_METADATA_MAGIC;
    sdk_request_metadata.version = MAPLESU_METADATA_VERSION;
    sdk_request_metadata.length = sizeof sdk_request_metadata;
    sdk_request_metadata.capabilities = MAPLESU_REQUEST_CAPABILITIES |
        (audit_published ? MAPLESU_CAP_APPEND_AUDIT : 0)
#ifdef MSU_BOOT_SDK_NATIVE
#if MSU_INIT_BRIDGE_CFI_LEGACY
        | MAPLESU_CAP_APPEND64
#else
        | (arena_append64 ? MAPLESU_CAP_APPEND64 : 0)
#endif
#endif
        ;
    sdk_request_metadata.kernel_base_displacement =
        (int64_t)((u64)kernel_base - (u64)(uptr)&sdk_request_metadata);
    sdk_request_metadata.legacy_metadata_displacement =
        (int64_t)((u64)(arena + MSU_BS_PAGE_BYTES) - (u64)(uptr)&sdk_request_metadata);
}
static int take(u32 *lock)
{
    u32 expected = 0;
    return __atomic_compare_exchange_n(lock, &expected, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}
#if MSU_BS_ENVIRONMENT
static int same_name(const char *left, const char *right)
{
    unsigned int n;
    for (n = 0; n < 128; ++n) {
        if (left[n] != right[n]) return 0;
        if (!left[n]) return 1;
    }
    return 0;
}
/* The old SDK's idle allocator must never receive released init text. These
 * bounds describe retained pages owned by this boot's pinned resident module. */
static MSU_PH_NOCFI __attribute__((__noinline__)) uptr sdk_lookup(const char *name)
{
    if (same_name(name, "module_memfree") || same_name(name, "execmem_free"))
        return (uptr)sdk_module_free;
    if (same_name(name, "__inittext_begin") || same_name(name, "_sinittext"))
        return arena + 2UL * MSU_BS_PAGE_BYTES;
    if (same_name(name, "__inittext_end") || same_name(name, "_einittext"))
        return arena + MSU_BS_ARENA_PAGES * (unsigned long)MSU_BS_PAGE_BYTES;
    return lookup_name(name);
}
#endif

/* Called only by the already registered native AVC listener. No allocation,
 * user copy or SDK code runs while kprobe dispatch owns the exception frame. */
int msu_boot_sdk_avc_redirect(struct pt_regs *regs)
{
#if MSU_BS_ENVIRONMENT
    uptr *frame = (void *)regs;
    if (!frame || !sdk_layout.environment || frame[30] == (uptr)msu_sdk_avc_original_return ||
        __atomic_load_n(&state, __ATOMIC_ACQUIRE) != MSU_BOOT_SDK_READY) return 0;
    frame[16] = native_avc;
    frame[17] = avc_result;
    frame[MSU_BS_REGS_PC / sizeof(uptr)] = (uptr)msu_sdk_avc_bridge;
    return 1;
#else
    (void)regs;
    return 0;
#endif
}
/* Every request receives a fresh task cred before saved-ID replies are written.
 * The SDK also prepares its thread; this covers helper and fork boundaries. */
static MSU_PH_NOCFI int private_cred(void)
{
    void *cred = prepare_cred();
    return cred ? commit_cred(cred) : -12;
}
static MSU_PH_NOCFI void put_held_cred(uptr cred)
{
    int last = sdk_layout.cred_usage_size == 8 ?
        !__atomic_sub_fetch((u64 *)(cred + MSU_BS_CRED_USAGE), 1, __ATOMIC_ACQ_REL) :
        !__atomic_sub_fetch((u32 *)(cred + MSU_BS_CRED_USAGE), 1, __ATOMIC_ACQ_REL);
    if (last)
        drop_cred((void *)cred);
}
#ifdef MSU_BOOT_SDK_NATIVE
static void native_legacy_hold_reply(uptr cred)
{
    unsigned long flags;
    raw_spin_lock_irqsave(&native_legacy_packet_lock, flags);
    native_legacy_packet.held_cred = cred;
    raw_spin_unlock_irqrestore(&native_legacy_packet_lock, flags);
}
static void native_legacy_put_reply(uptr cred)
{
    unsigned long flags;
    raw_spin_lock_irqsave(&native_legacy_packet_lock, flags);
    native_legacy_packet.held_cred = 0;
    raw_spin_unlock_irqrestore(&native_legacy_packet_lock, flags);
    put_held_cred(cred);
}
static void native_legacy_packet_release(void)
{
    struct task_struct *task;
    unsigned long flags;
    raw_spin_lock_irqsave(&native_legacy_packet_lock, flags);
    task = native_legacy_packet.task;
    zero(&native_legacy_packet, sizeof native_legacy_packet);
    raw_spin_unlock_irqrestore(&native_legacy_packet_lock, flags);
    msu_dynamic_put_task_struct(task);
    up(&native_legacy_gate);
}
#else
#define native_legacy_hold_reply(cred) ((void)0)
#define native_legacy_put_reply put_held_cred
#endif
static void reply(u64 value)
{
    msu_sdk_store((unsigned char *)sdk_current_cred() + MSU_BS_CRED_SUID, value, 8);
}
static struct stage *owned(uptr address)
{
    unsigned int n;
    for (n = 0; n < 64; ++n)
        if (stages[n].address && address >= stages[n].address &&
            address - stages[n].address <
#ifdef MSU_BOOT_SDK_NATIVE
                (unsigned long)stages[n].pages * MSU_BS_PAGE_BYTES
#else
                stages[n].bytes
#endif
            ) return &stages[n];
    return (void *)0;
}
static MSU_PH_NOCFI int discard(struct stage *s)
{
    /* A failed protection transition retains its ledger entry and allocation. */
    s->quarantined = 1;
    if (memory_nx(s->address, s->pages) || memory_rw(s->address, s->pages)) return -5;
    release(s->raw ? s->raw : (void *)s->address);
#ifdef MSU_BOOT_SDK_NATIVE
    if (s->executing_task) msu_dynamic_put_task_struct(s->executing_task);
#endif
    zero(s, sizeof *s);
    return 0;
}
#ifdef MSU_BOOT_SDK_NATIVE
static struct stage *owned_current(uptr address)
{
    struct stage *s = owned(address);
    const struct msu_legacy_resource_authority *caller = &native_legacy_packet.authority;
    if (!s || !msu_management_legacy_resource_live(caller) ||
        !msu_management_legacy_resource_live(&s->authority)) return NULL;
    /* A real Root worker may use a live Owner's resource without changing its
     * ownership. Owner callers remain bound to their original fullUID/epoch. */
    return !caller->principal_uid ||
        (caller->principal_uid == s->authority.principal_uid &&
         caller->epoch == s->authority.epoch) ? s : NULL;
}
struct native_legacy_retired_range {
    uptr address;
    unsigned long bytes;
    struct native_legacy_retired_range *next;
};
static struct native_legacy_retired_range *native_legacy_retired_ranges;
static bool native_legacy_range_covers(uptr address, unsigned long bytes,
    uptr inner, unsigned long inner_bytes)
{
    return inner >= address && inner_bytes <= bytes && inner - address <= bytes - inner_bytes;
}
static bool native_legacy_retired(uptr address)
{
    struct native_legacy_retired_range *range;
    for (range = native_legacy_retired_ranges; range; range = range->next)
        if (address >= range->address && address - range->address < range->bytes) return true;
    return false;
}
/* Only real allocation reuse retires an old range record. Partial overlap
 * leaves the old record in place; the live ledger takes precedence over it. */
static void native_legacy_range_reused(uptr address, unsigned long bytes)
{
    struct native_legacy_retired_range **link = &native_legacy_retired_ranges;
    while (*link) {
        struct native_legacy_retired_range *range = *link;
        if (native_legacy_range_covers(address, bytes, range->address, range->bytes)) {
            *link = range->next;
            kfree(range);
        } else link = &range->next;
    }
}
static int native_legacy_retire_stage(struct stage *s)
{
    struct native_legacy_retired_range *range;
    unsigned long bytes = (unsigned long)s->pages * MSU_BS_PAGE_BYTES;
    for (range = native_legacy_retired_ranges; range; range = range->next)
        if (native_legacy_range_covers(range->address, range->bytes, s->address, bytes))
            return discard(s);
    /* Keep the original allocation if its retirement cannot be recorded. An
     * old SDK background worker may still send its legitimate final free. */
    range = kzalloc(sizeof(*range), GFP_KERNEL);
    if (!range) { s->quarantined = 1; return -ENOMEM; }
    range->address = s->address;
    range->bytes = bytes;
    if (discard(s)) { kfree(range); return -EIO; }
    native_legacy_range_reused(range->address, range->bytes);
    range->next = native_legacy_retired_ranges;
    native_legacy_retired_ranges = range;
    return 0;
}
static void native_legacy_reap(struct work_struct *work)
{
    unsigned int n;
    (void)work;
    down(&native_legacy_gate);
    for (n = 0; n < 64; ++n) {
        struct stage *s = &stages[n];
        if (s->address && !msu_management_legacy_resource_live(&s->authority))
            (void)native_legacy_retire_stage(s);
    }
    up(&native_legacy_gate);
}
static struct {
    struct work_struct work;
    unsigned long oem_pad[4];
} native_legacy_reap_holder = {
    .work = __WORK_INITIALIZER(native_legacy_reap_holder.work, native_legacy_reap),
};
void msu_boot_sdk_legacy_authority_retired(void)
{
    /* Owner invalidation invokes this after dropping the management table lock.
     * Reaping waits for the packet gate, so code still executing is retained. */
    schedule_work(&native_legacy_reap_holder.work);
}
/* Exit has already detached management authority. Consume the held BEGIN
 * reference even though END now returns ESTALE. Provider scope references have
 * their own task-exit ledger and must not be put from this worker's task. */
static void native_legacy_abandon(struct work_struct *work)
{
    struct task_struct *task;
    void *lease;
    uptr cred;
    unsigned long flags;
    unsigned int n;
    (void)work;
    raw_spin_lock_irqsave(&native_legacy_packet_lock, flags);
    if (!native_legacy_packet.abandoned) {
        raw_spin_unlock_irqrestore(&native_legacy_packet_lock, flags);
        return;
    }
    task = native_legacy_packet.task;
    lease = native_legacy_packet.lease;
    cred = native_legacy_packet.held_cred;
    native_legacy_packet.lease = NULL;
    native_legacy_packet.held_cred = 0;
    raw_spin_unlock_irqrestore(&native_legacy_packet_lock, flags);
    if (lease) (void)msu_management_legacy_packet_end(lease);
    if (cred) put_held_cred(cred);
    for (n = 0; n < 64; ++n) {
        struct stage *s = &stages[n];
        /* raw ALLOC is also persistent module data. Only a stage that entered
         * EXEC belonged to the abandoned kernel stack; creator exit does not
         * end the lifetime of the module's other allocations. */
        if (s->address && !msu_management_legacy_resource_live(&s->authority))
            (void)native_legacy_retire_stage(s);
        else if (s->executing_task == task) (void)discard(s);
    }
    native_legacy_packet_release();
}
static struct {
    struct work_struct work;
    unsigned long oem_pad[4];
} native_legacy_abandon_holder = {
    .work = __WORK_INITIALIZER(native_legacy_abandon_holder.work, native_legacy_abandon),
};
void msu_boot_sdk_legacy_task_retired(struct task_struct *task)
{
    unsigned long flags;
    bool abandoned;
    raw_spin_lock_irqsave(&native_legacy_packet_lock, flags);
    abandoned = native_legacy_packet.task == task &&
        (MSU_DYN_FIELD(task, task_struct, flags) & PF_EXITING);
    if (abandoned) native_legacy_packet.abandoned = true;
    raw_spin_unlock_irqrestore(&native_legacy_packet_lock, flags);
    if (abandoned) schedule_work(&native_legacy_abandon_holder.work);
    /* A successful exec tracepoint may return through the original JIT stack.
     * Its packet owns the code until it actually returns or reaches do_exit. */
}

#else
#define owned_current owned
#endif
#if MSU_BS_ENVIRONMENT
/* SDK free_kernel_mem() calls module_memfree or execmem_free through a JIT,
 * not command 0x35. Retire gateway allocations here, so the ledger never holds a
 * freed address. Unrelated allocations keep the native helper's semantics. */
static MSU_PH_NOCFI void sdk_module_free(const void *address)
{
    uptr untagged = sdk_untag_kernel((uptr)address);
    struct stage *s = owned(untagged);
    if (s) {
        if (s != owned_current(untagged)) return;
        if (s->address == untagged) (void)discard(s);
        return;
    }
#ifdef MSU_BOOT_SDK_NATIVE
    if (native_legacy_retired(untagged)) return;
#endif
    release_module(address);
}
#endif
struct sdk_legacy_scope {
    const struct maplesu_legacy_hook_provider *provider;
    void *lease;
    u64 scope;
};

/* This callsite is in the resident authenticated executor, never in user JIT
 * bytes. The provider validates the real kernel code range and current task. */
static MSU_PH_NOCFI __attribute__((__noinline__)) int legacy_scope_begin(struct sdk_legacy_scope *scope)
{
    typedef u64 (*bind_call)(u64, u64);
    typedef u64 (*begin_call)(u64);
    const struct maplesu_legacy_hook_provider *provider;
    u64 token;
    int error = MAPLESU_REQUEST_STATUS_UNSUPPORTED;
    __asm__ volatile(".global msu_boot_sdk_legacy_scope_start\nmsu_boot_sdk_legacy_scope_start:");
    zero(scope, sizeof *scope);
    if (!legacy_provider_get || !legacy_provider_put) goto out;
    error = legacy_provider_get(&scope->provider, &scope->lease);
    if (error) {
        if (error == -2) error = MAPLESU_REQUEST_STATUS_UNSUPPORTED;
        goto out;
    }
    provider = scope->provider;
    error = -71;
    if (!provider || provider->magic != MAPLESU_LEGACY_HOOK_MAGIC ||
        provider->schema != MAPLESU_LEGACY_HOOK_SCHEMA || provider->length != sizeof *provider ||
        !provider->bind_function || !provider->begin_function || !provider->end_function ||
        !provider->dispatch_function) goto put;
    token = ((bind_call)(uptr)provider->bind_function)((uptr)msu_boot_sdk_legacy_scope_start,
        msu_boot_sdk_legacy_scope_end - msu_boot_sdk_legacy_scope_start);
    error = MAPLESU_REQUEST_STATUS_DENIED;
    if (!token) goto put;
    scope->scope = ((begin_call)(uptr)provider->begin_function)(token);
    error = scope->scope ? 0 : MAPLESU_REQUEST_STATUS_STALE;
    if (!error) goto out;
put:
    legacy_provider_put(scope->lease);
    zero(scope, sizeof *scope);
out:
    __asm__ volatile(".global msu_boot_sdk_legacy_scope_end\nmsu_boot_sdk_legacy_scope_end:");
    return error;
}

static MSU_PH_NOCFI int legacy_scope_end(struct sdk_legacy_scope *scope)
{
    typedef int (*end_call)(u64);
    int error = 0;
    if (scope->scope) {
        error = ((end_call)(uptr)scope->provider->end_function)(scope->scope);
        legacy_provider_put(scope->lease);
    }
    zero(scope, sizeof *scope);
    return error;
}

static MSU_PH_NOCFI u64 execute(struct stage *s, unsigned char *packet)
{
#if !defined(MSU_BOOT_SDK_NATIVE) || !MSU_INIT_BRIDGE_CFI_LEGACY
    typedef void (*jit_call)(uptr, const void *, void *);
#endif
    struct sdk_legacy_scope scope;
    uptr cred;
    u64 result = (u64)-19999;
    if (memory_ro(s->address, s->pages) || memory_x(s->address, s->pages)) goto out;
    flush_code(s->address, s->address + s->bytes);
    cred = (uptr)hold_cred((void *)sdk_current_task());
    native_legacy_hold_reply(cred);
    {
        int scope_error = legacy_scope_begin(&scope);
#ifdef MSU_BOOT_SDK_NATIVE
        if (scope_error) { native_legacy_put_reply(cred); goto out; }
#else
        (void)scope_error;
#endif
    }
#ifdef MSU_BOOT_SDK_NATIVE
    s->executing_task = current;
    msu_dynamic_get_task_struct(s->executing_task);
#endif
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
    /* The volatile typed call performs the real compiler cfi-icall check. */
    msu_sdk_legacy_call(s->address, packet, (void *)(cred + MSU_BS_CRED_SUID));
#else
    ((jit_call)(arena + MSU_SDK_CODE_ENTRY))(s->address, packet, (void *)(cred + MSU_BS_CRED_SUID));
#endif
#ifdef MSU_BOOT_SDK_NATIVE
    msu_dynamic_put_task_struct(s->executing_task);
    s->executing_task = NULL;
#endif
    /* A JIT may itself commit credentials. Keep its reply object alive, then
     * copy the result into another private cred when the current one changed. */
    result = msu_sdk_le((const unsigned char *)cred + MSU_BS_CRED_SUID, 8);
    if (legacy_scope_end(&scope)) result = (u64)-19999;
    if (sdk_current_cred() != cred) {
        u32 securebits = *(const u32 *)(cred + MSU_BS_CRED_SECUREBITS);
        if (private_cred()) result = (u64)-19999;
        else *(u32 *)(sdk_current_cred() + MSU_BS_CRED_SECUREBITS) = securebits;
    }
    native_legacy_put_reply(cred);
out:
    if (discard(s)) result = (u64)-19999;
    return result;
}
static MSU_PH_NOCFI u64 dispatch(unsigned char *packet)
{
    uptr raw_address = (uptr)msu_sdk_le(packet + 68, 8);
    uptr address = sdk_untag_kernel(raw_address);
    u32 bytes = (u32)msu_sdk_le(packet + 76, 4);
    u32 pages = (u32)msu_sdk_le(packet + 80, 4);
    struct stage *s;
    void *raw;
    unsigned int n;
    unsigned char value;
    switch (packet[66]) {
    case 0x30:
        if (!bytes || bytes > MSU_BOOT_SDK_MAX_STAGE) return (u64)-19999;
        for (n = 0; n < 64 && stages[n].address; ++n) { }
        if (n == 64) return (u64)-19999;
        pages = (bytes + MSU_BS_PAGE_BYTES - 1) / MSU_BS_PAGE_BYTES;
        raw = allocate((unsigned long)pages * MSU_BS_PAGE_BYTES);
        if (!raw) return 0;
        address = sdk_untag_kernel((uptr)raw);
        s = &stages[n]; s->address = address; s->raw = raw; s->bytes = bytes; s->pages = pages;
#ifdef MSU_BOOT_SDK_NATIVE
        s->authority = native_legacy_packet.authority;
#endif
        if (memory_nx(address, pages)) { (void)discard(s); return (u64)-19999; }
        zero((void *)address, (unsigned long)pages * MSU_BS_PAGE_BYTES);
#ifdef MSU_BOOT_SDK_NATIVE
        native_legacy_range_reused(address, (unsigned long)pages * MSU_BS_PAGE_BYTES);
#endif
        return address;
    case 0x31:
        s = owned(address);
#ifdef MSU_BOOT_SDK_NATIVE
        if (!s && native_legacy_retired(address)) return (u64)-19999;
#endif
        if (s && s != owned_current(address)) return (u64)-19999;
        if (s && s->quarantined) return (u64)-19999;
        /* KMP_RW also updates retained SDK data and live kernel state. Keep the
         * measured nofault helper's protection checks instead of a raw store. */
        if (write_kernel((void *)address, packet + 67, 1)) return (u64)-19999;
        if (s && address - s->address == s->written) ++s->written;
        return 0;
    case 0x32:
        s = owned(address);
#ifdef MSU_BOOT_SDK_NATIVE
        if (!s && native_legacy_retired(address)) return (u64)-19999;
#endif
        if (s && s != owned_current(address)) return (u64)-19999;
        return read_kernel(&value, (const void *)address, 1) ? (u64)-19999 : value;
    case 0x33:
        s = owned_current(address);
        /* The pinned executor submits page-rounded bytes after copying only its
         * instructions. The remainder is initialized by allocation, not upload. */
        if (!s || s->quarantined || s->address != address || !s->written || (s->written & 3) ||
            bytes != (unsigned long)s->pages * MSU_BS_PAGE_BYTES || pages != s->pages)
            return (u64)-19999;
        return execute(s, packet);
    case 0x34: return raw_address;
    case 0x35:
        s = owned_current(address);
        return s && s->address == address && !discard(s) ? 0 : (u64)-19999;
    default: return (u64)-19999;
    }
}

/* Cleanup is scoped to this producer's exact task session. The provider lease
 * remains held through response delivery, including after end_function closes
 * active admission for this packet. */
static MSU_PH_NOCFI void request_v2_close(struct sdk_legacy_scope *scope,
    maplesu_response_v2 *response)
{
    typedef int (*dispatch_call)(u64, u32, const maplesu_management_v3 *, maplesu_response_owner_v3 *);
    maplesu_management_v3 operation;
    maplesu_response_owner_v3 closed;
    if (!scope->scope) return;
    zero(&operation, sizeof operation);
    operation.host = scope->provider->host;
    operation.session = scope->scope;
    zero(&closed, sizeof closed);
    ((dispatch_call)(uptr)scope->provider->dispatch_function)(scope->scope,
        MAPLESU_REQUEST_SESSION_CLOSE, &operation, &closed);
    if (response) response->metadata_length |= closed.metadata_length;
}

static MSU_PH_NOCFI int sdk_copy_from_user(void *to, uptr raw_user, unsigned long bytes)
{
    uptr untagged = sdk_untag_user(raw_user);
    if (!untagged || (untagged & (1ULL << 55)) ||
        (bytes && (u64)(bytes - 1) > MSU_SDK_U64_MAX - (u64)untagged))
        return -14;
#ifdef MSU_BOOT_SDK_NATIVE
    return msu_copy_from_user_sleepable(to, (u64)raw_user, bytes) ? -14 : 0;
#else
    if (!copy_in(to, (const void *)raw_user, bytes))
        return 0;
    if ((uptr)raw_user != untagged)
        return copy_in(to, (const void *)untagged, bytes) ? -14 : 0;
    return -14;
#endif
}

static MSU_PH_NOCFI int sdk_copy_to_user(uptr raw_user, const void *from, unsigned long bytes)
{
    uptr untagged = sdk_untag_user(raw_user);
    if (!untagged || (untagged & (1ULL << 55)) ||
        (bytes && (u64)(bytes - 1) > MSU_SDK_U64_MAX - (u64)untagged))
        return -14;
#ifdef MSU_BOOT_SDK_NATIVE
    return msu_copy_to_user_sleepable((u64)raw_user, from, bytes) ? -14 : 0;
#else
    if (!copy_out((void *)raw_user, from, bytes))
        return 0;
    if ((uptr)raw_user != untagged)
        return copy_out((void *)untagged, from, bytes) ? -14 : 0;
    return -14;
#endif
}

/* Key/v2 uses the same native resources without borrowing Owner authority or
 * credential reply storage. OPEN returns only the native host instance; the
 * public immutable metadata descriptor remains unchanged. */
static MSU_PH_NOCFI void request_v2_management(const maplesu_request_v2 *request,
    maplesu_response_v2 *response, struct sdk_legacy_scope *scope)
{
    typedef int (*dispatch_call)(u64, u32, const maplesu_management_v3 *, maplesu_response_owner_v3 *);
    maplesu_management_v3 operation;
    maplesu_response_owner_v3 native;
    u64 output = 0, raw_output = 0;
    u64 required = MAPLESU_CAP_SESSION;
    int closing = request->command == MAPLESU_REQUEST_SESSION_CLOSE;
    int error;
    if (request->arg0) return;
    response->status = MAPLESU_REQUEST_STATUS_FAULT;
    if (sdk_copy_from_user(&operation, (uptr)request->arg1, sizeof operation)) return;
    response->status = MAPLESU_REQUEST_STATUS_INVALID;
    if (request->command == MAPLESU_REQUEST_SESSION_OPEN) {
        u64 untagged_out = sdk_untag_user((uptr)operation.data_user);
        if ((operation.host.low | operation.host.high) || operation.session || operation.handle ||
            operation.address || operation.flags || operation.reserved ||
            operation.length != sizeof(maplesu_host_instance) || !untagged_out ||
            (untagged_out & (1ULL << 55)) ||
            untagged_out > MSU_SDK_U64_MAX - (sizeof(maplesu_host_instance) - 1)) return;
        output = untagged_out;
        raw_output = operation.data_user;
        operation.data_user = 0;
        operation.length = 0;
        required |= MAPLESU_CAP_ALLOC | MAPLESU_CAP_WRITE | MAPLESU_CAP_EXEC | MAPLESU_CAP_RELEASE;
    } else if (request->command == MAPLESU_REQUEST_ALLOC) required |= MAPLESU_CAP_ALLOC;
    else if (request->command == MAPLESU_REQUEST_WRITE) required |= MAPLESU_CAP_WRITE;
    else if (request->command == MAPLESU_REQUEST_EXEC) required |= MAPLESU_CAP_EXEC;
    else if (request->command == MAPLESU_REQUEST_RELEASE) required |= MAPLESU_CAP_RELEASE;
    else if (request->command == MAPLESU_REQUEST_CRED_ROOT ||
        request->command == MAPLESU_REQUEST_CRED_CAPS) required |= MAPLESU_CAP_CREDENTIAL;
    else if (request->command == MAPLESU_REQUEST_CRED_PROCATTR) required |= MAPLESU_CAP_PROCATTR;
    else if (request->command == MAPLESU_REQUEST_TASK_STATE) required |= MAPLESU_CAP_TASK_STATE;
    error = legacy_scope_begin(scope);
    if (error) {
        response->status = error;
        return;
    }
    response->status = MAPLESU_REQUEST_STATUS_UNSUPPORTED;
    if ((scope->provider->capabilities & required) != required) return;
    if (output || (closing && !(operation.host.low | operation.host.high)))
        operation.host = scope->provider->host;
    else if (operation.host.low != scope->provider->host.low ||
        operation.host.high != scope->provider->host.high) {
        response->status = MAPLESU_REQUEST_STATUS_STALE;
        return;
    }
    if (!output && operation.session != scope->scope && !(closing && !operation.session)) {
        response->status = MAPLESU_REQUEST_STATUS_STALE;
        return;
    }
    zero(&native, sizeof native);
    ((dispatch_call)(uptr)scope->provider->dispatch_function)(scope->scope,
        request->command, &operation, &native);
    response->status = native.status;
    response->result = native.result;
    response->metadata_address = native.metadata_address;
    response->metadata_length = native.metadata_length;
    response->metadata_version = native.metadata_version;
    if (output && !response->status &&
        sdk_copy_to_user((uptr)raw_output, &scope->provider->host, sizeof(maplesu_host_instance))) {
        response->status = MAPLESU_REQUEST_STATUS_FAULT;
        request_v2_close(scope, response);
    }
}

/* This authenticated path never prepares credentials or enters the legacy
 * staging lock. A failed user copy is not replayed through the old protocol. */
static MSU_PH_NOCFI long request_v2(uptr raw_user)
{
    maplesu_request_v2 request;
    maplesu_response_v2 response;
    maplesu_read_v2 read;
    struct sdk_legacy_scope scope;
    unsigned char data[MAPLESU_READ_MAX_BYTES];
    u32 completion = MAPLESU_RESPONSE_MAGIC;
    uptr user = sdk_untag_user(raw_user);
    uptr raw_response_user, response_user;
    if (!user || (user & (1ULL << 55)) || sdk_copy_from_user(&request, raw_user, sizeof request))
        return MAPLESU_REQUEST_STATUS_FAULT;
    raw_response_user = (uptr)request.response_user;
    response_user = sdk_untag_user(raw_response_user);
    if (!response_user || (response_user & (1ULL << 55)) ||
        (u64)(sizeof(response) - 1) > MSU_SDK_U64_MAX - (u64)response_user)
        return MAPLESU_REQUEST_STATUS_FAULT;
    zero(&response, sizeof response);
    zero(&scope, sizeof scope);
    response.version = MAPLESU_REQUEST_PROTOCOL_VERSION;
    response.length = sizeof response;
    response.command = request.command;
    response.request_id = request.request_id;
    response.status = MAPLESU_REQUEST_STATUS_INVALID;
    if (request.magic != MAPLESU_REQUEST_MAGIC ||
        request.version != MAPLESU_REQUEST_PROTOCOL_VERSION ||
        request.length != sizeof request || request.reserved) goto respond;
    switch (request.command) {
    case MAPLESU_REQUEST_SESSION_OPEN:
    case MAPLESU_REQUEST_SESSION_CLOSE:
    case MAPLESU_REQUEST_ALLOC:
    case MAPLESU_REQUEST_WRITE:
    case MAPLESU_REQUEST_EXEC:
    case MAPLESU_REQUEST_RELEASE:
    case MAPLESU_REQUEST_CRED_ROOT:
    case MAPLESU_REQUEST_CRED_CAPS:
    case MAPLESU_REQUEST_CRED_PROCATTR:
    case MAPLESU_REQUEST_TASK_STATE:
        request_v2_management(&request, &response, &scope);
        goto respond;
    case MAPLESU_REQUEST_QUERY:
        response.result = sdk_request_metadata.capabilities;
        response.metadata_address = (uptr)&sdk_request_metadata;
        response.metadata_length = sizeof sdk_request_metadata;
        response.metadata_version = MAPLESU_METADATA_VERSION;
        if (request.arg0 == MAPLESU_KEY_CREDENTIAL_QUERY && !request.arg1) {
            response.status = legacy_scope_begin(&scope);
            if (response.status) goto respond;
            response.result |= scope.provider->capabilities & MAPLESU_KEY_CREDENTIAL_QUERY;
        }
        break;
    case MAPLESU_REQUEST_ECHO64:
        response.result = request.arg0;
        break;
    case MAPLESU_REQUEST_READ: {
        uptr raw_read_user = (uptr)request.arg1;
        uptr read_user = sdk_untag_user(raw_read_user);
        uptr raw_dest_user, dest_user;
        response.status = MAPLESU_REQUEST_STATUS_FAULT;
        if (!read_user || (read_user & (1ULL << 55)) ||
            sdk_copy_from_user(&read, raw_read_user, sizeof read)) goto respond;
        raw_dest_user = (uptr)read.destination_user;
        dest_user = sdk_untag_user(raw_dest_user);
        response.status = MAPLESU_REQUEST_STATUS_INVALID;
        if (read.reserved || !read.length || read.length > sizeof data ||
            !(request.arg0 & (UINT64_C(1) << 55)) ||
            (request.arg0 | (UINT64_C(0xff) << 56)) < UINT64_C(0xffff000000000000) ||
            (u64)(read.length - 1) > MSU_SDK_U64_MAX - (request.arg0 | (UINT64_C(0xff) << 56)) ||
            !dest_user || (dest_user & (1ULL << 55)) ||
            (u64)(read.length - 1) > MSU_SDK_U64_MAX - dest_user) goto respond;
        response.status = MAPLESU_REQUEST_STATUS_FAULT;
        if (read_kernel(data, (const void *)sdk_untag_kernel((uptr)request.arg0), read.length) ||
            sdk_copy_to_user(raw_dest_user, data, read.length)) goto respond;
        response.result = read.length;
        break;
    }
    default:
        response.status = MAPLESU_REQUEST_STATUS_UNSUPPORTED;
        goto respond;
    }
    response.status = MAPLESU_REQUEST_STATUS_OK;
respond:
    if (scope.scope) {
        typedef int (*end_call)(u64);
        int end_error = ((end_call)(uptr)scope.provider->end_function)(scope.scope);
        if (end_error) {
            if (!response.status) response.status = end_error;
            request_v2_close(&scope, &response);
        }
    }
    if (sdk_copy_to_user(raw_response_user, &response, sizeof response)) goto delivery_failed;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    if (sdk_copy_to_user(raw_response_user, &completion, sizeof completion)) goto delivery_failed;
    if (scope.lease) legacy_provider_put(scope.lease);
    return -2;
delivery_failed:
    request_v2_close(&scope, (void *)0);
    if (scope.lease) legacy_provider_put(scope.lease);
    return MAPLESU_REQUEST_STATUS_FAULT;
}
#ifdef MSU_BOOT_SDK_NATIVE
static int native_legacy_root_current(void)
{
    return msu_dynamic_current_user_ns() == &init_user_ns &&
        !__kuid_val(msu_dynamic_current_uid()) && !__kuid_val(msu_dynamic_current_euid()) &&
        msu_dynamic_current_cred() == msu_dynamic_current_real_cred();
}
static long native_legacy_request(unsigned char *packet)
{
    u64 result = (u64)-19999;
    int error;
    void *lease = NULL;
    long status;
    unsigned long flags;
    if (down_interruptible(&native_legacy_gate)) return -EINTR;
    msu_dynamic_get_task_struct(current);
    raw_spin_lock_irqsave(&native_legacy_packet_lock, flags);
    native_legacy_packet.task = current;
    raw_spin_unlock_irqrestore(&native_legacy_packet_lock, flags);
    error = msu_management_legacy_packet_begin(&lease);
    if (error && error != -ENOENT) { status = error; goto release; }
    raw_spin_lock_irqsave(&native_legacy_packet_lock, flags);
    native_legacy_packet.lease = lease;
    raw_spin_unlock_irqrestore(&native_legacy_packet_lock, flags);
    error = msu_management_legacy_resource_capture(lease, &native_legacy_packet.authority);
    if (error) { status = error; goto end; }
    if (packet[66] == MAPLESU_REQUEST_SELECTOR_FLAG && packet[67] == MAPLESU_REQUEST_SELECTOR_SUB) {
        status = request_v2((uptr)msu_sdk_le(packet + 76, 8));
    } else {
        error = private_cred();
        if (!error) { result = dispatch(packet); reply(result); }
        status = error ? error : -ENOENT;
    }
end:
    if (lease) {
        raw_spin_lock_irqsave(&native_legacy_packet_lock, flags);
        native_legacy_packet.lease = NULL;
        raw_spin_unlock_irqrestore(&native_legacy_packet_lock, flags);
        error = msu_management_legacy_packet_end(lease);
        if (error) { reply((u64)-19999); status = error; }
    }
release:
    native_legacy_packet_release();
    return status;
}
int msu_boot_sdk_legacy_credential(char output[49])
{
    if (!output) return -EINVAL;
    if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) != MSU_BOOT_SDK_READY) return -EAGAIN;
    if (legacy_credential_error) return legacy_credential_error;
    if (!native_legacy_root_current()) return -EPERM;
    memcpy(output, root_key, sizeof(root_key));
    return 0;
}
static long preinit_original_execve(const void *args)
{
    return msu_sdk_call_original(native_execve, args);
}
#endif
#if MSU_SU_COMPAT
/* MSU_SU_COMPAT_BLOCK_START (host tests extract this block verbatim) */
/*
 * Kernel-side standard-su compatibility (KSU-style `sucompat`).
 *
 * ## Why this shape
 *
 * The fixed KernelSU baseline answers `execve("/system/bin/su")` inside the
 * kernel (third_party/kernelsu/applied/kernel/feature/sucompat.c): the hook
 * reads the filename, asks the kernel allowlist whether the *current* UID may
 * run su, and only then changes the exec target. This module already owns an
 * execve hook (the `sdk_execve` replacement the probe dispatches to), so the
 * same decision is made here with three constraints taken from the product:
 *
 *  - nothing is mounted, created, relabeled or made visible: no `su` file
 *    exists at any standard path, for any UID;
 *  - a UID outside the allowlist executes the original syscall pathname
 *    unchanged, so it still gets the device baseline answer (ENOENT) and the
 *    only work it pays is one counter load, one cred read and a bounded scan;
 *  - the allowlist is memory-only, boot-scoped and is never inferred from a
 *    file: the Manager pushes the complete list through the existing resident
 *    control channel after every grant/revoke and after each jailbreak.
 *
 * ## Redirect mechanics
 *
 * The hook runs inside the exec syscall with the *user* `pt_regs` in hand. For a
 * matched allowlist entry the helper path is copied with
 * `copy_to_user_nofault` into the caller's own stack below `sp` (the method
 * KernelSU uses in `userspace_stack_buffer()`) and the syscall's filename
 * argument is replaced with that address (`regs[0]` for execve, `regs[1]` for
 * execveat; a path-based execveat of `AT_FDCWD` is the only execveat spelling
 * this hook redirects). The syscall then continues through the original entry,
 * so all of the kernel's own checks (path walk, permissions, LSM) still run on
 * the substituted path. No kernel text is patched, no user pointer is
 * dereferenced without a nofault copy, and a copy failure simply leaves the
 * original exec in place (fail closed: the caller sees the same ENOENT as an
 * ungranted UID).
 *
 * ## Concurrency and bounds
 *
 * Two fixed banks live in this module's .bss. The writer only ever fills the
 * bank that is not published, then swaps the active index with one release
 * store, so a reader can never observe a half-written list. Readers take no
 * lock and allocate nothing (execve may run under probe dispatch). The list is
 * bounded (`MSU_BOOT_SDK_SU_MAX_ENTRIES`, 32) and so is every path; no
 * allocation, no garbage collection and no unbounded loop exists here.
 */
#define MSU_SU_KERNEL_VA_MIN 0xffff000000000000ull
static inline int msu_sdk_is_kernel_va(u64 v)
{
    return (v & (1ull << 55)) != 0 && (v | (0xffull << 56)) >= MSU_SU_KERNEL_VA_MIN;
}
#define MSU_SU_USER_VA_MAX 0x0000800000000000ull /* 1 << 55: user VAs stay below it */
#define MSU_SU_PATH_MAX MSU_BOOT_SDK_SU_PATH_BYTES
#define MSU_SU_MAX_ENTRIES MSU_BOOT_SDK_SU_MAX_ENTRIES
#define MSU_SU_MAX_BATCH MSU_BOOT_SDK_SU_MAX_BATCH
#define MSU_SU_ACTION_RESET MSU_BOOT_SDK_SU_ACTION_RESET
#define MSU_SU_ACTION_ADD MSU_BOOT_SDK_SU_ACTION_ADD
#define MSU_SU_ACTION_COMMIT MSU_BOOT_SDK_SU_ACTION_COMMIT
/* The module owns no path literal (L3-3). The standard `su` spellings are
 * recognised structurally instead: the final component is exactly "su", with
 * or without a directory prefix. That covers every path a `su` lookup can
 * present - an absolute standard path and the relative spelling - while the
 * binary stays free of any data-path literal. */
#define MSU_SU_NAME_MAX 256u
/* execveat(2): only the path-based spelling can be redirected. The x86-style
 * AT_FDCWD value is the same ABI constant on arm64 (-100). */
#define MSU_SU_AT_FDCWD (-100)

/*
 * Diagnostic-only decision log (builder token `su-trace`).
 *
 * It answers the only question a silent redirect failure leaves open: did the
 * exec of an authorised spelling reach the hook at all, which kernel uid did the
 * module see, did the uid match a published entry, and was the frame redirected?
 * It prints exactly those four facts - never a path, a filename, a token or any
 * per-request data - and a shipping build compiles every call out.
 */
#if defined(MSU_DIAG_SU_TRACE)
extern int _printk(const char *format, ...);
#define MSU_SU_TRACE(...) _printk(__VA_ARGS__)
#else
#define MSU_SU_TRACE(...) ((void)0)
#endif

#if MSU_SU_ESCAPE
/*
 * The KernelSU-style pre-exec escape lives in the L3 core object (it owns the
 * credential pool and the bounded caller-identity records); this translation
 * unit only invokes it at the correct point: after the filename substitution,
 * before the original exec.
 */
extern int msu_l3_su_escape_begin(void);
extern void msu_l3_su_escape_abort(void);

/*
 * Run the original exec with the escape applied.
 *
 * Why the order matters (KernelSU baseline, `feature/sucompat.c:197-228`):
 * open/resolve the carrier and become root *first*, then issue the exec, so the
 * kernel's permission and LSM checks run with the root profile rather than with
 * the calling application's sandbox domain. Here the carrier is the
 * Manager-delivered path (substituted by the redirect); the escape is the L3
 * module's pre-allocated root credential.
 *
 * In the Linux kernel, `__arm64_sys_execve` / `__arm64_sys_execveat` always
 * returns to its C caller: `0` on success (having updated `pt_regs->pc` to the
 * new ELF entry point for `ret_to_user`), and a negative `-errno` on failure.
 * Only when the exec failed (`result != 0`) would the original unprivileged
 * caller resume in userspace with the escaped credential, so only on failure do
 * we drop the origin record and terminate the task with SIGKILL. `task_dead` is
 * NULL only on an image that exposes neither `make_task_dead` nor `do_exit`; in
 * that case no escape is attempted and the syscall behaves as before.
 */
static MSU_PH_NOCFI long msu_su_compat_escaped_exec(uptr target, const void *args,
                                                    void (*task_dead)(int))
{
    int escaped = 0;
    long result;
    if (task_dead) escaped = msu_l3_su_escape_begin();
    MSU_SU_TRACE("maplesu_l3: sucompat escape=%d task_dead=%d\n",
        (int)escaped, (int)(task_dead != 0));
    result = msu_sdk_call_original(target, args);
    if (escaped && result != 0) {
        MSU_SU_TRACE("maplesu_l3: sucompat escaped exec failed=%ld kill=1\n",
            (long)result);
        msu_l3_su_escape_abort();
        task_dead(9 /* SIGKILL */);
    }
    return result;
}
#endif /* MSU_SU_ESCAPE */

/* Both exec hooks have to be resident before a list may be published: ABI v2
 * promises execve *and* path-based execveat coverage, so a module that could not
 * install the second probe answers -EINVAL (the "unsupported" answer) instead of
 * silently covering one spelling. Set by bootstrap() after both registrations. */
static u32 msu_su_hooks_ready;

struct msu_su_bank {
    u32 count;
    struct msu_boot_sdk_su_entry entries[MSU_SU_MAX_ENTRIES];
};
static struct msu_su_bank msu_su_banks[2];
static volatile u32 msu_su_active;    /* published bank index */
static volatile u32 msu_su_enabled;   /* fast path: published list is non-empty */
static volatile u32 msu_su_published; /* diagnostic: completed publications */
static u32 msu_su_building;           /* writer-owned bank index */
static u32 msu_su_building_count;

/* An entry is (uid, absolute .../su path). Everything else is refused before
 * it can reach a bank: uid outside the app range, relative or truncated path,
 * control bytes, and the ambiguous "//", "/./" and "/../" spellings. */
static int msu_su_uid_is_app(u32 uid)
{
    u32 app;
    if (uid > 0x7fffffffu) return 0;
    app = uid % 100000u;
    return app >= 10000u && app <= 19999u;
}

static int msu_su_entry_valid(const struct msu_boot_sdk_su_entry *entry)
{
    unsigned int n, length;
    if (!entry) return 0;
    if (!msu_su_uid_is_app(entry->uid)) return 0;
    length = entry->length;
    if (length < 4u || length >= MSU_SU_PATH_MAX) return 0;
    if (entry->path[0] != '/') return 0;
    if (entry->path[length] != 0) return 0;
    if (entry->path[length - 3] != '/' || entry->path[length - 2] != 's' ||
        entry->path[length - 1] != 'u') return 0;
    for (n = 0; n < length; ++n) {
        const unsigned char at = (unsigned char)entry->path[n];
        if (at < 0x20 || at == 0x7f) return 0;
        if (at != '/' || n + 1 >= length) continue;
        if (entry->path[n + 1] == '/') return 0;
        if (entry->path[n + 1] != '.') continue;
        if (n + 2 == length || entry->path[n + 2] == '/') return 0;
        if (entry->path[n + 2] == '.' &&
            (n + 3 == length || entry->path[n + 3] == '/')) return 0;
    }
    return 1;
}

/* The current task's real UID, read through the BTF-measured cred offsets with
 * the nofault kernel reader (a torn or moved structure answers "no list
 * lookup", never a fault in the exec path). Only application-range UIDs can
 * match an entry, so 0 means "no list lookup". */
static MSU_PH_NOCFI u32 msu_su_current_uid(void)
{
    uptr task = sdk_untag_kernel(sdk_current_task());
    uptr cred = 0;
    u32 uid = 0;
    if (!task || !msu_sdk_is_kernel_va(task)) return 0;
    if (read_kernel(&cred, (const void *)(task + MSU_BS_TASK_CRED), sizeof cred)) return 0;
    cred = sdk_untag_kernel(cred);
    if (!cred || !msu_sdk_is_kernel_va(cred)) return 0;
    if (read_kernel(&uid, (const void *)(cred + MSU_BS_CRED_UID), sizeof uid)) return 0;
    return msu_su_uid_is_app(uid) ? uid : 0;
}

/* Is the syscall's filename the standard su spelling? The name is read one
 * nofault byte at a time and never trusted to be NUL-terminated inside the
 * caller's mapping; any fault or overflow answers "no" (no redirect). */
static MSU_PH_NOCFI int msu_su_name_matches(uptr filename)
{
    char name[MSU_SU_NAME_MAX];
    unsigned int length;
    uptr untagged = sdk_untag_user(filename);
    if (!untagged || (untagged & (1ULL << 55))) return 0;
    for (length = 0; length < sizeof(name) - 1; ++length) {
        if (sdk_copy_from_user(name + length, filename + length, 1)) return 0;
        if (!name[length]) break;
    }
    if (length >= sizeof(name) - 1) return 0;
    if (length == 2u && name[0] == 's' && name[1] == 'u') return 1;
    return length >= 3u && name[length - 3] == '/' &&
        name[length - 2] == 's' && name[length - 1] == 'u';
}

/* Writer side: RESET/ADD/COMMIT from the resident control channel. Runs in
 * normal syscall process context (the control channel redirects after probe
 * dispatch), so it may read and write ordinary kernel memory, but it still
 * never allocates and never touches the published bank. */
static int msu_su_compat_control(const struct msu_boot_sdk_su_compat *request)
{
    u32 n, at, count, active;
    if (!msu_su_hooks_ready) return -22;
    if (!request || request->version != MSU_BOOT_SDK_SU_VERSION || request->reserved) return -22;
    count = request->count;
    if (count > MSU_SU_MAX_BATCH) return -22;
    if (request->action == MSU_SU_ACTION_RESET) {
        if (count) return -22;
        active = __atomic_load_n(&msu_su_active, __ATOMIC_ACQUIRE) & 1u;
        msu_su_building = active ^ 1u;
        zero(&msu_su_banks[msu_su_building], sizeof msu_su_banks[0]);
        msu_su_building_count = 0;
        MSU_SU_TRACE("maplesu_l3: sucompat control action=reset status=0\n");
        return 0;
    }
    if (request->action == MSU_SU_ACTION_ADD) {
        if (!count) return -22;
        if (msu_su_building_count > MSU_SU_MAX_ENTRIES ||
            count > MSU_SU_MAX_ENTRIES - msu_su_building_count) return -12;
        for (n = 0; n < count; ++n)
            if (!msu_su_entry_valid(&request->entries[n])) return -22;
        for (n = 0; n < count; ++n) {
            volatile struct msu_boot_sdk_su_entry *destination;
            unsigned int k;
            at = 0;
            while (at < msu_su_building_count &&
                msu_su_banks[msu_su_building].entries[at].uid != request->entries[n].uid) ++at;
            if (at == msu_su_building_count) ++msu_su_building_count;
            /* Field-wise, volatile copy: a plain struct assignment of the
             * 256-byte path can lower to a compiler `memcpy` libcall, which the
             * module's measured import set forbids. */
            destination = &msu_su_banks[msu_su_building].entries[at];
            destination->uid = request->entries[n].uid;
            destination->length = request->entries[n].length;
            for (k = 0; k < sizeof destination->path; ++k)
                destination->path[k] = request->entries[n].path[k];
        }
        __atomic_store_n(&msu_su_banks[msu_su_building].count, msu_su_building_count,
            __ATOMIC_RELEASE);
        MSU_SU_TRACE("maplesu_l3: sucompat control action=add count=%u total=%u status=0\n",
            (unsigned)count, (unsigned)msu_su_building_count);
        return 0;
    }
    if (request->action == MSU_SU_ACTION_COMMIT) {
        if (count || msu_su_building_count > MSU_SU_MAX_ENTRIES) return -22;
        __atomic_store_n(&msu_su_active, msu_su_building & 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&msu_su_enabled, msu_su_building_count ? 1u : 0u, __ATOMIC_RELEASE);
        __atomic_add_fetch(&msu_su_published, 1u, __ATOMIC_RELAXED);
#ifdef MAPLESU_L3_BOOT_SDK
        msu_l3_refresh_task_marks();
#endif
        MSU_SU_TRACE("maplesu_l3: sucompat control action=commit total=%u enabled=%u\n",
            (unsigned)msu_su_building_count,
            (unsigned)__atomic_load_n(&msu_su_enabled, __ATOMIC_ACQUIRE));
        return 0;
    }
    return -22;
}

/*
 * Reader side: called from an exec hook, once per syscall, for every exec.
 *
 * `args` is the syscall's `struct pt_regs` (the syscall wrapper's argument, as
 * KernelSU's own sucompat uses it), `filename` is the userspace pathname pointer
 * the syscall will walk, and `slot` is the register index that carries the
 * filename for this syscall (x0 for execve, x1 for execveat). The redirect
 * replaces exactly that register, so the original syscall entry runs with the
 * substituted path - its own path walk, permission checks and LSM checks all run
 * on the delivered client image.
 *
 * Every failure (no list, unknown uid, non-`su` name, an unreadable filename, a
 * bad stack pointer, a copy fault) leaves the frame untouched and returns 0: the
 * original syscall executes the original pathname. There is no branch that turns
 * a failure into a redirect.
 */
static MSU_PH_NOCFI int msu_su_compat_redirect_at(const void *args, uptr filename, u32 slot)
{
    const struct msu_boot_sdk_su_entry *entry = (void *)0;
    uptr *frame = (uptr *)args;
    uptr sp, target;
    u32 uid = 0, active, count, n;
    unsigned int length;
    char path[MSU_SU_PATH_MAX];
    if (!__atomic_load_n(&msu_su_enabled, __ATOMIC_ACQUIRE)) return 0;
    uid = msu_su_current_uid();
    if (!uid) return 0;
    active = __atomic_load_n(&msu_su_active, __ATOMIC_ACQUIRE) & 1u;
    count = __atomic_load_n(&msu_su_banks[active].count, __ATOMIC_ACQUIRE);
    if (!count || count > MSU_SU_MAX_ENTRIES) return 0;
    for (n = 0; n < count; ++n) {
        if (__atomic_load_n(&msu_su_banks[active].entries[n].uid, __ATOMIC_RELAXED) == uid) {
            entry = &msu_su_banks[active].entries[n];
            break;
        }
    }
    if (!entry) {
        MSU_SU_TRACE("maplesu_l3: sucompat decision via=%u uid=%u entry=0 redirect=0\n",
            (unsigned)slot, (unsigned)uid);
        return 0;
    }
    if (!msu_su_name_matches(filename)) {
        MSU_SU_TRACE("maplesu_l3: sucompat decision via=%u uid=%u entry=1 name=0 redirect=0\n",
            (unsigned)slot, (unsigned)uid);
        return 0;
    }
    length = __atomic_load_n(&entry->length, __ATOMIC_RELAXED);
    if (!length || length >= MSU_SU_PATH_MAX) return 0;
    {
        /* Volatile byte copy for the same reason as the writer side: the
         * module must not gain a compiler `memcpy` import. */
        volatile char *destination = path;
        for (n = 0; n < length; ++n) destination[n] = entry->path[n];
        destination[length] = 0;
    }
    {
        uptr raw_sp = frame[MSU_BS_REGS_SP / sizeof(uptr)];
        sp = sdk_untag_user(raw_sp);
        if (!sp || sp > MSU_SU_USER_VA_MAX) {
            MSU_SU_TRACE("maplesu_l3: sucompat decision via=%u uid=%u entry=1 name=1 sp=bad redirect=0\n",
                (unsigned)slot, (unsigned)uid);
            return 0;
        }
        /* Write below the current user stack pointer, aligned like a call frame,
         * preserving any top-byte tag on sp without arithmetic borrow. */
        target = (sp - (uptr)length - 16u) & ~(uptr)15u;
        if (target >= sp || target < 16u) return 0;
        target |= raw_sp & (0xffULL << 56);
    }
    if (sdk_copy_to_user(target, path, (unsigned long)length + 1)) {
        MSU_SU_TRACE("maplesu_l3: sucompat decision via=%u uid=%u entry=1 name=1 copy=fault redirect=0\n",
            (unsigned)slot, (unsigned)uid);
        return 0;
    }
    frame[slot] = target;
    MSU_SU_TRACE("maplesu_l3: sucompat decision via=%u uid=%u entry=1 name=1 bytes=%u redirect=1\n",
        (unsigned)slot, (unsigned)uid, (unsigned)length);
    return 1;
}

/* execve: the filename is x0. */
static MSU_PH_NOCFI int msu_su_compat_redirect(const void *args, uptr filename)
{
    return msu_su_compat_redirect_at(args, filename, MSU_BS_REGS_X0 / sizeof(uptr));
}

/* execveat: the filename is x1; only the path-based spelling is redirectable.
 * A dirfd-relative or AT_EMPTY_PATH exec names no standard spelling we can read,
 * and a non-zero flags word changes the lookup, so both stay with the original
 * syscall (fail closed). */
static MSU_PH_NOCFI int msu_su_compat_redirect_execveat(const void *args, uptr filename)
{
    const uptr *frame = (const uptr *)args;
    if (!frame || (int)(u32)frame[0] != MSU_SU_AT_FDCWD || (u32)frame[4] != 0) return 0;
    return msu_su_compat_redirect_at(args, filename, 1u);
}


/* Reader side: the L3 gate's op-5 (Manager-endpoint-independent) authority.
 *
 * The published bank is the *only* decision input: a uid is authorized exactly
 * when the Manager's last complete publication named it and the module has not
 * retired the list. The caller passes the uid it read from the kernel's own
 * credentials (the L3 callback's `__arm64_sys_getuid`), so this function is a
 * bounded scan with no allocation, no user access and no kernel-structure read -
 * it is safe to call from kprobe context. Any inconsistency (retired list, empty
 * bank, out-of-range bank count) answers "no", never a grant. */
int msu_su_compat_uid_authorized(u32 uid)
{
    u32 active, count, n, app;
    if (uid > 0x7fffffffu) return 0;
    app = uid % 100000u;
    if (app < 10000u || app > 19999u) return 0;
    if (!__atomic_load_n(&msu_su_enabled, __ATOMIC_ACQUIRE)) return 0;
    active = __atomic_load_n(&msu_su_active, __ATOMIC_ACQUIRE) & 1u;
    count = __atomic_load_n(&msu_su_banks[active].count, __ATOMIC_ACQUIRE);
    if (!count || count > MSU_SU_MAX_ENTRIES) return 0;
    for (n = 0; n < count; ++n)
        if (__atomic_load_n(&msu_su_banks[active].entries[n].uid, __ATOMIC_RELAXED) == uid)
            return 1;
    return 0;
}

/* Module cleanup drops the published list first: a later exec must never be
 * redirected to an image whose owner is being retired. */
static void msu_su_compat_retire(void)
{
    __atomic_store_n(&msu_su_enabled, 0u, __ATOMIC_RELEASE);
}
/* MSU_SU_COMPAT_BLOCK_END */
#endif
#if MSU_MODULE_UMOUNT
/* MSU_MODULE_UMOUNT_BLOCK_START (host tests extract this block verbatim) */
/*
 * KSU/FinaSU-style per-application module-mount hiding for the Hook route.
 *
 * ## The problem this solves
 *
 * The Lite/Hook route projects module files over system paths from the initial
 * mount namespace (PID 1): `mount.sh` builds a merged view under
 * `module-mounts/views/<name>` and bind-mounts it over `/system/etc`, `/vendor`
 * and so on. Those mounts are inherited by zygote's private mount namespace and
 * therefore by every application process, so an ordinary no-root application
 * can read them from `/proc/self/mountinfo` and see the module projection (the
 * exact evidence a detection tool prints for "KernelSU hook" and "root mount").
 *
 * KernelSU and FinaSU do not expose the module projection to applications: the
 * kernel's `kernel_umount` feature keeps a bounded list of the mount points the
 * metamodule created and, when a zygote child finishes its final `setresuid`
 * (the app-UID transition), it `path_umount`s those entries - with the kernel's
 * root credential - inside the *child's own* private mount namespace. The
 * initial namespace and any process that keeps it (root, the Manager, system
 * servers, module consumers) are untouched.
 *
 * ## The Android invariant this relies on
 *
 * AOSP zygote specialization creates the app's private mount namespace *before*
 * the final `setresuid`: `MountEmulatedStorage()` and the unconditional
 * `ensureInAppMountNamespace()` run first, `setresgid`/`setresuid` after
 * (`frameworks/base/core/jni/com_android_internal_os_Zygote.cpp`). This module
 * additionally requires the process's live `mnt_ns` to differ from the initial
 * namespace's `mnt_ns` before it touches anything, so a process that still
 * shares the initial namespace (any UID) is skipped: the worst case of a failed
 * check is that the mounts stay visible (the previous behavior), never that a
 * shared namespace is modified.
 *
 * ## Why a setresuid kprobe with a PC redirect is safe here
 *
 * The probe follows the module's proven exec-hook shape: the pre-handler only
 * rewrites the saved PC to `sdk_setresuid` and returns 1. The exception frame is
 * released by the kprobe core before that function runs, so the function body
 * executes in ordinary syscall process context (where `kern_path`,
 * `path_umount` and `prepare_kernel_cred` may sleep) - exactly like
 * `sdk_execve` already does for user copies and JIT calls. The pre-handler
 * itself allocates, copies and sleeps never.
 *
 * ## Ordering, bounds and failure semantics
 *
 * The KernelSU order is kept: call the original `setresuid` first; only when it
 * succeeded (return 0) and the resulting uid is an application UID (primary or
 * isolated, plus webview_zygote) does the worker run. The list is a fixed pair
 * of banks in this module's .bss; the writer fills the inactive bank and the
 * reader sees a complete list only after the one release store. RESET/ADD never
 * publish; only COMMIT does, and every failure answers the kernel's errno, so a
 * refused publication leaves the previous complete list in force (fail closed:
 * the previously hidden module set stays hidden). Entries and paths are bounded
 * by the ABI; there is no allocation, no user copy and no unbounded loop in the
 * hook path.
 *
 * ## Residual (documented, not hidden)
 *
 * 5.10/5.15 have no boot SDK, so this half does not exist there; processes that
 * never change uid through `setresuid` (system servers parented by init, root
 * shells) keep the module view by design. A process that changes its uid to an
 * application UID inside its own private namespace but is not a zygote child
 * (for example a root shell that created a private namespace and then dropped
 * privileges) loses the module view for that process only; its namespace is a
 * private copy, so no other process is affected.
 */
#define MSU_UMOUNT_PATH_MAX MSU_BOOT_SDK_UMOUNT_PATH_BYTES
#define MSU_UMOUNT_MAX_ENTRIES MSU_BOOT_SDK_UMOUNT_MAX_ENTRIES
#define MSU_UMOUNT_MAX_BATCH MSU_BOOT_SDK_UMOUNT_MAX_BATCH
#define MSU_UMOUNT_ACTION_RESET MSU_BOOT_SDK_UMOUNT_ACTION_RESET
#define MSU_UMOUNT_ACTION_ADD MSU_BOOT_SDK_UMOUNT_ACTION_ADD
#define MSU_UMOUNT_ACTION_COMMIT MSU_BOOT_SDK_UMOUNT_ACTION_COMMIT
#define MSU_UMOUNT_VERSION MSU_BOOT_SDK_UMOUNT_VERSION
/* The only umount flag this hook uses. MNT_DETACH detaches the whole subtree
 * from *this* namespace; the mounts stay alive for other namespaces that still
 * reference them (the initial namespace keeps the module projection). */
#define MSU_UMOUNT_MNT_DETACH 2
#define MSU_UMOUNT_UID_APP_MIN 10000u
#define MSU_UMOUNT_UID_APP_MAX 29999u
#define MSU_UMOUNT_UID_ISOLATED_MIN 99000u
#define MSU_UMOUNT_UID_ISOLATED_MAX 99999u
/* KernelSU also hides the module mounts from webview_zygote (uid 1053). */
#define MSU_UMOUNT_UID_WEBVIEW_ZYGOTE 1053u
#ifndef MSU_UMOUNT_KERNEL_VA_MIN
#define MSU_UMOUNT_KERNEL_VA_MIN 0xffff000000000000ull
#endif
#if defined(MSU_DIAG_SU_TRACE)
extern int _printk(const char *format, ...);
#define MSU_UMOUNT_TRACE(...) _printk(__VA_ARGS__)
#else
#define MSU_UMOUNT_TRACE(...) ((void)0)
#endif

/* `struct path` is two pointers and every supported arm64 kernel lays it out
 * as (mnt, dentry). The block never dereferences it: it only hands it back to
 * the kernel's own `path_umount`/`path_put`. */
struct msu_umount_path {
    uptr mnt;
    uptr dentry;
};
typedef int (*msu_umount_kern_path_fn)(const char *, unsigned int,
    struct msu_umount_path *);
typedef int (*msu_umount_path_umount_fn)(struct msu_umount_path *, int);
typedef void (*msu_umount_path_put_fn)(struct msu_umount_path *);
/* Install this module's private kernel root credential for the duration of the
 * unmount loop and restore the caller's credential afterwards. Production
 * provides two equivalent implementations: the kernel's `override_creds` /
 * `revert_creds` pair where the image exports them, and the same operation
 * performed directly on the task's cred pointer (the kernel 6.18 build made
 * `override_creds` an inline that does exactly this and no longer exports a
 * symbol). Both are per-task: no other task's credential is changed. */
typedef uptr (*msu_umount_take_creds_fn)(uptr root_cred);
typedef void (*msu_umount_restore_creds_fn)(uptr saved);
/* The kernel boundary, injected by the resident module at bootstrap. Keeping it
 * a table makes the decision logic below testable on the host with fakes while
 * the production object fills it with kallsyms-resolved addresses. */
struct msu_umount_ops {
    msu_umount_kern_path_fn kern_path;
    msu_umount_path_umount_fn path_umount;
    msu_umount_path_put_fn path_put;
    msu_umount_take_creds_fn take_root_creds;
    msu_umount_restore_creds_fn restore_creds;
    uptr root_cred;
    uptr init_mnt_ns;
};
static struct msu_umount_ops msu_umount_ops;
struct msu_umount_bank {
    u32 count;
    char paths[MSU_UMOUNT_MAX_ENTRIES][MSU_UMOUNT_PATH_MAX];
};
static struct msu_umount_bank msu_umount_banks[2];
static volatile u32 msu_umount_active;   /* 0 = nothing published, else bank + 1 */
static volatile u32 msu_umount_enabled;  /* fast path: a published list is non-empty */
static volatile u32 msu_umount_ready;    /* setresuid probe and every symbol resident */
static volatile u32 msu_umount_bank_readers[2];
static u32 msu_umount_building;          /* writer-owned bank index */
static u32 msu_umount_building_count;

/* A path is accepted only in the exact shape the projection ledger emits:
 * absolute, bounded, printable, no empty/`.`/`..` component. The list's
 * authority is the authenticated Manager control channel; this validator keeps
 * a malformed request from writing arbitrary bytes into the published bank. */
static int msu_umount_path_valid(const struct msu_boot_sdk_umount_entry *entry)
{
    unsigned int n, length;
    if (!entry) return 0;
    length = entry->length;
    if (length < 5u || length >= MSU_UMOUNT_PATH_MAX) return 0;
    if (entry->path[0] != '/') return 0;
    if (entry->path[length] != 0) return 0;
    for (n = 0; n < length; ++n) {
        const unsigned char at = (unsigned char)entry->path[n];
        if (at < 0x20 || at == 0x7f) return 0;
        if (at != '/' || n + 1 >= length) continue;
        if (entry->path[n + 1] == '/') return 0;
        if (entry->path[n + 1] != '.') continue;
        if (n + 2 == length || entry->path[n + 2] == '/') return 0;
        if (entry->path[n + 2] == '.' &&
            (n + 3 == length || entry->path[n + 3] == '/')) return 0;
    }
    return 1;
}

/* Two paths are the same entry when both bytes and length agree. */
static int msu_umount_same_path(const char *left, const char *right,
    unsigned int length)
{
    unsigned int n;
    for (n = 0; n < length; ++n)
        if (left[n] != right[n]) return 0;
    return left[length] == 0;
}

/* Writer side: RESET/ADD/COMMIT from the resident control channel. Runs in
 * normal syscall process context, never allocates and never touches the
 * published bank. */
static int msu_module_umount_control(const struct msu_boot_sdk_module_umount *request)
{
    u32 n, at, count, active;
    if (__atomic_load_n(&msu_umount_ready, __ATOMIC_ACQUIRE) != 1u) return -22;
    if (!request || request->version != MSU_UMOUNT_VERSION || request->reserved) return -22;
    count = request->count;
    if (count > MSU_UMOUNT_MAX_BATCH) return -22;
    if (request->action == MSU_UMOUNT_ACTION_RESET) {
        u32 next_building;
        if (count) return -22;
        active = __atomic_load_n(&msu_umount_active, __ATOMIC_ACQUIRE);
        next_building = active ? (active - 1u) ^ 1u : 0u;
        if (__atomic_load_n(&msu_umount_bank_readers[next_building], __ATOMIC_ACQUIRE))
            return -16;
        msu_umount_building = next_building;
        zero(&msu_umount_banks[msu_umount_building], sizeof msu_umount_banks[0]);
        msu_umount_building_count = 0;
        return 0;
    }
    if (request->action == MSU_UMOUNT_ACTION_ADD) {
        if (!count) return -22;
        if (msu_umount_building_count > MSU_UMOUNT_MAX_ENTRIES ||
            count > MSU_UMOUNT_MAX_ENTRIES - msu_umount_building_count) return -12;
        for (n = 0; n < count; ++n)
            if (!msu_umount_path_valid(&request->entries[n])) return -22;
        for (n = 0; n < count; ++n) {
            volatile char *destination;
            unsigned int k, length = request->entries[n].length;
            at = 0;
            while (at < msu_umount_building_count &&
                !msu_umount_same_path(msu_umount_banks[msu_umount_building].paths[at],
                    request->entries[n].path, length)) ++at;
            if (at == msu_umount_building_count) ++msu_umount_building_count;
            /* Field-wise, volatile copy: a plain loop over a 256-byte row can
             * lower to a compiler `memcpy` libcall, which the module's measured
             * import set forbids. */
            destination = msu_umount_banks[msu_umount_building].paths[at];
            for (k = 0; k < length; ++k) destination[k] = request->entries[n].path[k];
            destination[length] = 0;
        }
        __atomic_store_n(&msu_umount_banks[msu_umount_building].count,
            msu_umount_building_count, __ATOMIC_RELEASE);
        return 0;
    }
    if (request->action == MSU_UMOUNT_ACTION_COMMIT) {
        if (count || msu_umount_building_count > MSU_UMOUNT_MAX_ENTRIES) return -22;
        __atomic_store_n(&msu_umount_active, msu_umount_building + 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&msu_umount_enabled,
            msu_umount_building_count ? 1u : 0u, __ATOMIC_RELEASE);
        return 0;
    }
    return -22;
}

/* The current task's real UID (nofault cred read); 0 means "no decision". */
static MSU_PH_NOCFI u32 msu_umount_current_uid(void)
{
    uptr task = sdk_untag_kernel(sdk_current_task());
    uptr cred = 0;
    u32 uid = 0;
    if (!task || !msu_sdk_is_kernel_va(task)) return 0;
    if (read_kernel(&cred, (const void *)(task + MSU_BS_TASK_CRED), sizeof cred)) return 0;
    cred = sdk_untag_kernel(cred);
    if (!cred || !msu_sdk_is_kernel_va(cred)) return 0;
    if (read_kernel(&uid, (const void *)(cred + MSU_BS_CRED_UID), sizeof uid)) return 0;
    return uid;
}

/* KernelSU's application-uid test across multi-user profiles, app_zygote,
 * isolated_app, and webview_zygote. */
static MSU_PH_NOCFI int msu_umount_application_uid(u32 uid)
{
    u32 app = uid % 100000u;
    return uid <= 0x7ffffffful &&
        ((app >= MSU_UMOUNT_UID_APP_MIN && app <= MSU_UMOUNT_UID_APP_MAX) ||
         (app >= 90000u && app <= MSU_UMOUNT_UID_ISOLATED_MAX) ||
         app == MSU_UMOUNT_UID_WEBVIEW_ZYGOTE);
}

/*
 * True only when the current task may have its mount namespace modified.
 *
 * Two positive facts are required:
 *  - the task's live `mnt_ns` is not the initial namespace (root, Manager,
 *    system servers and module consumers keep the projection);
 *  - the task's `nsproxy` is *exclusive* to it (`count == 1`). A zygote child
 *    that has not unshared yet still points at zygote's shared nsproxy, whose
 *    refcount is > 1; modifying that namespace would change the view of zygote
 *    and every other process sharing it. KernelSU's SELinux zygote check has
 *    the same job; here the refcount is the positive proof, and a failure to
 *    prove exclusivity simply skips the unmount (fail closed: mounts stay
 *    visible) instead of touching a shared namespace.
 */
static MSU_PH_NOCFI int msu_umount_private_namespace(void)
{
    uptr task = sdk_untag_kernel(sdk_current_task());
    uptr nsproxy = 0, mnt_ns = 0;
    u32 refs = 0;
    if (!task || !msu_sdk_is_kernel_va(task)) return 0;
    if (!msu_umount_ops.init_mnt_ns) return 0;
    if (read_kernel(&nsproxy, (const void *)(task + MSU_BS_TASK_NSPROXY),
        sizeof nsproxy)) return 0;
    nsproxy = sdk_untag_kernel(nsproxy);
    if (!nsproxy || !msu_sdk_is_kernel_va(nsproxy)) return 0;
    if (read_kernel(&refs, (const void *)(nsproxy + MSU_BS_NSPROXY_COUNT),
        sizeof refs)) return 0;
    if (refs != 1u) return 0;
    if (read_kernel(&mnt_ns, (const void *)(nsproxy + MSU_BS_NSPROXY_MNT_NS),
        sizeof mnt_ns)) return 0;
    mnt_ns = sdk_untag_kernel(mnt_ns);
    if (!mnt_ns || !msu_sdk_is_kernel_va(mnt_ns)) return 0;
    return mnt_ns != sdk_untag_kernel(msu_umount_ops.init_mnt_ns);
}

/* The credential the task had before the syscall. The mount work is only
 * meaningful for a zygote-root drop (uid 0) or a further app/isolated drop;
 * a system/service uid that somehow changes to an app uid is not a zygote
 * specialization and keeps its (initial or service) namespace. */
static MSU_PH_NOCFI int msu_umount_parent_uid(u32 uid)
{
    return uid == 0u || msu_umount_application_uid(uid);
}

/*
 * Reader side: called from `sdk_setresuid` after the original syscall returned 0.
 *
 * Every failure (feature not resident, non-application uid, initial namespace,
 * no published list, missing boundary symbol) returns without touching the
 * mount namespace. The unmount runs under the module's private kernel root
 * credential so the VFS capability check sees CAP_SYS_ADMIN in the mount
 * namespace's user namespace; the caller's own credentials are restored before
 * this function returns.
 */
static MSU_PH_NOCFI __attribute__((unused)) void msu_module_umount_after_setresuid(u32 old_uid)
{
    u32 active, bank, count, n, uid;
    uptr saved = 0;
    if (!MSU_MODULE_UMOUNT_WORK) return;
    if (!__atomic_load_n(&msu_umount_enabled, __ATOMIC_ACQUIRE)) return;
    if (__atomic_load_n(&msu_umount_ready, __ATOMIC_ACQUIRE) != 1u) return;
    uid = msu_umount_current_uid();
    if (uid == old_uid) return;
    if (!msu_umount_application_uid(uid)) return;
    if (!msu_umount_parent_uid(old_uid)) return;
#if MSU_SU_COMPAT
    if (msu_su_compat_uid_authorized(uid)) return;
#endif
    if (!msu_umount_private_namespace()) {
        MSU_UMOUNT_TRACE("maplesu_l3: umount decision old=%u uid=%u private=0 done=0\n",
            (unsigned)old_uid, (unsigned)uid);
        return;
    }
    active = __atomic_load_n(&msu_umount_active, __ATOMIC_ACQUIRE);
    if (!active) return;
    bank = (active - 1u) & 1u;
    __atomic_fetch_add(&msu_umount_bank_readers[bank], 1u, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&msu_umount_ready, __ATOMIC_ACQUIRE) != 1u ||
        __atomic_load_n(&msu_umount_active, __ATOMIC_ACQUIRE) != active)
        goto out;
    count = __atomic_load_n(&msu_umount_banks[bank].count, __ATOMIC_ACQUIRE);
    if (!count || count > MSU_UMOUNT_MAX_ENTRIES) goto out;
    if (!msu_umount_ops.kern_path || !msu_umount_ops.path_put) goto out;
    if (msu_umount_ops.take_root_creds && msu_umount_ops.root_cred)
        saved = msu_umount_ops.take_root_creds(msu_umount_ops.root_cred);
    for (n = 0; n < count; ++n) {
        struct msu_umount_path path;
        const char *target = msu_umount_banks[bank].paths[n];
        path.mnt = 0;
        path.dentry = 0;
        if (msu_umount_ops.kern_path(target, 0u, &path)) continue;
        if (msu_umount_ops.path_umount)
            (void)msu_umount_ops.path_umount(&path, MSU_UMOUNT_MNT_DETACH);
        else
            msu_umount_ops.path_put(&path);
    }
    if (saved && msu_umount_ops.restore_creds)
        msu_umount_ops.restore_creds(saved);
    MSU_UMOUNT_TRACE("maplesu_l3: umount decision old=%u uid=%u private=1 entries=%u done=1\n",
        (unsigned)old_uid, (unsigned)uid, (unsigned)count);
out:
    __atomic_fetch_sub(&msu_umount_bank_readers[bank], 1u, __ATOMIC_ACQ_REL);
}

/* Bootstrap injection point: the resident module resolves the kernel boundary
 * and the initial mount namespace, then declares the feature usable. An
 * incomplete boundary keeps the feature unavailable (capability off, hook
 * refused) instead of guessing. */
static void msu_module_umount_configure(msu_umount_kern_path_fn kern_path,
    msu_umount_path_umount_fn path_umount, msu_umount_path_put_fn path_put,
    msu_umount_take_creds_fn take_root_creds,
    msu_umount_restore_creds_fn restore_creds, uptr root_cred, uptr init_mnt_ns)
{
    zero(&msu_umount_ops, sizeof msu_umount_ops);
    msu_umount_ops.kern_path = kern_path;
    msu_umount_ops.path_umount = path_umount;
    msu_umount_ops.path_put = path_put;
    msu_umount_ops.take_root_creds = take_root_creds;
    msu_umount_ops.restore_creds = restore_creds;
    msu_umount_ops.root_cred = root_cred;
    msu_umount_ops.init_mnt_ns = init_mnt_ns;
    msu_umount_building = 0;
    msu_umount_building_count = 0;
    __atomic_store_n(&msu_umount_active, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&msu_umount_enabled, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&msu_umount_bank_readers[0], 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&msu_umount_bank_readers[1], 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&msu_umount_ready,
        MSU_MODULE_UMOUNT_WORK && kern_path && path_put && init_mnt_ns &&
            root_cred && take_root_creds && restore_creds ? 1u : 0u,
        __ATOMIC_RELEASE);
}

static u32 msu_module_umount_capability(void)
{
    return __atomic_load_n(&msu_umount_ready, __ATOMIC_ACQUIRE) == 1u ? 1u : 0u;
}

/* Module cleanup drops the published list and the capability first: a later
 * setresuid must never run the worker against a boundary being retired. */
static void msu_module_umount_retire(void)
{
    __atomic_store_n(&msu_umount_ready, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&msu_umount_enabled, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&msu_umount_active, 0u, __ATOMIC_RELEASE);
}
/* MSU_MODULE_UMOUNT_BLOCK_END */
#endif

/* The L3 callback references the accessor regardless of this flag. A boot-SDK L3
 * build with the compatibility block compiled out therefore still has to answer
 * "no allowlist" instead of failing to link. The guard keeps the native
 * init-bridge build (MSU_BOOT_SDK_NATIVE, no MAPLESU_L3_BOOT_SDK, bytes
 * digest-bound in the packaged components) byte-identical. */
#if !MSU_SU_COMPAT && defined(MAPLESU_L3_BOOT_SDK)
int msu_su_compat_uid_authorized(u32 uid)
{
    (void)uid;
    return 0;
}
#endif

/* All user copies, credential allocation and JIT calls run after probe dispatch. */
static MSU_PH_NOCFI __attribute__((__noinline__)) long sdk_execve(const void *args)
{
    const uptr *syscall = args;
    const uptr raw_filename = syscall[0];
    uptr filename = raw_filename;
#ifndef MSU_BOOT_SDK_NATIVE
    unsigned char packet[MSU_BOOT_SDK_PACKET_BYTES];
    unsigned int n, bound_difference = 0, original_difference = 0;
    const char *packet_key;
    u64 result;
    int matched;
    int error;
#endif
#ifdef MSU_BOOT_SDK_NATIVE
    char owner_name[86];
    long preinit_result;
    if (msu_preinit_execve(args, preinit_original_execve, &preinit_result)) return preinit_result;
    if (msu_installation_bootstrap_execve(args, preinit_original_execve, &preinit_result)) return preinit_result;
#endif
    /* Keep raw_filename's ARMv9 MTE tag [59:56] intact for user copies; only
     * untag filename for address-space bounds and 16-byte granule alignment.
     * Never turn a bit-55 kernel address into a user address. */
    if (!(filename & (1ULL << 55))) filename &= 0x00ffffffffffffffULL;
#if MSU_SU_COMPAT
    /* Standard-su compatibility: an allowlisted application UID's su exec is
     * redirected to its own delivered client image; every other exec keeps the
     * original pathname and the device baseline ENOENT.
     *
     * KSU-aligned ordering: the redirect only substitutes the filename; the
     * pre-exec escape (root credential + seccomp, the `escape_with_root_profile`
     * equivalent) is applied immediately before the original exec, so the exec's
     * permission/LSM checks run with the escaped identity exactly as KernelSU
     * does. On an exec that returns (failure) the escaped task is terminated by
     * the helper instead of returning to userspace with root credentials. */
    if (msu_su_compat_redirect(args, raw_filename))
#if MSU_SU_ESCAPE
        return msu_su_compat_escaped_exec(native_execve, args, sdk_task_dead);
#else
        return msu_sdk_call_original(native_execve, args);
#endif
#endif
#ifdef MSU_BOOT_SDK_NATIVE
    /* Current-task v3 only; use strncpy_from_user (stops cleanly at NUL without
     * overreading past NUL into adjacent MTE granules, matching KernelSU). */
    if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) == MSU_BOOT_SDK_READY &&
        filename && !(filename & (1ULL << 55))) {
        long length = msu_strncpy_from_user_sleepable(owner_name, (u64)raw_filename, sizeof(owner_name));
        if (length == 84) {
            int owner_request = !memcmp(owner_name, MAPLESU_OWNER_ENVELOPE_PREFIX,
                MAPLESU_OWNER_ENVELOPE_PREFIX_BYTES);
            if (owner_request) {
                int result = msu_manager_resident_dispatch(owner_name);
                zero(owner_name, sizeof owner_name);
                if (result) return result;
            } else if (!legacy_credential_error) {
                int matched = msu_sdk_decode((unsigned char *)owner_name, root_key);
                if (matched == 1) {
                    long result = native_legacy_request((unsigned char *)owner_name);
                    zero(owner_name, sizeof owner_name);
                    if (result) return result;
                }
            }
        }
        zero(owner_name, sizeof owner_name);
    }
    return msu_sdk_call_original(native_execve, args);
#else
    if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) != MSU_BOOT_SDK_READY ||
        !filename || (filename & (1ULL << 55)))
        return msu_sdk_call_original(native_execve, args);
    {
        unsigned int copied = 0;
        while (copied < MSU_BOOT_SDK_KEY_BYTES) {
            unsigned int chunk = MSU_BOOT_SDK_KEY_BYTES - copied;
            unsigned int gran_rem = 16u - ((unsigned int)(filename + copied) & 15u);
            unsigned int idx;
            if (chunk > gran_rem) chunk = gran_rem;
            if (sdk_copy_from_user(packet + copied, raw_filename + copied, chunk))
                return msu_sdk_call_original(native_execve, args);
            for (idx = 0; idx < chunk; ++idx) {
                if (!packet[copied + idx])
                    return msu_sdk_call_original(native_execve, args);
            }
            copied += chunk;
        }
    }
    /* Do not require an 85-byte readable range for a native pathname. */
    for (n = 0; n < MSU_BOOT_SDK_KEY_BYTES; ++n) {
        bound_difference |= packet[n] ^ (unsigned char)root_key[n];
        original_difference |= packet[n] ^ (unsigned char)original_root_key[n];
    }
    if (!bound_difference) packet_key = root_key;
    else if (!original_difference) packet_key = original_root_key;
    else return msu_sdk_call_original(native_execve, args);
    if (sdk_copy_from_user(packet + 48, raw_filename + 48, sizeof packet - 48)) {
        zero(packet, sizeof packet);
        return msu_sdk_call_original(native_execve, args);
    }
    matched = msu_sdk_decode(packet, packet_key);
    if (matched != 1) {
        zero(packet, sizeof packet);
        return msu_sdk_call_original(native_execve, args);
    }
    if (packet[66] == MAPLESU_REQUEST_SELECTOR_FLAG && packet[67] == MAPLESU_REQUEST_SELECTOR_SUB) {
        uptr request_user = (uptr)msu_sdk_le(packet + 76, 8);
        zero(packet, sizeof packet);
        return request_v2(request_user);
    }
    if (private_cred()) return -12;
    if (!take(&stage_busy)) { reply((u64)-19999); return -16; }
    result = dispatch(packet);
    /* Only L3 has a private marker to hand over; the native bridge does not
     * claim or emulate that provider. Legacy JIT result remains unchanged. */
    error = root_handover();
    if (error) result = (u64)-19999;
    reply(result);
    __atomic_store_n(&stage_busy, 0, __ATOMIC_RELEASE);
    zero(packet, sizeof packet);
    return error ? error : -2;
#endif
}
#if MSU_SU_COMPAT || defined(MSU_BOOT_SDK_NATIVE)
#ifdef MSU_BOOT_SDK_NATIVE
static MSU_PH_NOCFI long preinit_original_execveat(const void *args)
{
    return msu_sdk_call_original(native_execveat, args);
}
#endif
static MSU_PH_NOCFI __attribute__((__noinline__)) long sdk_execveat(const void *args)
{
#if MSU_SU_COMPAT
    const uptr *syscall = args;
    uptr filename = syscall[1];
#endif
#ifdef MSU_BOOT_SDK_NATIVE
    long preinit_result;
    if (msu_preinit_execveat(args, preinit_original_execveat, &preinit_result))
        return preinit_result;
#endif
#if MSU_SU_COMPAT
    if ((int)(u32)syscall[0] != MSU_SU_AT_FDCWD || (u32)syscall[4] != 0)
        return msu_sdk_call_original(native_execveat, args);
    /* Preserve raw user tag [59:56] on filename; msu_su_name_matches validates
     * the untagged address before reading via sdk_copy_from_user. */
    if (msu_su_compat_redirect_execveat(args, filename))
#if MSU_SU_ESCAPE
        return msu_su_compat_escaped_exec(native_execveat, args, sdk_task_dead);
#else
        return msu_sdk_call_original(native_execveat, args);
#endif
#endif
    return msu_sdk_call_original(native_execveat, args);
}
#endif
#if MSU_MODULE_UMOUNT
/*
 * The setresuid arm of the per-application module-mount hiding.
 *
 * Like `sdk_execve`, this function is entered after kprobe dispatch released
 * the exception frame, so it runs in ordinary syscall process context. The
 * KernelSU order is preserved exactly: the original `setresuid` runs first and
 * the mount work happens only after it succeeded, never before the credential
 * transition. A failed syscall returns its own errno untouched.
 */
static MSU_PH_NOCFI __attribute__((__noinline__)) long sdk_setresuid(const void *args)
{
    u32 old_uid = msu_umount_current_uid();
    long result = msu_sdk_call_original(native_setresuid, args);
#if MSU_MODULE_UMOUNT_WORK
    if (result == 0) msu_module_umount_after_setresuid(old_uid);
#else
    /* Hook-only bisect build: the redirect runs and returns the original
     * syscall result, but no mount work happens. One diagnostic line proves
     * the redirect itself executed without changing any kernel state. */
    MSU_UMOUNT_TRACE("maplesu_l3: umount redirect old=%u result=%ld work=0\n",
        (unsigned)old_uid, result);
#endif
    return result;
}
/*
 * Two equivalent implementations of "borrow this module's private kernel root
 * credential for the current task": the kernel's exported `override_creds` /
 * `revert_creds` pair where this image exports it (5.10 - 6.12 families), and
 * the identical per-task cred-pointer operation that the 6.18 family made
 * `override_creds` inline (it no longer exports a symbol). The 6.18 form is not
 * a reimplementation: it is `rcu`-free only because the window and the whole
 * setresuid syscall are the calling task's own context; no other task's
 * credential is referenced or changed, and the caller's credential is restored
 * before this hook returns. The module's held reference keeps the borrowed cred
 * alive in both forms.
 */
static MSU_PH_NOCFI uptr msu_umount_take_creds_override(uptr root_cred)
{
    if (!umount_override_creds) return 0;
    return ((uptr (*)(uptr))umount_override_creds)(root_cred);
}
static MSU_PH_NOCFI void msu_umount_restore_creds_override(uptr saved)
{
    if (umount_revert_creds) ((void (*)(uptr))umount_revert_creds)(saved);
}
static MSU_PH_NOCFI uptr msu_umount_take_creds_direct(uptr root_cred)
{
    uptr task = sdk_untag_kernel(sdk_current_task());
    uptr old = 0;
    if (!task || !msu_sdk_is_kernel_va(task)) return 0;
    if (read_kernel(&old, (const void *)(task + MSU_BS_TASK_CRED), sizeof old)) return 0;
    if (!old) return 0;
    if (write_kernel((void *)(task + MSU_BS_TASK_CRED), &root_cred, sizeof root_cred))
        return 0;
    return old;
}
static MSU_PH_NOCFI void msu_umount_restore_creds_direct(uptr saved)
{
    uptr task = sdk_untag_kernel(sdk_current_task());
    if (!task || !msu_sdk_is_kernel_va(task) || !saved) return;
    (void)write_kernel((void *)(task + MSU_BS_TASK_CRED), &saved, sizeof saved);
}
#endif
#ifdef MAPLESU_L3_BOOT_SDK
int msu_boot_sdk_tp_want_execve(void)
{
    return __atomic_load_n(&state, __ATOMIC_ACQUIRE) == MSU_BOOT_SDK_READY &&
        probe_installed != 0;
}

int msu_boot_sdk_tp_want_execveat(const void *args)
{
#if MSU_SU_COMPAT
    const uptr *syscall = args;
    if (!syscall ||
        __atomic_load_n(&state, __ATOMIC_ACQUIRE) != MSU_BOOT_SDK_READY ||
        !execveat_probe_installed || !msu_su_hooks_ready ||
        !__atomic_load_n(&msu_su_enabled, __ATOMIC_ACQUIRE))
        return 0;
    return (int)(u32)syscall[0] == MSU_SU_AT_FDCWD && (u32)syscall[4] == 0;
#else
    (void)args;
    return 0;
#endif
}

int msu_boot_sdk_tp_want_setresuid(void)
{
#if MSU_MODULE_UMOUNT
    return __atomic_load_n(&state, __ATOMIC_ACQUIRE) == MSU_BOOT_SDK_READY &&
        setresuid_probe_installed != 0 && msu_module_umount_capability() != 0;
#else
    return 0;
#endif
}

int msu_boot_sdk_avc_needed(void)
{
#if MSU_BS_ENVIRONMENT
    return __atomic_load_n(&state, __ATOMIC_ACQUIRE) == MSU_BOOT_SDK_READY &&
        sdk_layout.environment != 0;
#else
    return 0;
#endif
}

MSU_PH_NOCFI long msu_boot_sdk_ni_execve(const void *args)
{
    return sdk_execve(args);
}

MSU_PH_NOCFI long msu_boot_sdk_ni_execveat(const void *args)
{
#if MSU_SU_COMPAT
    return sdk_execveat(args);
#else
    return msu_sdk_call_original(native_execve, args);
#endif
}

MSU_PH_NOCFI long msu_boot_sdk_ni_setresuid(const void *args)
{
#if MSU_MODULE_UMOUNT
    return sdk_setresuid(args);
#else
    (void)args;
    return -38;
#endif
}
#else
__attribute__((__noinline__)) int msu_boot_sdk_pre(struct kprobe *p, struct pt_regs *regs)
{
    uptr *frame = (void *)regs;
    if (!frame || frame[30] == (uptr)msu_sdk_original_return ||
        __atomic_load_n(&state, __ATOMIC_ACQUIRE) != MSU_BOOT_SDK_READY) return 0;
#if MSU_MODULE_UMOUNT
    /* Third probe sharing this callback: the credential transition of every
     * zygote child. The probe object tells the entries apart. */
    if ((void *)p == (void *)setresuid_probe) {
        frame[(MSU_BS_REGS_PC / sizeof(uptr)) + 1] &= ~(uptr)0x00000c00ULL;
        frame[MSU_BS_REGS_PC / sizeof(uptr)] = (uptr)sdk_setresuid;
        return 1;
    }
#endif
#if defined(MSU_BOOT_SDK_NATIVE) && !MSU_SU_COMPAT
    if ((void *)p == (void *)execveat_probe) {
        if (!msu_preinit_pending_current())
            return 0;
    } else if (!msu_preinit_pending_current() &&
               !msu_manager_resident_caller_may_enter_fast()) {
        return 0;
    }
#endif
    frame[(MSU_BS_REGS_PC / sizeof(uptr)) + 1] &= ~(uptr)0x00000c00ULL;
#if MSU_SU_COMPAT || defined(MSU_BOOT_SDK_NATIVE)
    /* Two probes share this one callback (one measured KCFI type); the probe
     * object tells the two syscall entries apart. */
    if ((void *)p == (void *)execveat_probe)
        frame[MSU_BS_REGS_PC / sizeof(uptr)] = (uptr)sdk_execveat;
    else
        frame[MSU_BS_REGS_PC / sizeof(uptr)] = (uptr)sdk_execve;
#else
    (void)p;
    frame[MSU_BS_REGS_PC / sizeof(uptr)] = (uptr)sdk_execve;
#endif
    return 1;
}
#endif

#ifdef MAPLESU_L3_LEGACY_PROVIDER
/*
 * Pre-handler-only probe on do_exit. A session/lease belongs to one task_struct,
 * so when that task exits its provider entries can never be presented again;
 * retire exactly that task's entries. The provider tables are static module
 * .bss and this callback performs plain zeroing only: no allocation, no sleep,
 * no dereference of the exiting task's cred/mm, and no other task's entry is
 * touched. The registered probe keeps a kernel-side text pointer, so it is
 * unregistered before the provider tables are retired at module cleanup.
 */
__attribute__((__noinline__)) int msu_boot_sdk_exit_pre(struct kprobe *p, struct pt_regs *regs)
{
    (void)p;
    (void)regs;
    msu_l3_legacy_provider_task_exit((unsigned long)sdk_current_task());
    return 0;
}
#endif

/* Legacy controllers retain exact-image qualification. Current controllers
 * provide BTF-qualified layouts and observe native allocator call arguments. */
static MSU_PH_NOCFI int sdk_image_qualified(void)
{
    if (sdk_dynamic_ready) return 1;
#if MSU_BS_STATIC_BOOTSTRAP
    static const unsigned char expected[] = MSU_BS_KERNEL_NOTES;
    unsigned char observed[MSU_BS_KERNEL_NOTES_BYTES];
    uptr begin = lookup_name("__start_notes"), end = lookup_name("__stop_notes");
    unsigned int n;
    if (!begin || end <= begin || end - begin != sizeof(expected) ||
        read_kernel(observed, (const void *)begin, sizeof(observed))) return 0;
    for (n = 0; n < sizeof(expected); ++n)
        if (observed[n] != expected[n]) return 0;
    return 1;
#else
    return 0;
#endif
}

/* Observe the qualified native ABI, rather than compiler-specific vmalloc
 * instruction templates. This callback only reads its owner's argument frame. */
MSU_PH_NOCFI __attribute__((__noinline__)) int msu_boot_sdk_allocator_pre(struct kprobe *p, struct pt_regs *regs)
{
    const uptr *args = (const void *)regs;
    uptr owner = __atomic_load_n(&sdk_allocator_owner, __ATOMIC_ACQUIRE);
    unsigned int n;
    (void)p;
    if (!owner || owner != sdk_current_task() || !args || args[0] != MSU_BS_PAGE_BYTES) return 0;
    if (__atomic_add_fetch(&sdk_allocator_hits, 1, __ATOMIC_RELAXED) == 1) {
        for (n = 0; n < 8; ++n) sdk_allocator_args[n] = args[n];
        if (sdk_allocator_segmented) {
            uptr stack[4];
            /* The qualified 13-argument ABI has pt_regs.sp at slot 31.
             * Observe a whole one-page allocation before the arena call. */
            if (args[2] || args[3] != 1 || args[4] || args[5] != 1 ||
                !args[31] || read_kernel(stack, (const void *)args[31], sizeof stack)) {
                sdk_allocator_args[1] = 0;
            } else {
                sdk_allocator_args[2] = args[6]; sdk_allocator_args[3] = args[7];
                for (n = 0; n < 4; ++n) sdk_allocator_args[n + 4] = stack[n];
            }
        }
    }
    return 0;
}

static MSU_PH_NOCFI int sdk_valid_entry_landing(uptr entry, uptr probed)
{
    uptr cur;
    entry = sdk_untag_kernel(entry);
    probed = sdk_untag_kernel(probed);
    if (!entry || !probed || probed < entry || ((probed - entry) & 3UL) ||
        (probed - entry) > 16UL)
        return 0;
    for (cur = entry; cur < probed; cur += 4UL) {
        u32 word = 0;
        if (read_kernel) {
            if (read_kernel(&word, (const void *)cur, sizeof word))
                return 0;
        } else {
            word = *(const u32 *)cur;
        }
        if (word != 0xd503201fU && (word & 0xffffff3fU) != 0xd503241fU)
            return 0;
    }
    return 1;
}

static MSU_PH_NOCFI int sample_allocator(const struct msu_boot_sdk_layout *layout,
    uptr allocator, uptr range, unsigned long image_bytes, struct msu_sdk_vm *vm)
{
    unsigned char observer[MSU_BOOT_SDK_PROBE_BYTES] __attribute__((aligned(8)));
    uptr allocation, entry;
    int error;
    zero(observer, sizeof observer);
    zero(sdk_allocator_args, sizeof sdk_allocator_args);
    sdk_allocator_hits = 0;
    *(const char **)(observer + layout->kp_name) = sdk_allocator_name(layout->allocator_noprof, 1);
    *(uptr *)(observer + layout->kp_pre) = (uptr)msu_boot_sdk_allocator_pre;
    sdk_config_stage = MSU_BS_CONFIG_PROBE;
    error = register_kprobe(observer);
    if (error) return error;
    sdk_config_stage = MSU_BS_CONFIG_PROBE_ENTRY;
    entry = *(const uptr *)(observer + layout->kp_addr);
    error = -95;
    if (!sdk_valid_entry_landing(range, entry))
        goto out;
    /* CONFIGURE runs in syscall process context, after probe dispatch returns.
     * Registration/unregistration and native vmalloc/vfree may sleep here. */
    sdk_allocator_segmented = layout->allocator_noprof & MSU_BOOT_SDK_ALLOCATOR_SEGMENTED;
    __atomic_store_n(&sdk_allocator_owner, sdk_current_task(), __ATOMIC_RELEASE);
    allocation = (uptr)((void *(*)(unsigned long))allocator)(MSU_BS_PAGE_BYTES);
    __atomic_store_n(&sdk_allocator_owner, 0, __ATOMIC_RELEASE);
    sdk_allocator_segmented = 0;
    unregister_kprobe(observer);
    if (allocation) release((const void *)allocation); /* retain any native tag */
    sdk_config_stage = MSU_BS_CONFIG_ALLOCATE;
    if (!allocation) { error = -12; goto clear; }
    sdk_config_stage = MSU_BS_CONFIG_CAPTURE;
    if (!sdk_allocator_hits) { error = -61; goto clear; } /* ENODATA: no native call observed. */
    if (sdk_allocator_hits != 1) goto clear;
    sdk_config_stage = MSU_BS_CONFIG_ARGUMENTS;
    if (!sdk_allocator_args[1] || (sdk_allocator_args[1] & (sdk_allocator_args[1] - 1)) ||
        (!(layout->allocator_noprof & MSU_BOOT_SDK_ALLOCATOR_USER_SAMPLE) &&
            sdk_allocator_args[1] > MSU_BS_PAGE_BYTES) ||
        !(sdk_allocator_args[2] & (1UL << 55)) || sdk_allocator_args[3] <= sdk_allocator_args[2] ||
        sdk_allocator_args[1] > sdk_allocator_args[3] - sdk_allocator_args[2] ||
        !(u32)sdk_allocator_args[4] || !sdk_allocator_args[5] ||
        (!(layout->allocator_noprof & MSU_BOOT_SDK_ALLOCATOR_USER_SAMPLE) && sdk_allocator_args[6]) ||
        (u32)sdk_allocator_args[7] != 0xffffffffu) goto clear;
    *vm = (struct msu_sdk_vm){image_bytes, sdk_allocator_args[2], sdk_allocator_args[3],
        sdk_allocator_args[1], (u32)sdk_allocator_args[4], sdk_allocator_args[5],
        sdk_allocator_args[5], 0};
    error = 0;
    goto clear;
out:
    unregister_kprobe(observer);
clear:
    zero(sdk_allocator_args, sizeof sdk_allocator_args);
    sdk_allocator_hits = 0;
    return error;
}

static MSU_PH_NOCFI int configure(const struct msu_boot_sdk_layout *layout)
{
    struct msu_boot_sdk_layout effective;
    struct msu_sdk_vm vm;
#ifndef MSU_BOOT_SDK_NATIVE
    unsigned char header[64];
#endif
    unsigned int kallsyms;
    unsigned long image_bytes;
    uptr allocator, sampler, range, observe_range, cred;
    int error;
#if MSU_BS_ENVIRONMENT
    unsigned int execve, filldir, audit;
    uptr module_free;
#endif
    sdk_config_stage = MSU_BS_CONFIG_NONE;
    if (state != MSU_BOOT_SDK_EMPTY || sdk_dynamic_ready) return -16;
    sdk_config_stage = MSU_BS_CONFIG_LAYOUT;
    if (!msu_boot_sdk_layout_valid(layout, MSU_BS_PAGE_BYTES)) return -22;
    effective = *layout;
#if !MSU_BS_ENVIRONMENT
    sdk_config_stage = MSU_BS_CONFIG_ENVIRONMENT;
    if (effective.environment) return -95;
#endif
    sdk_config_stage = MSU_BS_CONFIG_ALLOCATOR;
    allocator = lookup_name(effective.allocator_noprof & MSU_BOOT_SDK_ALLOCATOR_NOPROF ? "vmalloc_noprof" : "vmalloc");
    range = lookup_name(sdk_allocator_name(effective.allocator_noprof, 0));
    /* vmalloc may return from Android's vendor bypass before either range
     * entry. vmalloc_user needs a real, user-mappable area and enters the range
     * allocator directly. The helper qualifies its ABI before setting this bit. */
    sampler = effective.allocator_noprof & MSU_BOOT_SDK_ALLOCATOR_USER_SAMPLE ?
        lookup_name(effective.allocator_noprof & MSU_BOOT_SDK_ALLOCATOR_NOPROF ? "vmalloc_user_noprof" : "vmalloc_user") : allocator;
    observe_range = sdk_observation_entry(sdk_allocator_name(effective.allocator_noprof, 1));
#if !defined(MSU_BOOT_SDK_NATIVE) || MSU_INIT_BRIDGE_CFI_LEGACY
    if (!allocator || !sampler || !range || !observe_range) return -95;
#else
    if (!allocator) return -95;
#endif
#ifdef MSU_BOOT_SDK_NATIVE
    /* The final ARM64 mapping can omit the boot header before _stext. Only
     * the live image bounds are needed; neither boundary is a callable. */
    sdk_config_stage = MSU_BS_CONFIG_IMAGE_HEADER;
    {
        uptr image_end = lookup_name("_end");
        if (image_end <= kernel_base || image_end - kernel_base > (1UL << 32)) return -95;
        image_bytes = image_end - kernel_base;
    }
#else
    sdk_config_stage = MSU_BS_CONFIG_IMAGE_READ;
    if (read_kernel(header, (const void *)kernel_base, sizeof header)) return -14;
    sdk_config_stage = MSU_BS_CONFIG_IMAGE_HEADER;
    image_bytes = msu_sdk_le(header + 16, 8);
    if (msu_sdk_le(header + 56, 4) != 0x644d5241u || !image_bytes || image_bytes > (1UL << 32)) return -95;
#endif
    sdk_config_stage = MSU_BS_CONFIG_KALLSYMS;
    if (msu_sdk_metadata_offset(kernel_base, lookup_name("kallsyms_lookup_name"), &kallsyms)) return -95;
    /* ARM64 kernel pointers can carry a top-byte allocation tag. Classify by
     * bit 55, as for an untagged address; retain the original pointer for use. */
    sdk_config_stage = MSU_BS_CONFIG_CREDENTIAL;
    if (read_kernel(&cred, (const void *)(sdk_untag_kernel(sdk_current_task()) + effective.task_cred), sizeof cred) ||
        !(cred & (1UL << 55)) || (cred & 7)) return -95;
#if MSU_BS_ENVIRONMENT
    sdk_config_stage = MSU_BS_CONFIG_ENV_SYMBOLS;
    module_free = lookup_name(effective.execmem_free ? "execmem_free" : "module_memfree");
    if (effective.environment && (!native_avc || !module_free ||
        msu_sdk_metadata_offset(kernel_base, lookup_name("do_execveat_common"), &execve) ||
        msu_sdk_metadata_offset(kernel_base, lookup_name("filldir64"), &filldir) ||
        msu_sdk_metadata_offset(kernel_base, lookup_name("slow_avc_audit"), &audit))) return -95;
#endif
    error = (sampler && range && observe_range) ?
        sample_allocator(&effective, sampler, observe_range, image_bytes, &vm) : -95;
    if (error && !(effective.allocator_noprof & MSU_BOOT_SDK_ALLOCATOR_INNER)) {
        struct msu_boot_sdk_layout inner = effective;
        uptr inner_range, inner_observe;
        inner.allocator_noprof |= MSU_BOOT_SDK_ALLOCATOR_INNER | MSU_BOOT_SDK_ALLOCATOR_SEGMENTED;
        inner_range = lookup_name(sdk_allocator_name(inner.allocator_noprof, 0));
        inner_observe = sdk_observation_entry(sdk_allocator_name(inner.allocator_noprof, 1));
        if (sampler && inner_range && inner_observe) {
            error = sample_allocator(&inner, sampler, inner_observe, image_bytes, &vm);
            if (!error) {
                effective = inner;
                range = inner_range;
                observe_range = inner_observe;
            }
        }
    }
    if (error && (effective.allocator_noprof & MSU_BOOT_SDK_ALLOCATOR_USER_SAMPLE)) {
        struct msu_boot_sdk_layout plain = effective;
        plain.allocator_noprof &= ~MSU_BOOT_SDK_ALLOCATOR_USER_SAMPLE;
        if (range && observe_range) {
            error = sample_allocator(&plain, allocator, observe_range, image_bytes, &vm);
            if (!error) effective = plain;
        }
    }
#if defined(MSU_BOOT_SDK_NATIVE) && !MSU_INIT_BRIDGE_CFI_LEGACY
    if (error) {
        pr_warn("MapleSU boot_sdk vmalloc probe failed (err=%d stage=%u); using execmem arena\n",
            error, sdk_config_stage);
        zero(&vm, sizeof vm);
        vm.image_bytes = image_bytes;
        arena_execmem = 1;
        error = 0;
    }
#endif
    if (error) return error;
#if MSU_BS_ENVIRONMENT
    if (effective.environment) {
        sdk_execve_offset=execve; sdk_filldir_offset=filldir; sdk_audit_offset=audit;
        sdk_seccomp_offset=effective.seccomp; release_module=(void *)module_free;
    }
#endif
    sdk_layout = effective; sdk_vm = vm; sdk_kallsyms = kallsyms;
    allocate = (void *)allocator;
    if ((effective.allocator_noprof & (MSU_BOOT_SDK_ALLOCATOR_INNER | MSU_BOOT_SDK_ALLOCATOR_SEGMENTED)) ==
        (MSU_BOOT_SDK_ALLOCATOR_INNER | MSU_BOOT_SDK_ALLOCATOR_SEGMENTED)) {
        allocate_segmented_range = (void *)range;
        allocate_range = 0;
    } else {
        allocate_range = (void *)range;
        allocate_segmented_range = 0;
    }
    sdk_config_stage = MSU_BS_CONFIG_NONE;
    sdk_dynamic_ready = 1;
    return 0;
}

static MSU_PH_NOCFI int bootstrap(void)
{
#ifndef MSU_BOOT_SDK_NATIVE
    static const char alphabet[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
#endif
    unsigned int n, offset;
#ifndef MSU_BOOT_SDK_NATIVE
    unsigned char random[MSU_BOOT_SDK_KEY_BYTES];
#endif
    unsigned char *metadata;
    unsigned long code_bytes = (uptr)msu_sdk_call_template_end - (uptr)MSU_SDK_CODE_START;
#if !defined(MSU_BOOT_SDK_NATIVE) || !MSU_INIT_BRIDGE_CFI_LEGACY
    uptr start, end, vm_start = sdk_vm.start, vm_end = sdk_vm.end;
    unsigned char prot_flag = 0;
    MSU_SDK_PGPROT prot;
#else
    uptr legacy_carrier;
#endif
#ifndef MSU_BOOT_SDK_NATIVE
    long delta;
#endif
    int error = -34, audit_published = 0;
    /* No replacement key or second allocation is issued after uncertain work. */
    if (state != MSU_BOOT_SDK_EMPTY) return bootstrap_error;
#if !MSU_BS_STATIC_BOOTSTRAP
    if (!sdk_dynamic_ready) return -11; /* EAGAIN: CONFIGURE can still run. */
#endif
    __atomic_store_n(&state, MSU_BOOT_SDK_INITIALIZING, __ATOMIC_RELEASE);
    if (!sdk_image_qualified()) { error = -95; goto failed; }
    if (!code_bytes || code_bytes > MSU_BS_PAGE_BYTES) { error = -22; goto failed; }
#if MSU_BS_STATIC_BOOTSTRAP && (!defined(MSU_BOOT_SDK_NATIVE) || !MSU_INIT_BRIDGE_CFI_LEGACY)
    if (!sdk_dynamic_ready) { vm_start = 0UL-MSU_BS_VM_START_MAG; vm_end = 0UL-MSU_BS_VM_END_MAG; }
#endif
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
    error = msu_legacy_module_ready();
    if (error) goto failed;
    legacy_carrier = (uptr)MSU_SDK_CODE_START;
    if ((legacy_carrier & (MSU_BS_PAGE_BYTES - 1)) ||
        (uptr)msu_sdk_legacy_metadata - legacy_carrier != MSU_BS_PAGE_BYTES ||
        (uptr)msu_sdk_legacy_carrier_end - legacy_carrier !=
            MSU_BS_PAGE_BYTES * (unsigned long)MSU_BS_ARENA_PAGES ||
        !msu_legacy_module_text((void *)legacy_carrier,
            MSU_BS_PAGE_BYTES * (unsigned long)MSU_BS_ARENA_PAGES)) {
        error = -ESTALE; goto failed;
    }
    arena = legacy_carrier;
    /* This owner was registered by finit_module before our module init.
     * The module loader already applied every carrier/checker relocation. */
    error = memory_nx(arena, MSU_BS_ARENA_PAGES);
    if (error) goto failed;
    error = memory_rw(arena, MSU_BS_ARENA_PAGES);
    if (error) goto failed;
#else
#ifdef MSU_BOOT_SDK_NATIVE
retry_execmem:
    code_bytes = (uptr)msu_sdk_call_template_end - (uptr)MSU_SDK_CODE_START;
    arena_append64 = 0;
    if (arena_execmem) {
        arena_raw = msu_init_bridge_alloc_exec_arena(
            MSU_BS_PAGE_BYTES * (unsigned long)MSU_BS_ARENA_PAGES);
        if (!arena_raw) { error = -12; goto failed; }
        arena = sdk_untag_kernel((uptr)arena_raw);
        error = memory_nx(arena, MSU_BS_ARENA_PAGES);
        if (error) goto failed;
        error = memory_rw(arena, MSU_BS_ARENA_PAGES);
        if (error) goto failed;
    } else
#endif
    {
        int range_err = msu_sdk_arena_range(kernel_base, sdk_vm.image_bytes, vm_start, vm_end,
            MSU_BS_PAGE_BYTES, MSU_BS_PAGE_BYTES * (unsigned long)MSU_BS_ARENA_PAGES, &start, &end);
        if (!range_err && ((!sdk_dynamic_ready || sdk_vm.flag) &&
            read_kernel(&prot_flag, (const void *)(sdk_dynamic_ready ? sdk_vm.flag : kernel_base + sdk_vm.flag), 1))) {
            error = -14; goto failed;
        }
        if (!range_err) {
            prot.pgprot = prot_flag ? sdk_vm.prot_set : sdk_vm.prot;
            if ((sdk_layout.allocator_noprof & (MSU_BOOT_SDK_ALLOCATOR_INNER | MSU_BOOT_SDK_ALLOCATOR_SEGMENTED)) ==
                (MSU_BOOT_SDK_ALLOCATOR_INNER | MSU_BOOT_SDK_ALLOCATOR_SEGMENTED)) {
                arena_raw = allocate_segmented_range(MSU_BS_PAGE_BYTES * (unsigned long)MSU_BS_ARENA_PAGES,
                    sdk_vm.align, 0, MSU_BS_ARENA_PAGES, 0, MSU_BS_ARENA_PAGES,
                    start, end, sdk_vm.gfp, prot, 0, -1, (const void *)bootstrap);
            } else {
                arena_raw = allocate_range(MSU_BS_PAGE_BYTES * (unsigned long)MSU_BS_ARENA_PAGES, sdk_vm.align,
                    start, end, sdk_vm.gfp, prot, 0, -1, (const void *)bootstrap);
            }
        }
#ifdef MSU_BOOT_SDK_NATIVE
        if (range_err || !arena_raw) {
            pr_warn("MapleSU boot_sdk vmalloc arena failed (range=%d); retrying execmem arena\n", range_err);
            arena_execmem = 1;
            goto retry_execmem;
        }
#else
        if (range_err) goto failed;
        if (!arena_raw) { error = -12; goto failed; }
#endif
        arena = sdk_untag_kernel((uptr)arena_raw);
    }
#endif
    metadata = (void *)(arena + MSU_BS_PAGE_BYTES);
    if (arena & (MSU_BS_PAGE_BYTES - 1)) goto failed;
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
    offset = 0; /* Signed descriptor/append64 is mandatory for this carrier. */
#elif defined(MSU_BOOT_SDK_NATIVE)
    if (arena_execmem || msu_sdk_metadata_offset(kernel_base, (uptr)metadata, &offset)) {
        offset = 0;
        arena_append64 = 1;
    }
#else
    if (msu_sdk_metadata_offset(kernel_base, (uptr)metadata, &offset)) goto failed;
#endif
#ifndef MSU_BOOT_SDK_NATIVE
    delta = (long)((uptr)metadata - (arena + ((uptr)msu_sdk_call_blr - (uptr)MSU_SDK_CODE_START)));
    random_bytes(random, sizeof random);
    for (n = 0; n < sizeof random; ++n) root_key[n] = alphabet[random[n] % 62];
    zero(random, sizeof random);
    for (n = 0; n < sizeof original_root_key; ++n) original_root_key[n] = root_key[n];
    if (msu_sdk_bind_key(root_key, delta)) { error = -22; goto failed; }
#endif
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
    /* Keep the linked code/checker identities. Only owned data pages clear. */
    zero(metadata, MSU_BS_PAGE_BYTES * (unsigned long)(MSU_BS_ARENA_PAGES - 1));
#else
    zero((void *)arena, MSU_BS_PAGE_BYTES * (unsigned long)MSU_BS_ARENA_PAGES);
    for (n = 0; n < code_bytes; ++n) ((unsigned char *)arena)[n] = MSU_SDK_CODE_START[n];
#endif
    msu_sdk_store(metadata, offset, 4);
    msu_sdk_store(metadata + 4, sdk_kallsyms, 4);
#ifdef MSU_BOOT_SDK_NATIVE
#if MSU_INIT_BRIDGE_CFI_LEGACY
    if (1)
#else
    if (arena_append64)
#endif
    {
        msu_sdk_store(metadata + MAPLESU_APPEND64_HEADER, MAPLESU_APPEND64_MAGIC, 4);
        msu_sdk_store(metadata + MAPLESU_APPEND64_HEADER + 4, MAPLESU_APPEND64_BYTES, 2);
        msu_sdk_store(metadata + MAPLESU_APPEND64_BASE, (u64)(uptr)metadata - (u64)kernel_base, 8);
        msu_sdk_store(metadata + MAPLESU_APPEND64_LOOKUP, sdk_kallsyms, 8);
    }
#endif
    for (n = 0; n < 6; ++n) metadata[8 + n] = (const unsigned char[]){'/','d','a','t','a','/'}[n];
#ifdef MSU_BOOT_SDK_NATIVE
    error = msu_init_bridge_deployment_namespace((char *)metadata + 14);
    if (error && error != -EOPNOTSUPP) goto failed;
#else
    for (n = 0; n < 16; ++n) metadata[14 + n] = root_key[n];
#endif
#ifdef MSU_BOOT_SDK_NATIVE
    legacy_credential_error = error ? error : -EOPNOTSUPP;
    if (!error) {
        static const char legacy_alphabet[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        unsigned char legacy_random[MSU_BOOT_SDK_KEY_BYTES];
        long legacy_delta = (long)((uptr)metadata -
            (arena + ((uptr)msu_sdk_call_blr - (uptr)MSU_SDK_CODE_START)));
        get_random_bytes(legacy_random, sizeof legacy_random);
        for (n = 0; n < sizeof legacy_random; ++n)
            root_key[n] = legacy_alphabet[legacy_random[n] % 62];
        zero(legacy_random, sizeof legacy_random);
        if (!msu_sdk_bind_namespace_key(root_key, (const char *)metadata + 14, legacy_delta))
            legacy_credential_error = 0;
        else zero(root_key, sizeof root_key);
    }
#endif
    for (n = 0; n < 5; ++n) metadata[30 + n] = (const unsigned char[]){'/','i','n','i','t'}[n];
#if MSU_BS_ENVIRONMENT
    if (sdk_layout.environment) {
        uptr lookup_at = (code_bytes + 15) & ~15UL;
        uptr lookup_bytes = msu_sdk_lookup_end - msu_sdk_lookup_template;
        uptr avc_at = (lookup_at + lookup_bytes + 15) & ~15UL;
        uptr avc_bytes = msu_sdk_avc_end - msu_sdk_avc_template;
        uptr branch_delta = msu_sdk_avc_branch - msu_sdk_avc_template;
        if (avc_at + avc_bytes > MSU_BS_PAGE_BYTES) { error = -34; goto failed; }
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
        if (arena + lookup_at != (uptr)msu_sdk_lookup_template ||
            arena + avc_at != (uptr)msu_sdk_avc_template) { error = -ESTALE; goto failed; }
        offset = 0;
        msu_sdk_store(metadata + MAPLESU_APPEND64_LOOKUP,
            (u64)(arena + lookup_at) - (u64)kernel_base, 8);
#elif defined(MSU_BOOT_SDK_NATIVE)
        for (n = 0; n < lookup_bytes; ++n)
            ((unsigned char *)arena)[lookup_at + n] = msu_sdk_lookup_template[n];
        if (arena_append64) {
            offset = 0;
            msu_sdk_store(metadata + MAPLESU_APPEND64_LOOKUP,
                (u64)(arena + lookup_at) - (u64)kernel_base, 8);
        } else if (msu_sdk_metadata_offset(kernel_base, arena + lookup_at, &offset)) {
            error = -34; goto failed;
        }
#else
        if (msu_sdk_metadata_offset(kernel_base, arena + lookup_at, &offset)) {
            error = -34; goto failed;
        }
        for (n = 0; n < lookup_bytes; ++n)
            ((unsigned char *)arena)[lookup_at + n] = msu_sdk_lookup_template[n];
#endif
        msu_sdk_store((void *)(arena + lookup_at + (msu_sdk_lookup_target - msu_sdk_lookup_template)),
            (uptr)sdk_lookup, sizeof(uptr));
        msu_sdk_store(metadata + 4, offset, 4);
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
        offset = 0;
        msu_sdk_store(metadata + MAPLESU_APPEND64_AVC,
            (u64)(arena + avc_at) - (u64)kernel_base, 8);
#elif defined(MSU_BOOT_SDK_NATIVE)
        for (n = 0; n < avc_bytes; ++n)
            ((unsigned char *)arena)[avc_at + n] = msu_sdk_avc_template[n];
        if (arena_append64) {
            offset = 0;
            msu_sdk_store(metadata + MAPLESU_APPEND64_AVC,
                (u64)(arena + avc_at) - (u64)kernel_base, 8);
        } else if (msu_sdk_metadata_offset(kernel_base, arena + avc_at, &offset)) {
            error = -34; goto failed;
        }
#else
        for (n = 0; n < avc_bytes; ++n)
            ((unsigned char *)arena)[avc_at + n] = msu_sdk_avc_template[n];
        if (msu_sdk_metadata_offset(kernel_base, arena + avc_at, &offset)) {
            error = -34; goto failed;
        }
#endif
        avc_result = arena + avc_at + (msu_sdk_avc_result - msu_sdk_avc_template);
        msu_sdk_store(metadata + 36, sdk_execve_offset, 4);
        metadata[40] = MSU_BS_EXECVE_REG; metadata[41] = MSU_BS_EXECVE_CHAR;
#ifdef MSU_BOOT_SDK_NATIVE
        {
            unsigned int filename;
            error = msu_init_bridge_environment_filename(&filename);
            if (error) goto failed;
            metadata[41] = filename;
        }
#endif
        msu_sdk_store(metadata + 42, offset, 4);
        msu_sdk_store(metadata + 46, (branch_delta + 4) / 4, 2);
        msu_sdk_store(metadata + 48, sdk_filldir_offset, 4);
        msu_sdk_store(metadata + 52, sdk_seccomp_offset, 2);
        msu_sdk_store(metadata + 54, sdk_audit_offset, 4);
        audit_published = sdk_layout.environment && sdk_audit_offset != 0;
        code_bytes = avc_at + avc_bytes;
    }
#endif
    error = memory_nx(arena, MSU_BS_ARENA_PAGES);
    if (error) goto failed;
    error = memory_ro(arena, MSU_BS_ARENA_PAGES);
    if (error) goto failed;
    flush_code(arena, arena + code_bytes);
    error = memory_x(arena, 1);
#if defined(MSU_BOOT_SDK_NATIVE) && !MSU_INIT_BRIDGE_CFI_LEGACY
    if (error && !arena_execmem) {
        pr_warn("MapleSU boot_sdk set_memory_x(code) failed (%d); retrying execmem arena\n", error);
        if (!memory_nx(arena, MSU_BS_ARENA_PAGES) && !memory_rw(arena, MSU_BS_ARENA_PAGES)) {
            release(arena_raw ? arena_raw : (void *)arena);
            arena_raw = 0;
            arena = 0;
            avc_result = 0;
            arena_execmem = 1;
            goto retry_execmem;
        }
    }
#endif
    if (error) goto failed;
#if MSU_BS_ENVIRONMENT
    error = memory_x(arena + 2UL * MSU_BS_PAGE_BYTES, MSU_BS_IDLE_PAGES);
#if defined(MSU_BOOT_SDK_NATIVE) && !MSU_INIT_BRIDGE_CFI_LEGACY
    if (error && !arena_execmem) {
        pr_warn("MapleSU boot_sdk set_memory_x(idle) failed (%d); retrying execmem arena\n", error);
        if (!memory_nx(arena, MSU_BS_ARENA_PAGES) && !memory_rw(arena, MSU_BS_ARENA_PAGES)) {
            release(arena_raw ? arena_raw : (void *)arena);
            arena_raw = 0;
            arena = 0;
            avc_result = 0;
            arena_execmem = 1;
            goto retry_execmem;
        }
    }
#endif
    if (error) goto failed;
#endif
#ifdef MSU_BOOT_SDK_NATIVE
    native_host_started = 1;
    error = msu_init_bridge_host_start(kernel_base, metadata,
#if MSU_INIT_BRIDGE_CFI_LEGACY
        MAPLESU_APPEND64_BYTES);
#else
        arena_append64 ? MAPLESU_APPEND64_BYTES :
        (audit_published ? MAPLESU_LEGACY_METADATA_AUDIT_BYTES : MAPLESU_LEGACY_METADATA_V2_BYTES));
#endif
    if (error) goto failed;
#endif
#ifdef MAPLESU_L3_BOOT_SDK
    if (!native_execve) { error = -2; goto failed; }
    probe_installed = 1;
#if MSU_SU_COMPAT
    msu_su_hooks_ready = 0;
    native_execveat = lookup_name("__arm64_sys_execveat");
    if (native_execveat) {
        execveat_probe_installed = 1;
        msu_su_hooks_ready = 1;
    }
    MSU_SU_TRACE("maplesu_l3: sucompat hooks execve=1 execveat=%u\n",
        (unsigned)execveat_probe_installed);
#endif
#if MSU_MODULE_UMOUNT
    if (!msu_umount_initialized) {
        if (native_setresuid && umount_kern_path && umount_path_umount &&
            umount_path_put && umount_init_nsproxy && umount_init_task &&
            umount_prepare_kernel_cred) {
            uptr init_mnt_ns = 0;
            msu_umount_take_creds_fn umount_take = msu_umount_take_creds_direct;
            msu_umount_restore_creds_fn umount_restore = msu_umount_restore_creds_direct;
            if (umount_override_creds && umount_revert_creds) {
                umount_take = msu_umount_take_creds_override;
                umount_restore = msu_umount_restore_creds_override;
            } else if (!read_kernel || !write_kernel) {
                umount_take = (msu_umount_take_creds_fn)0;
                umount_restore = (msu_umount_restore_creds_fn)0;
            }
            if (umount_take && umount_restore &&
                !read_kernel(&init_mnt_ns,
                    (const void *)(umount_init_nsproxy + MSU_BS_NSPROXY_MNT_NS),
                    sizeof init_mnt_ns) && init_mnt_ns) {
                if (!umount_root_cred)
                    umount_root_cred = (uptr)((void *(*)(void *))umount_prepare_kernel_cred)
                        ((void *)umount_init_task);
                if (umount_root_cred) {
                    setresuid_probe_installed = 1;
                    msu_module_umount_configure(
                        (msu_umount_kern_path_fn)umount_kern_path,
                        (msu_umount_path_umount_fn)umount_path_umount,
                        (msu_umount_path_put_fn)umount_path_put,
                        umount_take, umount_restore,
                        umount_root_cred, init_mnt_ns);
                }
            }
        }
        if (setresuid_probe_installed) msu_umount_initialized = 1;
    }
    MSU_UMOUNT_TRACE("maplesu_l3: umount hooks setresuid=%u ready=%u\n",
        (unsigned)setresuid_probe_installed,
        (unsigned)msu_module_umount_capability());
#endif
#else
    *(const char **)(probe + MSU_BS_KP_NAME) = "__arm64_sys_execve";
    *(uptr *)(probe + MSU_BS_KP_PRE) = (uptr)msu_boot_sdk_pre;
    error = register_kprobe(probe);
    if (error == -2 || error == -22) {
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
        uptr raw_entry = sdk_observation_entry("__arm64_sys_execve");
#else
        uptr raw_entry = native_execve;
#endif
        if (raw_entry) {
            zero(probe, sizeof probe);
            *(uptr *)(probe + MSU_BS_KP_ADDR) = raw_entry;
            *(uptr *)(probe + MSU_BS_KP_PRE) = (uptr)msu_boot_sdk_pre;
            error = register_kprobe(probe);
        }
    }
    if (error) goto failed;
    probe_installed = 1;
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
    if (!sdk_valid_entry_landing(sdk_observation_entry("__arm64_sys_execve"),
            *(uptr *)(probe + MSU_BS_KP_ADDR))) {
        error = -ESTALE; goto failed;
    }
#else
    if (!sdk_valid_entry_landing(native_execve, *(uptr *)(probe + MSU_BS_KP_ADDR))) {
        error = -95; goto failed;
    }
#endif
#if MSU_SU_COMPAT || defined(MSU_BOOT_SDK_NATIVE)
#if MSU_SU_COMPAT
    msu_su_hooks_ready = 0;
#endif
    native_execveat = lookup_name("__arm64_sys_execveat");
    if (native_execveat) {
#if defined(MSU_BOOT_SDK_NATIVE) && MSU_INIT_BRIDGE_CFI_LEGACY
        uptr execveat_entry = sdk_observation_entry("__arm64_sys_execveat");
#else
        uptr execveat_entry = native_execveat;
#endif
        int kp_err;
        zero(execveat_probe, sizeof execveat_probe);
        *(const char **)(execveat_probe + MSU_BS_KP_NAME) = "__arm64_sys_execveat";
        *(uptr *)(execveat_probe + MSU_BS_KP_PRE) = (uptr)msu_boot_sdk_pre;
        kp_err = register_kprobe(execveat_probe);
        if ((kp_err == -2 || kp_err == -22) && execveat_entry) {
            zero(execveat_probe, sizeof execveat_probe);
            *(uptr *)(execveat_probe + MSU_BS_KP_ADDR) = execveat_entry;
            *(uptr *)(execveat_probe + MSU_BS_KP_PRE) = (uptr)msu_boot_sdk_pre;
            kp_err = register_kprobe(execveat_probe);
        }
        if (!kp_err) {
            if (sdk_valid_entry_landing(execveat_entry, *(uptr *)(execveat_probe + MSU_BS_KP_ADDR))) {
                execveat_probe_installed = 1;
#if MSU_SU_COMPAT
                msu_su_hooks_ready = 1;
#endif
            } else {
                unregister_kprobe(execveat_probe);
                zero(execveat_probe, sizeof execveat_probe);
            }
        }
    }
#if MSU_SU_COMPAT
    MSU_SU_TRACE("maplesu_l3: sucompat hooks execve=1 execveat=%u\n",
        (unsigned)execveat_probe_installed);
#endif
#endif
#if MSU_MODULE_UMOUNT
    /*
     * Per-application module-mount hiding is best-effort relative to the boot
     * SDK and fail-closed relative to itself: without the setresuid probe, the
     * kernel root credential and the initial mount namespace the feature is
     * simply unavailable (no list is accepted and the capability bit is 0).
     * It never fails the boot SDK, whose other channels keep their semantics.
     */
    if (!msu_umount_initialized) {
    if (native_setresuid && umount_kern_path && umount_path_umount &&
        umount_path_put && umount_init_nsproxy && umount_init_task &&
        umount_prepare_kernel_cred) {
        uptr init_mnt_ns;
        msu_umount_take_creds_fn umount_take;
        msu_umount_restore_creds_fn umount_restore;
        init_mnt_ns = 0;
        umount_take = msu_umount_take_creds_direct;
        umount_restore = msu_umount_restore_creds_direct;
        if (umount_override_creds && umount_revert_creds) {
            umount_take = msu_umount_take_creds_override;
            umount_restore = msu_umount_restore_creds_override;
        } else if (!read_kernel || !write_kernel) {
            umount_take = (msu_umount_take_creds_fn)0;
            umount_restore = (msu_umount_restore_creds_fn)0;
        }
        if (umount_take && umount_restore &&
            !read_kernel(&init_mnt_ns,
                (const void *)(umount_init_nsproxy + MSU_BS_NSPROXY_MNT_NS),
                sizeof init_mnt_ns) && init_mnt_ns) {
            if (!umount_root_cred)
                umount_root_cred = (uptr)((void *(*)(void *))umount_prepare_kernel_cred)
                    ((void *)umount_init_task);
            if (umount_root_cred) {
                zero(setresuid_probe, sizeof setresuid_probe);
                *(const char **)(setresuid_probe + MSU_BS_KP_NAME) = "__arm64_sys_setresuid";
                *(uptr *)(setresuid_probe + MSU_BS_KP_PRE) = (uptr)msu_boot_sdk_pre;
                if (!register_kprobe(setresuid_probe)) {
                    uptr probed = *(uptr *)(setresuid_probe + MSU_BS_KP_ADDR);
                    if (sdk_valid_entry_landing(native_setresuid, probed)) {
                        setresuid_probe_installed = 1;
                        msu_module_umount_configure(
                            (msu_umount_kern_path_fn)umount_kern_path,
                            (msu_umount_path_umount_fn)umount_path_umount,
                            (msu_umount_path_put_fn)umount_path_put,
                            umount_take, umount_restore,
                            umount_root_cred, init_mnt_ns);
                    } else {
                        unregister_kprobe(setresuid_probe);
                    }
                }
            }
        }
    }
    /* A repeated BOOTSTRAP control request must never zero or re-register a
     * probe that is already live (that would corrupt the kprobe lists). One
     * successful configuration is final for the life of the load. */
    if (setresuid_probe_installed) msu_umount_initialized = 1;
    }
    MSU_UMOUNT_TRACE("maplesu_l3: umount hooks setresuid=%u ready=%u\n",
        (unsigned)setresuid_probe_installed,
        (unsigned)msu_module_umount_capability());
#endif
#endif
    request_v2_init(audit_published);
#ifdef MAPLESU_L3_LEGACY_PROVIDER
    /* Session-owner exit retirement. Best-effort: if this vendor image hides
     * do_exit from kprobes, the provider's capacity+eviction path still bounds
     * the table, so a failed auxiliary registration never fails the boot SDK. */
    zero(exit_probe, sizeof exit_probe);
    *(const char **)(exit_probe + MSU_BS_KP_NAME) = "do_exit";
    *(uptr *)(exit_probe + MSU_BS_KP_PRE) = (uptr)msu_boot_sdk_exit_pre;
    if (!register_kprobe(exit_probe)) exit_probe_installed = 1;
#endif
    __atomic_store_n(&state, MSU_BOOT_SDK_READY, __ATOMIC_RELEASE);
    return 0;
failed:
#ifdef MAPLESU_L3_BOOT_SDK
    probe_installed = 0;
#if MSU_SU_COMPAT
    execveat_probe_installed = 0;
    msu_su_hooks_ready = 0;
#endif
#if MSU_MODULE_UMOUNT
    msu_module_umount_retire();
    setresuid_probe_installed = 0;
#endif
#else
    if (probe_installed) { unregister_kprobe(probe); probe_installed = 0; }
#if MSU_MODULE_UMOUNT
    msu_module_umount_retire();
    if (setresuid_probe_installed) {
        unregister_kprobe(setresuid_probe);
        setresuid_probe_installed = 0;
    }
#endif
#endif
#ifdef MSU_BOOT_SDK_NATIVE
    if (native_host_started) {
        int discarded = msu_init_bridge_host_abort();
        if (discarded) {
            bootstrap_error = error;
            __atomic_store_n(&state, MSU_BOOT_SDK_FAILED, __ATOMIC_RELEASE);
            return discarded;
        }
        native_host_started = 0;
    }
#endif
    if (arena && !memory_nx(arena, MSU_BS_ARENA_PAGES) && !memory_rw(arena, MSU_BS_ARENA_PAGES)) {
#if defined(MSU_BOOT_SDK_NATIVE) && !MSU_INIT_BRIDGE_CFI_LEGACY
        if (arena_execmem) msu_init_bridge_free_exec_arena(arena_raw ? arena_raw : (void *)arena);
        else release(arena_raw ? arena_raw : (void *)arena);
#elif !defined(MSU_BOOT_SDK_NATIVE) || !MSU_INIT_BRIDGE_CFI_LEGACY
        release(arena_raw ? arena_raw : (void *)arena);
#else
        /* The real module loader alone frees this linked carrier section. */
        zero((void *)(arena + MSU_BS_PAGE_BYTES),
            MSU_BS_PAGE_BYTES * (unsigned long)(MSU_BS_ARENA_PAGES - 1));
#endif
        arena_raw = 0;
        arena = 0;
    }
    avc_result = 0;
#ifndef MSU_BOOT_SDK_NATIVE
    zero(root_key, sizeof root_key);
    zero(original_root_key, sizeof original_root_key);
#endif
    bootstrap_error = error;
    __atomic_store_n(&state, MSU_BOOT_SDK_FAILED, __ATOMIC_RELEASE);
    return error;
}

MSU_PH_NOCFI long msu_boot_sdk_control(uptr raw_user)
{
    struct msu_boot_sdk_request request;
    struct msu_boot_sdk_layout layout;
#if MSU_SU_COMPAT
    struct msu_boot_sdk_su_compat compat;
#endif
#if MSU_MODULE_UMOUNT
    struct msu_boot_sdk_module_umount umount;
#endif
    uptr user = sdk_untag_user(raw_user);
    unsigned int n;
    int error;
    if (!root_subject || !root_subject()) return -1;
    if (!user || (user & (1ULL << 55))) return -14;
    if (!take(&control_busy)) return -16;
    error = sdk_copy_from_user(&request, raw_user, sizeof request) ? -14 : 0;
    if (error) goto out;
#if MSU_SU_COMPAT && MSU_MODULE_UMOUNT
    if (request.version != MSU_BOOT_SDK_VERSION || request.reserved ||
        request.command > MSU_BOOT_SDK_MODULE_UMOUNT) error = -22;
#elif MSU_SU_COMPAT
    if (request.version != MSU_BOOT_SDK_VERSION || request.reserved ||
        request.command > MSU_BOOT_SDK_SU_COMPAT) error = -22;
#elif MSU_MODULE_UMOUNT
    if (request.version != MSU_BOOT_SDK_VERSION || request.reserved ||
        (request.command > MSU_BOOT_SDK_CONFIGURE &&
         request.command != MSU_BOOT_SDK_MODULE_UMOUNT)) error = -22;
#else
    if (request.version != MSU_BOOT_SDK_VERSION || request.reserved ||
        request.command > MSU_BOOT_SDK_CONFIGURE) error = -22;
#endif
    for (n = 0; n < sizeof request.padding; ++n)
        if (request.padding[n]) error = -22;
    if (!error && request.command == MSU_BOOT_SDK_CONFIGURE) {
        if (sdk_copy_from_user(&layout, raw_user + sizeof request, sizeof layout)) error = -14;
        else error = configure(&layout);
        zero(&layout, sizeof layout);
    }
#if MSU_SU_COMPAT
    if (!error && request.command == MSU_BOOT_SDK_SU_COMPAT) {
        zero(&compat, sizeof compat);
        if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) != MSU_BOOT_SDK_READY) {
            error = -11; /* EAGAIN: the resident gate is not bootstrapped yet */
        } else if (sdk_copy_from_user(&compat, raw_user + sizeof request, sizeof compat)) {
            error = -14;
        } else {
            error = msu_su_compat_control(&compat);
        }
        zero(&compat, sizeof compat);
    }
#endif
#if MSU_MODULE_UMOUNT
    if (!error && request.command == MSU_BOOT_SDK_MODULE_UMOUNT) {
        zero(&umount, sizeof umount);
        if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) != MSU_BOOT_SDK_READY) {
            error = -11; /* EAGAIN: the resident gate is not bootstrapped yet */
        } else if (sdk_copy_from_user(&umount, raw_user + sizeof request, sizeof umount)) {
            error = -14;
        } else {
            error = msu_module_umount_control(&umount);
        }
        zero(&umount, sizeof umount);
    }
#endif
    if (!error && request.command == MSU_BOOT_SDK_BOOTSTRAP) error = bootstrap();
    if (!error && state == MSU_BOOT_SDK_FAILED) error = bootstrap_error;
    request.status = error; request.state = __atomic_load_n(&state, __ATOMIC_ACQUIRE);
    request.kernel_base = request.state == MSU_BOOT_SDK_READY ? kernel_base : 0;
    request.capabilities = request.state == MSU_BOOT_SDK_READY ?
        MSU_BOOT_SDK_CHANNEL | MSU_BOOT_SDK_KERNEL_BASE
#if MSU_SU_COMPAT
        /* The capability tracks the two resident exec hooks: a list command is
         * only honoured (and only advertised) when both spellings are covered. */
        | (msu_su_hooks_ready ? MSU_BOOT_SDK_CAP_SU_COMPAT : 0)
#endif
#if MSU_MODULE_UMOUNT
        /* The capability tracks the resident setresuid probe and boundary. */
        | (msu_module_umount_capability() ? MSU_BOOT_SDK_CAP_MODULE_UMOUNT : 0)
#endif
#if MSU_BS_ENVIRONMENT
        | (sdk_layout.environment ? MSU_BOOT_SDK_ENVIRONMENT : 0)
#endif
        : 0;
    zero(request.key, sizeof request.key);
    request.padding[0] = 1; /* runtime-layout protocol, independent of v1 JSON */
    request.padding[1] = MSU_BS_ENVIRONMENT ? 1 : 0;
    request.padding[2] = sdk_dynamic_ready ? 1 : 0;
    request.padding[3] = (unsigned char)sdk_config_stage;
    request.padding[4] = 1; /* qualified inner allocator variant selection */
    request.padding[5] = 1; /* qualified vmalloc_user sampler selection */
    request.padding[6] = MSU_BOOT_SDK_SEGMENTED_OBSERVER | MSU_BOOT_SDK_SEGMENTED_CALLABLE;
#ifndef MSU_BOOT_SDK_NATIVE
    if (!error && request.state == MSU_BOOT_SDK_READY)
        for (n = 0; n < sizeof root_key; ++n) request.key[n] = root_key[n];
#endif
    error = sdk_copy_to_user(raw_user, &request, sizeof request) ? -14 : 0;
    zero(&request, sizeof request);
out:
    __atomic_store_n(&control_busy, 0, __ATOMIC_RELEASE);
    return error;
}
#ifdef MAPLESU_L3_LEGACY_PROVIDER
/* The provider session layer copies small management payloads with the same
 * nofault primitive the boot SDK already resolved. */
static MAPLESU_NOCFI int l3_provider_copy_from_user(void *destination,
                                      const void *source, unsigned long bytes)
{
    return copy_in(destination, source, bytes) ?
        MAPLESU_REQUEST_STATUS_FAULT : 0;
}

static MAPLESU_NOCFI unsigned long long l3_provider_random_u64(void)
{
    unsigned long long value = 0;
    if (random_bytes) random_bytes(&value, sizeof value);
    return value;
}

/* CRED_PROCATTR writer: write the caller-provided bytes to this task's own
 * proc attr node. The path is fixed (never caller supplied), opened nofollow,
 * and the write length is bounded before the user copy. */
#define L3_PROCATTR_O_WRONLY 1
#define L3_PROCATTR_O_NOCTTY 0x100
#define L3_PROCATTR_O_NONBLOCK 0x800
#define L3_PROCATTR_O_NOFOLLOW 0x8000
static MAPLESU_NOCFI int l3_provider_procattr_write(unsigned int which,
                                      unsigned long user, unsigned int length,
                                      long *written, int *cred_changed)
{
    static const char l3_current_path[] = "/proc/thread-self/attr/current";
    static const char l3_exec_path[] = "/proc/thread-self/attr/exec";
    const char *path;
    unsigned long opened;
    long position = 0;
    long count;
    void *file;
    if (written) *written = 0;
    if (cred_changed) *cred_changed = 0;
    if (!sdk_filp_open || !sdk_vfs_write || !sdk_filp_close)
        return -95;
    if (!user || !length || length > MAPLESU_PROCATTR_MAX_BYTES)
        return -22;
    if (which == MAPLESU_PROCATTR_CURRENT)
        path = l3_current_path;
    else if (which == MAPLESU_PROCATTR_EXEC)
        path = l3_exec_path;
    else
        return -22;
    opened = msu_sdk_call3(sdk_filp_open, (unsigned long)path,
                           L3_PROCATTR_O_WRONLY | L3_PROCATTR_O_NOCTTY |
                               L3_PROCATTR_O_NONBLOCK | L3_PROCATTR_O_NOFOLLOW,
                           0);
    if ((long)opened <= -1 && (long)opened >= -4095)
        return (int)(long)opened;
    if (!msu_sdk_is_kernel_va((u64)opened))
        return -5;
    file = (void *)opened;
    /* vfs_write is the Native host's primitive: proc_pid_attr_operations is a
     * .write-only fops and kernel_write() rejects it (-EINVAL). The provider
     * already validated the caller's user range; access_ok inside vfs_write is
     * the second gate. */
    count = (long)msu_sdk_call4(sdk_vfs_write, (unsigned long)file,
                                (unsigned long)user, (unsigned long)length,
                                (unsigned long)&position);
    (void)msu_sdk_call3(sdk_filp_close, (unsigned long)file, 0, 0);
    if (count < 0)
        return (int)(count > -4095 ? count : -5);
    if (written) *written = count;
    /* SELinux setprocattr() commits a new cred for BOTH the current and the exec
     * endpoint, so the provider session's active cred changes for either write. */
    if (cred_changed && count == (long)length)
        *cred_changed = 1;
    return 0;
}
#endif

MSU_PH_NOCFI int msu_boot_sdk_init(uptr (*lookup)(const char *), int (*subject)(void),
    int (*handover)(void))
{
    lookup_name = lookup; root_subject = subject; root_handover = handover;
#define RESOLVE(variable, name) variable = (void *)lookup_name(name)
    RESOLVE(copy_in, "copy_from_user_nofault"); RESOLVE(copy_out, "copy_to_user_nofault");
    RESOLVE(read_kernel, "copy_from_kernel_nofault"); RESOLVE(write_kernel, "copy_to_kernel_nofault");
#if MSU_BS_ALLOCATOR_NOPROF
    RESOLVE(allocate, "vmalloc_noprof");
    RESOLVE(allocate_range, "__vmalloc_node_range_noprof");
#else
    RESOLVE(allocate, "vmalloc");
    RESOLVE(allocate_range, "__vmalloc_node_range");
#endif
#if MSU_BS_STATIC_BOOTSTRAP
    if (!allocate || !allocate_range) {
        RESOLVE(allocate, "vmalloc"); RESOLVE(allocate_range, "__vmalloc_node_range");
        if (!allocate || !allocate_range) {
            RESOLVE(allocate, "vmalloc_noprof"); RESOLVE(allocate_range, "__vmalloc_node_range_noprof");
        }
    }
#else
    /* CONFIGURE selects and qualifies the callable range ABI. A target with
     * only the segmented inner entry has no nine-argument range to bind here. */
    if (!allocate) {
        RESOLVE(allocate, "vmalloc");
        if (!allocate) RESOLVE(allocate, "vmalloc_noprof");
    }
#endif
    RESOLVE(release, "vfree");
#ifndef MSU_BOOT_SDK_NATIVE
    RESOLVE(random_bytes, "get_random_bytes");
#ifdef MAPLESU_L3_LEGACY_PROVIDER
    RESOLVE(sdk_filp_open, "filp_open");
    RESOLVE(sdk_vfs_write, "vfs_write");
    RESOLVE(sdk_filp_close, "filp_close");
#endif
#endif
    RESOLVE(memory_ro, "set_memory_ro"); RESOLVE(memory_rw, "set_memory_rw");
    RESOLVE(memory_x, "set_memory_x"); RESOLVE(memory_nx, "set_memory_nx");
    RESOLVE(flush_code, "caches_clean_inval_pou");
    if (!flush_code) RESOLVE(flush_code, "__flush_icache_range");
    RESOLVE(prepare_cred, "prepare_creds"); RESOLVE(commit_cred, "commit_creds");
    RESOLVE(hold_cred, "get_task_cred"); RESOLVE(drop_cred, "__put_cred");
#if MSU_SU_COMPAT
    /* The task-death primitive for a failed exec after the pre-exec escape.
     * Both spellings exist across 5.10 - 6.18; keep either (an image with
     * neither simply keeps the pre-escape behaviour for failed execs). */
    RESOLVE(sdk_task_dead, "make_task_dead");
    if (!sdk_task_dead) RESOLVE(sdk_task_dead, "do_exit");
#endif
    native_execve = lookup_name("__arm64_sys_execve");
    kernel_base = lookup_name("_text");
    if (!kernel_base) kernel_base = lookup_name("_stext");
#if MSU_MODULE_UMOUNT
    /* Per-application module-mount hiding boundary. Everything is optional for
     * the boot SDK itself: when a symbol is missing the feature stays
     * unavailable (no list is accepted, no capability bit) instead of guessing. */
    native_setresuid = (uptr)lookup_name("__arm64_sys_setresuid");
    umount_kern_path = (uptr)lookup_name("kern_path");
    umount_path_umount = (uptr)lookup_name("path_umount");
    umount_path_put = (uptr)lookup_name("path_put");
    umount_override_creds = (uptr)lookup_name("override_creds");
    umount_revert_creds = (uptr)lookup_name("revert_creds");
    umount_prepare_kernel_cred = (uptr)lookup_name("prepare_kernel_cred");
    umount_put_cred = (uptr)lookup_name("put_cred");
    if (!umount_put_cred) umount_put_cred = (uptr)lookup_name("__put_cred");
    umount_init_nsproxy = (uptr)lookup_name("init_nsproxy");
    umount_init_task = (uptr)lookup_name("init_task");
#endif
#ifdef MSU_BOOT_SDK_NATIVE
    legacy_provider_get = maplesu_legacy_hook_provider_get;
    legacy_provider_put = maplesu_legacy_hook_provider_put;
#else
    RESOLVE(legacy_provider_get, "maplesu_legacy_hook_provider_get");
    RESOLVE(legacy_provider_put, "maplesu_legacy_hook_provider_put");
#ifdef MAPLESU_L3_LEGACY_PROVIDER
    /* Temporary-jailbreak L3 carries its own provider fallback: the external
     * registry only exists in the Native init-bridge host. */
    if (!legacy_provider_get || !legacy_provider_put) {
        static struct msu_l3_provider_core l3_provider_core;
        l3_provider_core.schema = MSU_L3_PROVIDER_CORE_SCHEMA;
        l3_provider_core.gate_ready = msu_l3_provider_gate_ready;
        l3_provider_core.random_u64 = l3_provider_random_u64;
        l3_provider_core.take_root_cred = msu_l3_provider_take_root_cred;
        l3_provider_core.commit_root_cred = msu_l3_provider_commit_root_cred;
        l3_provider_core.copy_from_user = l3_provider_copy_from_user;
        l3_provider_core.procattr_write =
            (sdk_filp_open && sdk_vfs_write && sdk_filp_close) ?
            l3_provider_procattr_write : 0;
        if (!msu_l3_legacy_provider_install(&l3_provider_core)) {
            legacy_provider_get = msu_l3_legacy_provider_get;
            legacy_provider_put = msu_l3_legacy_provider_put;
        }
    }
#endif
#endif
    if (legacy_provider_get && legacy_provider_put) {
        sdk_request_descriptor.legacy.magic = MAPLESU_LEGACY_HOOK_METADATA_MAGIC;
        sdk_request_descriptor.legacy.schema = MAPLESU_LEGACY_HOOK_SCHEMA;
        sdk_request_descriptor.legacy.length = sizeof sdk_request_descriptor.legacy;
        sdk_request_descriptor.legacy.provider_get_displacement =
            (u64)(uptr)legacy_provider_get - (u64)(uptr)&sdk_request_metadata;
        sdk_request_descriptor.legacy.provider_put_displacement =
            (u64)(uptr)legacy_provider_put - (u64)(uptr)&sdk_request_metadata;
    }
#if MSU_BS_ENVIRONMENT
    native_avc = lookup_name("avc_denied");
#if defined(MSU_BS_EXECMEM_FREE) && MSU_BS_EXECMEM_FREE
    RESOLVE(release_module, "execmem_free");
#else
    RESOLVE(release_module, "module_memfree");
#endif
    if (!release_module) RESOLVE(release_module, "execmem_free");
    if (!release_module) RESOLVE(release_module, "module_memfree");
#endif
#undef RESOLVE
    if (!copy_in || !copy_out || !read_kernel || !write_kernel || !allocate || !release ||
#if MSU_BS_STATIC_BOOTSTRAP
        !allocate_range ||
#endif
        !memory_ro || !memory_rw || !memory_x || !memory_nx || !flush_code ||
        !prepare_cred || !commit_cred || !hold_cred || !drop_cred || !native_execve || !kernel_base
#ifndef MSU_BOOT_SDK_NATIVE
        || !random_bytes || !root_handover
#endif
        )
        return -2;
    return 0;
}
#ifdef MSU_BOOT_SDK_NATIVE
int msu_boot_sdk_native_start(const struct msu_boot_sdk_layout *layout)
{
    int error;
#if MSU_INIT_BRIDGE_CFI_KCFI
    u32 hash;
#endif

    if (!in_task() || in_atomic() || irqs_disabled()) return -EWOULDBLOCK;
    if (state != MSU_BOOT_SDK_EMPTY || sdk_dynamic_ready) return -EBUSY;
    if (!layout) return -EINVAL;
#if MSU_INIT_BRIDGE_CFI_KCFI
    /* Read the compiler-owned ARM64 type word without newer cfi.h helpers. */
    if (MSU_SDK_CODE_ENTRY != sizeof(hash) ||
        copy_from_kernel_nofault(&hash, MSU_SDK_CODE_START, sizeof(hash)) ||
        !hash) return -EOPNOTSUPP;
#elif MSU_INIT_BRIDGE_CFI_NONE
    /* A naturally uninstrumented target has no copied CFI prefix. */
    if (MSU_SDK_CODE_ENTRY != 0) return -EOPNOTSUPP;
#else
    error = msu_legacy_module_ready();
    if (error) return error;
    if (MSU_SDK_CODE_ENTRY != 0 ||
        (uptr)msu_sdk_legacy_metadata - (uptr)MSU_SDK_CODE_START != MSU_BS_PAGE_BYTES)
        return -EPROTO;
#endif
    error = msu_boot_sdk_init(msu_init_bridge_checked_lookup, NULL, NULL);
    if (error) {
        pr_err("MapleSU boot_sdk init failed: %d\n", error);
        return error;
    }
    error = configure(layout);
    if (error) {
        pr_err("MapleSU boot_sdk configure failed: %d stage=%u\n", error, sdk_config_stage);
        return error;
    }
    error = bootstrap();
    if (error) pr_err("MapleSU boot_sdk bootstrap failed: %d\n", error);
    return error;
}

int msu_boot_sdk_native_abort(void)
{
    if (state == MSU_BOOT_SDK_READY) return -EBUSY;
    /* bootstrap owns rollback. Nonzero retained objects mean the module must
     * stay loaded; caller cannot free their callbacks after an init error. */
    return arena || native_host_started ? -EINPROGRESS : 0;
}
#endif
MSU_PH_NOCFI void msu_boot_sdk_cleanup(void)
{
    /* Retire the published su compatibility list before any probe is removed:
     * a later exec must never resolve to an image whose owner is being retired. */
#if MSU_SU_COMPAT
    msu_su_compat_retire();
    msu_su_hooks_ready = 0;
#endif
#if MSU_MODULE_UMOUNT
    /* Retire the module-mount list and the capability before the setresuid
     * probe goes away, then release the private root credential the worker
     * borrowed. A later setresuid must not reach a half-retired boundary. */
    msu_module_umount_retire();
    if (setresuid_probe_installed) {
#ifndef MAPLESU_L3_BOOT_SDK
        unregister_kprobe(setresuid_probe);
#endif
        setresuid_probe_installed = 0;
    }
    if (umount_root_cred && umount_put_cred) {
        ((void (*)(uptr))umount_put_cred)(umount_root_cred);
        umount_root_cred = 0;
    }
#endif
    /* The authenticated resident control pins the LKM before bootstrap. Only
     * an unused listener can reach module cleanup through native unload. */
#ifdef MAPLESU_L3_LEGACY_PROVIDER
    /* Retire the exit probe before the provider tables are zeroed: the policy
     * cleanup calls this function first and the provider cleanup second. */
    if (exit_probe_installed) {
        unregister_kprobe(exit_probe);
        exit_probe_installed = 0;
    }
#endif
#if MSU_SU_COMPAT || defined(MSU_BOOT_SDK_NATIVE)
    if (execveat_probe_installed) {
#ifndef MAPLESU_L3_BOOT_SDK
        unregister_kprobe(execveat_probe);
#endif
        execveat_probe_installed = 0;
    }
#endif
    if (probe_installed) {
#ifndef MAPLESU_L3_BOOT_SDK
        unregister_kprobe(probe);
#endif
        probe_installed = 0;
    }
}
