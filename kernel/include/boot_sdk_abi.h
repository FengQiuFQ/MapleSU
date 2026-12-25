/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef MAPLESU_BOOT_SDK_ABI_H
#define MAPLESU_BOOT_SDK_ABI_H

#define MSU_BOOT_SDK_VERSION 1u
#define MSU_BOOT_SDK_OP 4u
#define MSU_BOOT_SDK_TAG_LO 0x53444b31u
#define MSU_BOOT_SDK_TAG_HI 0x4d535532u
#define MSU_BOOT_SDK_CHANNEL 1u
#define MSU_BOOT_SDK_KERNEL_BASE 2u
#define MSU_BOOT_SDK_ENVIRONMENT 4u
#define MSU_BOOT_SDK_KEY_BYTES 48u
#define MSU_BOOT_SDK_PACKET_BYTES 85u
#define MSU_BOOT_SDK_MAX_STAGE (4u * 1024u * 1024u)

enum msu_boot_sdk_command { MSU_BOOT_SDK_QUERY, MSU_BOOT_SDK_BOOTSTRAP, MSU_BOOT_SDK_CONFIGURE,
    MSU_BOOT_SDK_SU_COMPAT, MSU_BOOT_SDK_MODULE_UMOUNT };
enum msu_boot_sdk_state { MSU_BOOT_SDK_EMPTY, MSU_BOOT_SDK_READY,
    MSU_BOOT_SDK_INITIALIZING, MSU_BOOT_SDK_FAILED };

/* Reply padding[3]: bounded, address-free CONFIGURE failure detail (v1). */
enum msu_boot_sdk_config_stage {
    MSU_BS_CONFIG_NONE, MSU_BS_CONFIG_LAYOUT, MSU_BS_CONFIG_ENVIRONMENT,
    MSU_BS_CONFIG_ALLOCATOR, MSU_BS_CONFIG_IMAGE_READ, MSU_BS_CONFIG_IMAGE_HEADER,
    MSU_BS_CONFIG_KALLSYMS, MSU_BS_CONFIG_CREDENTIAL, MSU_BS_CONFIG_ENV_SYMBOLS,
    MSU_BS_CONFIG_PROBE, MSU_BS_CONFIG_PROBE_ENTRY, MSU_BS_CONFIG_ALLOCATE,
    MSU_BS_CONFIG_CAPTURE, MSU_BS_CONFIG_ARGUMENTS
};

/* Root-only control reply. SDK requests retain the pinned 48+18+18 execve ABI. */
struct msu_boot_sdk_request {
    unsigned int version, command;
    int status;
    unsigned int state;
    unsigned long long kernel_base;
    unsigned int capabilities, reserved;
    char key[MSU_BOOT_SDK_KEY_BYTES + 1];
    unsigned char padding[7];
};

/* CONFIGURE appends this record to the unchanged v1 reply. It is resolved from
 * /sys/kernel/btf/vmlinux on every boot, before resident SDK allocation or
 * hooks. A temporary native allocator probe qualifies live call operands
 * without retaining an SDK arena. */
struct msu_boot_sdk_layout {
    unsigned int version, bytes, page_bytes;
    unsigned int task_bytes, cred_bytes, task_cred;
    unsigned int cred_suid, cred_securebits, cred_usage, cred_usage_size;
    unsigned int kprobe_bytes, kp_addr, kp_name, kp_pre, regs_pc;
    /* Allocator bits: noprof, native inner range, user sampler, segmented observer,
     * named init range. INNER | SEGMENTED selects the thirteen-argument callable. */
    unsigned int allocator_noprof, execmem_free, environment, seccomp;
};
struct msu_boot_sdk_configuration {
    struct msu_boot_sdk_request reply;
    struct msu_boot_sdk_layout layout;
};

/*
 * SU compatibility control (MSU_BOOT_SDK_SU_COMPAT), ABI v2.
 *
 * The hook route has no mount and no `su` file. Authorised application UIDs are
 * redirected inside the exec hook to the client image the Manager delivered into
 * that application's own library directory; every other process keeps the
 * original pathname and observes the plain ENOENT of a device without `su`.
 *
 * v1 -> v2 (this revision):
 *   * the delivered path is the application's real `nativeLibraryDir/su`; the
 *     v1 96-byte field could not hold `/data/app/~~<random>==/<pkg>-<hash>==/lib/
 *     arm64/su` (about 120 bytes on a modern Android install), so a v1 record
 *     could never describe a genuinely exec-able per-app path. The field is now
 *     256 bytes and the record version is 2: a kernel built for v1 refuses a v2
 *     record with -EINVAL and a Manager built for v2 refuses a v1 kernel the
 *     same way (fail closed in both directions, never a silently truncated path).
 *   * both exec entry points are covered: `__arm64_sys_execve` and the path-based
 *     `__arm64_sys_execveat` (dirfd == AT_FDCWD, flags == 0). Android releases
 *     have used both spellings for `ProcessBuilder`/`exec`; KSU's own sucompat
 *     hooks both. A record whose uid matches therefore redirects either spelling
 *     to the same delivered client.
 *
 * The Manager replaces the whole list with RESET, one or more ADD batches, then
 * COMMIT. The kernel only publishes a complete list, so a failed batch leaves
 * the previously published list in force (fail closed).
 */
#define MSU_BOOT_SDK_SU_VERSION 2u
#define MSU_BOOT_SDK_SU_ACTION_RESET 1u
#define MSU_BOOT_SDK_SU_ACTION_ADD 2u
#define MSU_BOOT_SDK_SU_ACTION_COMMIT 3u
#define MSU_BOOT_SDK_SU_MAX_ENTRIES 32u
#define MSU_BOOT_SDK_SU_MAX_BATCH 8u
#define MSU_BOOT_SDK_SU_PATH_BYTES 256u
/* Reply capabilities: the running module can honour MSU_BOOT_SDK_SU_COMPAT. */
#define MSU_BOOT_SDK_CAP_SU_COMPAT 8u

struct msu_boot_sdk_su_entry {
    unsigned int uid;
    unsigned int length;
    char path[MSU_BOOT_SDK_SU_PATH_BYTES];
};
struct msu_boot_sdk_su_compat {
    unsigned int version, action, count, reserved;
    struct msu_boot_sdk_su_entry entries[MSU_BOOT_SDK_SU_MAX_BATCH];
};

/*
 * Per-application module-mount hiding (MSU_BOOT_SDK_MODULE_UMOUNT), ABI v1.
 *
 * The KernelSU/FinaSU provenance: module file projections are built in the
 * initial mount namespace (PID 1), and every application process unshares its
 * own copy of that namespace during zygote specialization *before* the final
 * `setresuid`. The boot SDK holds the bounded list of mount points the module
 * projection created; after a successful `__arm64_sys_setresuid` in a process
 * whose mount namespace is NOT the initial one, the resident hook unmounts
 * exactly those entries from the process's private copy, with MNT_DETACH, under
 * a kernel root credential. The initial namespace (root, Manager, system
 * servers, module consumers) is never touched, so the modules keep working.
 *
 * The write side is the same replace-only publication as SU compat: RESET, one
 * or more ADD batches, COMMIT. The kernel publishes a complete list on COMMIT
 * only; an interrupted publication leaves the previous complete list in force
 * (fail closed: the previous module set stays hidden). The list is bounded
 * ([MSU_BOOT_SDK_UMOUNT_MAX_ENTRIES] x 256-byte paths, 8 per request), and the
 * hook accepts no list at all unless the setresuid probe and every kernel
 * symbol it needs are resident ([MSU_BOOT_SDK_CAP_UMOUNT]).
 */
#define MSU_BOOT_SDK_UMOUNT_VERSION 1u
#define MSU_BOOT_SDK_UMOUNT_ACTION_RESET 1u
#define MSU_BOOT_SDK_UMOUNT_ACTION_ADD 2u
#define MSU_BOOT_SDK_UMOUNT_ACTION_COMMIT 3u
#define MSU_BOOT_SDK_UMOUNT_MAX_ENTRIES 64u
#define MSU_BOOT_SDK_UMOUNT_MAX_BATCH 8u
#define MSU_BOOT_SDK_UMOUNT_PATH_BYTES 256u

struct msu_boot_sdk_umount_entry {
    unsigned int length;
    char path[MSU_BOOT_SDK_UMOUNT_PATH_BYTES];
};
struct msu_boot_sdk_module_umount {
    unsigned int version, action, count, reserved;
    struct msu_boot_sdk_umount_entry entries[MSU_BOOT_SDK_UMOUNT_MAX_BATCH];
};

/* Reply capabilities: the running module can hide the module projection from
 * application mount namespaces (the setresuid hook is resident). */
#define MSU_BOOT_SDK_CAP_MODULE_UMOUNT 16u

#define MSU_BOOT_SDK_ALLOCATOR_NOPROF 1u
#define MSU_BOOT_SDK_ALLOCATOR_INNER 2u
#define MSU_BOOT_SDK_ALLOCATOR_USER_SAMPLE 4u
#define MSU_BOOT_SDK_ALLOCATOR_SEGMENTED 8u
#define MSU_BOOT_SDK_ALLOCATOR_INIT_RANGE 16u
/* Reply padding[6]: observer support and, independently, the INNER|SEGMENTED callable. */
#define MSU_BOOT_SDK_SEGMENTED_OBSERVER 1u
#define MSU_BOOT_SDK_SEGMENTED_CALLABLE 2u
#define MSU_BOOT_SDK_PROBE_BYTES 512u
static inline int msu_boot_sdk_extent(unsigned int at, unsigned int size, unsigned int limit)
{
    return at <= limit && size <= limit - at;
}
static inline int msu_boot_sdk_layout_valid(const struct msu_boot_sdk_layout *p, unsigned int page)
{
    return p && p->version == 1 && p->bytes == sizeof(*p) && p->page_bytes == page &&
        (page == 4096 || page == 16384 || page == 65536) &&
        p->task_bytes && p->task_bytes <= (1u << 20) && p->cred_bytes && p->cred_bytes <= (1u << 16) &&
        !(p->task_cred & 7) && msu_boot_sdk_extent(p->task_cred, 8, p->task_bytes) &&
        !(p->cred_suid & 3) && p->cred_securebits == p->cred_suid + 24 &&
        msu_boot_sdk_extent(p->cred_suid, 28, p->cred_bytes) &&
        (p->cred_usage_size == 4 || p->cred_usage_size == 8) &&
        !(p->cred_usage % p->cred_usage_size) &&
        msu_boot_sdk_extent(p->cred_usage, p->cred_usage_size, p->cred_bytes) &&
        (p->cred_usage + p->cred_usage_size <= p->cred_suid || p->cred_usage >= p->cred_suid + 28) &&
        p->kprobe_bytes && p->kprobe_bytes <= MSU_BOOT_SDK_PROBE_BYTES &&
        !(p->kp_addr & 7) && !(p->kp_name & 7) && !(p->kp_pre & 7) &&
        p->kp_addr != p->kp_name && p->kp_addr != p->kp_pre && p->kp_name != p->kp_pre &&
        msu_boot_sdk_extent(p->kp_addr, 8, p->kprobe_bytes) &&
        msu_boot_sdk_extent(p->kp_name, 8, p->kprobe_bytes) &&
        msu_boot_sdk_extent(p->kp_pre, 8, p->kprobe_bytes) &&
        p->regs_pc >= 31 * 8 && p->regs_pc < 512 && !(p->regs_pc & 7) &&
        p->allocator_noprof <= (MSU_BOOT_SDK_ALLOCATOR_NOPROF | MSU_BOOT_SDK_ALLOCATOR_INNER | MSU_BOOT_SDK_ALLOCATOR_USER_SAMPLE | MSU_BOOT_SDK_ALLOCATOR_SEGMENTED | MSU_BOOT_SDK_ALLOCATOR_INIT_RANGE) &&
        (!(p->allocator_noprof & MSU_BOOT_SDK_ALLOCATOR_INIT_RANGE) ||
            (p->allocator_noprof & (MSU_BOOT_SDK_ALLOCATOR_NOPROF | MSU_BOOT_SDK_ALLOCATOR_INNER | MSU_BOOT_SDK_ALLOCATOR_SEGMENTED)) ==
                (MSU_BOOT_SDK_ALLOCATOR_INNER | MSU_BOOT_SDK_ALLOCATOR_SEGMENTED)) &&
        p->execmem_free <= 1 && p->environment <= 1 &&
        msu_boot_sdk_extent(p->seccomp, 4, p->task_bytes) &&
        (!p->environment || (p->seccomp && p->seccomp <= 32767));
}

#endif
