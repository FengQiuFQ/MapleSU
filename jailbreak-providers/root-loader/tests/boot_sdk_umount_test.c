/*
 * Host fixture for the per-application module-mount hide block
 * (MSU_MODULE_UMOUNT_BLOCK in module/maplesu_boot_sdk.c).
 *
 * The production block is extracted verbatim and included below. This file
 * supplies only the kernel boundary the block calls through its ops table and
 * the nofault readers: fake kernel memory, a fake task/cred/nsproxy triple and
 * instrumented kern_path/path_umount/path_put/cred-borrow functions. Every
 * decision, validator, bank, bound and the re-entrancy guard are production
 * code.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "boot_sdk_abi.h"

typedef unsigned int u32;
typedef unsigned long long uptr;

#define MSU_PH_NOCFI
#define MSU_MODULE_UMOUNT_WORK 1
/* The fixture's fake kernel memory is ordinary host memory, so the block's
 * kernel-address sanity floor is lowered for this host build only (the L3
 * artifact keeps the real 0xffff... floor). */
#define MSU_UMOUNT_KERNEL_VA_MIN 0x1000ull
/* Fake struct offsets: task->cred, cred->uid, task->nsproxy, nsproxy->mnt_ns. */
#define MSU_BS_TASK_CRED 0u
#define MSU_BS_CRED_UID 0u
#define MSU_BS_TASK_NSPROXY 8u
#define MSU_BS_NSPROXY_COUNT 0u
#define MSU_BS_NSPROXY_MNT_NS 8u

static unsigned char fake_memory[4096] __attribute__((aligned(64)));
#define FAKE_TASK ((uptr)(fake_memory + 0))
#define FAKE_CRED ((uptr)(fake_memory + 256))
#define FAKE_NSPROXY ((uptr)(fake_memory + 512))
#define FAKE_INIT_NSPROXY ((uptr)(fake_memory + 768))
#define FAKE_INIT_MNT_NS ((uptr)0x7000)
#define FAKE_PRIVATE_MNT_NS ((uptr)0x8000)
#define FAKE_ROOT_CRED ((uptr)0x9000)

static uptr sdk_current_task(void);
static long fake_read_kernel(void *destination, const void *source,
    unsigned long bytes);
static long (*read_kernel)(void *, const void *, unsigned long) = fake_read_kernel;
static uptr fake_current_task = FAKE_TASK;

static uptr sdk_current_task(void)
{
    return fake_current_task;
}

static long fake_read_kernel(void *destination, const void *source,
    unsigned long bytes)
{
    uptr begin = (uptr)fake_memory;
    uptr at = (uptr)source;
    if (at < begin || at - begin > sizeof(fake_memory) ||
        bytes > sizeof(fake_memory) - (at - begin))
        return -1;
    memcpy(destination, source, bytes);
    return 0;
}

static void zero(void *at, unsigned long bytes)
{
    memset(at, 0, bytes);
}

/* The production block. It defines the module-mount state machine, the
 * validators and the worker; everything below wires the fake kernel boundary. */
#include "umount_block.inc"

/* The production worker is static inside the block; this wrapper is the only
 * additional interface the fixture uses (for the recursion test). */
static void worker_entry(u32 old_uid)
{
    msu_module_umount_after_setresuid(old_uid);
}

/* --- instrumented kernel boundary --------------------------------------- */
static int kern_path_calls, path_umount_calls, path_put_calls, take_calls,
    restore_calls, fail_path_index = -1, reenter_on_umount;
static int umount_flags_seen;
static char captured_paths[MSU_BOOT_SDK_UMOUNT_MAX_ENTRIES][256];
static uptr last_saved_creds;

static int fake_kern_path(const char *name, unsigned int flags,
    struct msu_umount_path *path)
{
    (void)flags;
    if (kern_path_calls < (int)MSU_BOOT_SDK_UMOUNT_MAX_ENTRIES)
        snprintf(captured_paths[kern_path_calls], sizeof(captured_paths[0]), "%s",
            name ? name : "");
    if (kern_path_calls == fail_path_index) {
        kern_path_calls++;
        return -2;
    }
    kern_path_calls++;
    path->mnt = 0x1111;
    path->dentry = 0x2222;
    return 0;
}

static int fake_path_umount(struct msu_umount_path *path, int flags)
{
    (void)path;
    path_umount_calls++;
    umount_flags_seen = flags;
    if (reenter_on_umount) {
        reenter_on_umount = 0;
        /* A recursive worker entry must be refused by the busy guard. */
        worker_entry(0u);
    }
    return 0;
}

static void fake_path_put(struct msu_umount_path *path)
{
    (void)path;
    path_put_calls++;
}

static uptr fake_take_root_creds(uptr root_cred)
{
    take_calls++;
    if (root_cred != FAKE_ROOT_CRED) return 0;
    last_saved_creds = 0x5555;
    return last_saved_creds;
}

static void fake_restore_creds(uptr saved)
{
    if (saved == last_saved_creds) restore_calls++;
}

/* --- helpers ------------------------------------------------------------ */
static int checks, failures;

static void check(int condition, const char *name)
{
    checks++;
    if (!condition) {
        failures++;
        fprintf(stderr, "FAIL %s\n", name);
    }
}

static void reset_state(void)
{
    memset(fake_memory, 0, sizeof(fake_memory));
    kern_path_calls = path_umount_calls = path_put_calls = take_calls =
        restore_calls = 0;
    fail_path_index = -1;
    reenter_on_umount = 0;
    umount_flags_seen = 0;
    last_saved_creds = 0;
    *(uptr *)(FAKE_TASK + MSU_BS_TASK_CRED) = FAKE_CRED;
    *(uptr *)(FAKE_TASK + MSU_BS_TASK_NSPROXY) = FAKE_NSPROXY;
    *(u32 *)FAKE_CRED = 10000u;
    *(u32 *)(FAKE_NSPROXY + MSU_BS_NSPROXY_COUNT) = 1u;
    *(uptr *)(FAKE_NSPROXY + MSU_BS_NSPROXY_MNT_NS) = FAKE_PRIVATE_MNT_NS;
    *(uptr *)(FAKE_INIT_NSPROXY + MSU_BS_NSPROXY_MNT_NS) = FAKE_INIT_MNT_NS;
}

static void install_boundary(void)
{
    msu_module_umount_configure(fake_kern_path, fake_path_umount, fake_path_put,
        fake_take_root_creds, fake_restore_creds, FAKE_ROOT_CRED,
        FAKE_INIT_MNT_NS);
}

static struct msu_boot_sdk_umount_entry entry_for(const char *path)
{
    struct msu_boot_sdk_umount_entry entry;
    memset(&entry, 0, sizeof(entry));
    entry.length = (unsigned int)strlen(path);
    memcpy(entry.path, path, entry.length);
    return entry;
}

static int publish(const char *const *paths, unsigned int count, int action)
{
    struct msu_boot_sdk_module_umount request;
    unsigned int i;
    memset(&request, 0, sizeof(request));
    request.version = MSU_BOOT_SDK_UMOUNT_VERSION;
    request.action = (unsigned int)action;
    request.count = count;
    for (i = 0; i < count; ++i) request.entries[i] = entry_for(paths[i]);
    return msu_module_umount_control(&request);
}

static int publish_list(const char *const *paths, unsigned int count)
{
    int error;
    if (publish(NULL, 0, MSU_BOOT_SDK_UMOUNT_ACTION_RESET)) return -1;
    if (count && (error = publish(paths, count, MSU_BOOT_SDK_UMOUNT_ACTION_ADD)))
        return error;
    return publish(NULL, 0, MSU_BOOT_SDK_UMOUNT_ACTION_COMMIT);
}

static void set_uid(u32 uid) { *(u32 *)FAKE_CRED = uid; }
static void set_mnt_ns(uptr ns) { *(uptr *)(FAKE_NSPROXY + MSU_BS_NSPROXY_MNT_NS) = ns; }
static void set_nsproxy_refs(u32 refs) { *(u32 *)(FAKE_NSPROXY + MSU_BS_NSPROXY_COUNT) = refs; }

int main(void)
{
    /* 1. Nothing is usable before the boundary is configured. */
    reset_state();
    check(msu_module_umount_capability() == 0, "capability-off-before-configure");
    check(publish_list((const char *const[]){ "/system/etc" }, 1) != 0,
        "control-refused-before-configure");
    worker_entry(0u);
    check(kern_path_calls == 0, "worker-noop-before-configure");

    /* 2. An incomplete boundary (no root cred) stays unavailable. */
    reset_state();
    msu_module_umount_configure(fake_kern_path, fake_path_umount, fake_path_put,
        fake_take_root_creds, fake_restore_creds, 0, FAKE_INIT_MNT_NS);
    check(msu_module_umount_capability() == 0, "capability-off-without-cred");
    msu_module_umount_configure(fake_kern_path, fake_path_umount, fake_path_put,
        fake_take_root_creds, fake_restore_creds, FAKE_ROOT_CRED, 0);
    check(msu_module_umount_capability() == 0, "capability-off-without-init-mntns");

    /* 3. A complete publication runs for a private application namespace. */
    reset_state();
    install_boundary();
    check(msu_module_umount_capability() == 1, "capability-on");
    check(publish_list((const char *const[]){ "/system/etc", "/vendor" }, 2) == 0,
        "publish-two-entries");
    worker_entry(0u);
    check(kern_path_calls == 2, "worker-walks-each-entry");
    check(path_umount_calls == 2, "worker-unmounts-each-entry");
    check(path_put_calls == 2, "worker-releases-each-path");
    check(take_calls == 1 && restore_calls == 1, "worker-borrows-and-restores-root-creds");
    check(umount_flags_seen == MSU_UMOUNT_MNT_DETACH, "worker-uses-mnt-detach");
    check(strcmp(captured_paths[0], "/system/etc") == 0 &&
        strcmp(captured_paths[1], "/vendor") == 0, "worker-uses-published-order");

    /* 4. The initial mount namespace is never touched. */
    reset_state();
    install_boundary();
    publish_list((const char *const[]){ "/system/etc" }, 1);
    set_mnt_ns(FAKE_INIT_MNT_NS);
    worker_entry(0u);
    check(kern_path_calls == 0 && path_umount_calls == 0,
        "worker-skips-initial-namespace");

    /* 4b. A namespace that is not initial but is shared (forked before
     * unshare; zygote's nsproxy refcount > 1) must never be modified. */
    reset_state();
    install_boundary();
    publish_list((const char *const[]){ "/system/etc" }, 1);
    set_nsproxy_refs(2u);
    worker_entry(0u);
    check(kern_path_calls == 0 && path_umount_calls == 0,
        "worker-skips-shared-nsproxy");
    set_nsproxy_refs(1u);
    worker_entry(0u);
    check(kern_path_calls == 1, "worker-resumes-when-exclusive");

    /* 4c. Only a zygote-root or app/isolated parent transition may act;
     * a system/service uid changing to an app uid is not a specialization. */
    reset_state();
    install_boundary();
    publish_list((const char *const[]){ "/system/etc" }, 1);
    worker_entry(1000u);
    worker_entry(2000u);
    check(kern_path_calls == 0, "worker-skips-system-parent-uid");
    worker_entry(10000u);
    check(kern_path_calls == 1, "worker-accepts-app-parent-uid");

    /* 5. Non-application uids are never touched. */
    reset_state();
    install_boundary();
    publish_list((const char *const[]){ "/system/etc" }, 1);
    set_uid(0);
    worker_entry(0u);
    set_uid(1000);
    worker_entry(0u);
    set_uid(20000);
    worker_entry(0u);
    check(kern_path_calls == 0, "worker-skips-non-app-uids");

    /* 6. Isolated and webview_zygote uids are covered (KernelSU parity). */
    set_uid(99000);
    worker_entry(0u);
    check(kern_path_calls == 1, "worker-covers-isolated-uid");
    set_uid(99999);
    worker_entry(0u);
    check(kern_path_calls == 2, "worker-covers-isolated-uid-high");
    set_uid(1053);
    worker_entry(0u);
    check(kern_path_calls == 3, "worker-covers-webview-zygote");

    /* 7. No published list (or an empty one) is a no-op. */
    reset_state();
    install_boundary();
    check(publish_list(NULL, 0) == 0, "publish-empty-list");
    worker_entry(0u);
    check(kern_path_calls == 0, "worker-skips-empty-publication");

    /* 8. Validators refuse what the kernel must not store. */
    reset_state();
    install_boundary();
    check(publish(NULL, 0, MSU_BOOT_SDK_UMOUNT_ACTION_RESET) == 0, "reset-ok");
    check(publish((const char *const[]){ "" }, 1, MSU_BOOT_SDK_UMOUNT_ACTION_ADD) == -22,
        "reject-empty-path");
    check(publish((const char *const[]){ "system/etc" }, 1, MSU_BOOT_SDK_UMOUNT_ACTION_ADD) == -22,
        "reject-relative-path");
    check(publish((const char *const[]){ "/system/../etc" }, 1, MSU_BOOT_SDK_UMOUNT_ACTION_ADD) == -22,
        "reject-parent-component");
    check(publish((const char *const[]){ "/system//etc" }, 1, MSU_BOOT_SDK_UMOUNT_ACTION_ADD) == -22,
        "reject-empty-component");
    check(publish((const char *const[]){ "/system/." }, 1, MSU_BOOT_SDK_UMOUNT_ACTION_ADD) == -22,
        "reject-dot-component");
    check(publish((const char *const[]){ "/abcd" }, 1, MSU_BOOT_SDK_UMOUNT_ACTION_ADD) == 0,
        "accept-short-absolute-path");
    check(publish(NULL, 0, MSU_BOOT_SDK_UMOUNT_ACTION_ADD) == -22,
        "reject-add-without-entry");
    check(publish(NULL, 0, MSU_BOOT_SDK_UMOUNT_ACTION_COMMIT) == 0, "commit-after-add");
    check(publish(NULL, 0, 99) == -22, "reject-unknown-action");

    /* 9. Duplicates collapse; overflow is a real out-of-memory answer. */
    reset_state();
    install_boundary();
    {
        const char *dupes[] = { "/system/etc", "/system/etc", "/vendor" };
        check(publish(dupes, 3, MSU_BOOT_SDK_UMOUNT_ACTION_RESET) == -22,
            "reset-refuses-entries");
        check(publish(NULL, 0, MSU_BOOT_SDK_UMOUNT_ACTION_RESET) == 0, "reset-ok-2");
        check(publish(dupes, 3, MSU_BOOT_SDK_UMOUNT_ACTION_ADD) == 0, "add-dupes-ok");
        check(publish(NULL, 0, MSU_BOOT_SDK_UMOUNT_ACTION_COMMIT) == 0, "commit-dupes");
        worker_entry(0u);
        check(kern_path_calls == 2, "duplicates-collapse");
    }
    reset_state();
    install_boundary();
    {
        const char *batch[MSU_BOOT_SDK_UMOUNT_MAX_BATCH];
        char storage[MSU_BOOT_SDK_UMOUNT_MAX_BATCH][32];
        unsigned int index, added = 0;
        int last = 0;
        for (index = 0; index < (unsigned int)(MSU_BOOT_SDK_UMOUNT_MAX_ENTRIES / MSU_BOOT_SDK_UMOUNT_MAX_BATCH);
             ++index) {
            unsigned int n;
            for (n = 0; n < MSU_BOOT_SDK_UMOUNT_MAX_BATCH; ++n) {
                snprintf(storage[n], sizeof(storage[n]), "/system/p%02u",
                    added + n);
                batch[n] = storage[n];
            }
            last = publish(batch, MSU_BOOT_SDK_UMOUNT_MAX_BATCH,
                MSU_BOOT_SDK_UMOUNT_ACTION_ADD);
            if (last != 0) break;
            added += MSU_BOOT_SDK_UMOUNT_MAX_BATCH;
        }
        check(added == MSU_BOOT_SDK_UMOUNT_MAX_ENTRIES, "full-bank-accepted");
        snprintf(storage[0], sizeof(storage[0]), "/system/overflow");
        check(publish((const char *const[]){ storage[0] }, 1, MSU_BOOT_SDK_UMOUNT_ACTION_ADD) == -12,
            "overflow-answers-enomem");
    }

    /* 10. An interrupted publication leaves the previous list in force. */
    reset_state();
    install_boundary();
    check(publish_list((const char *const[]){ "/system/old" }, 1) == 0, "publish-old");
    check(publish(NULL, 0, MSU_BOOT_SDK_UMOUNT_ACTION_RESET) == 0, "interrupted-reset");
    check(publish((const char *const[]){ "/system/new" }, 1, MSU_BOOT_SDK_UMOUNT_ACTION_ADD) == 0,
        "interrupted-add");
    /* No COMMIT: the published list is still the old one. */
    worker_entry(0u);
    check(kern_path_calls == 1 && strcmp(captured_paths[0], "/system/old") == 0,
        "interrupted-publication-keeps-old-list");

    /* 11. A path that does not resolve is skipped, and never released. */
    reset_state();
    install_boundary();
    publish_list((const char *const[]){ "/system/a", "/system/b", "/system/c" }, 3);
    fail_path_index = 1;
    worker_entry(0u);
    check(path_umount_calls == 2 && path_put_calls == 2, "failed-walk-skips-only-that-entry");

    /* 12. Recursive worker entry is refused by the busy guard. */
    reset_state();
    install_boundary();
    publish_list((const char *const[]){ "/system/a", "/system/b" }, 2);
    reenter_on_umount = 1;
    worker_entry(0u);
    check(kern_path_calls == 2, "busy-guard-refuses-recursion");

    /* 13. Retiring removes the capability and the list. */
    reset_state();
    install_boundary();
    publish_list((const char *const[]){ "/system/etc" }, 1);
    msu_module_umount_retire();
    check(msu_module_umount_capability() == 0, "retire-drops-capability");
    worker_entry(0u);
    check(kern_path_calls == 0, "retire-stops-worker");
    check(publish_list((const char *const[]){ "/system/etc" }, 1) != 0,
        "retire-refuses-control");

    printf("{\"checks\": %d, \"failures\": %d}\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
