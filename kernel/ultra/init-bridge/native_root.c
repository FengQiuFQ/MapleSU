// SPDX-License-Identifier: GPL-3.0-only
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/irqflags.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/workqueue.h>
#include <asm/ptrace.h>
#include "manager_dynamic_layout.h"
#include "manager_credential_profile.h"
#include "manager_management.h"
#include "su_install_registry.h"
#include "native_lookup.h"

/* Also declared by the optional ROOT_ENV backend; this TU is staged even when
 * that backend is absent. Keep its producer independent of those headers. */
#if !defined(MSU_INIT_BRIDGE_HOST_IMPORTS)
static typeof(&disable_kprobe) msu_root_disable_kprobe_fn;
static typeof(&enable_kprobe) msu_root_enable_kprobe_fn;
static bool msu_root_kprobe_toggle_checked;
static noinline int msu_root_kprobe_toggle_proto(struct kprobe *kp)
{
    (void)kp;
    return -EOPNOTSUPP;
}
_Static_assert(__builtin_types_compatible_p(typeof(&msu_root_kprobe_toggle_proto),
    typeof(&disable_kprobe)), "target disable_kprobe prototype");
_Static_assert(__builtin_types_compatible_p(typeof(&msu_root_kprobe_toggle_proto),
    typeof(&enable_kprobe)), "target enable_kprobe prototype");
#endif
int msu_native_root_avc_subscribe(const void *owner,
    const unsigned char generation[16], bool (*eligible)(const void *), u64 *lease);
int msu_native_root_avc_unsubscribe(const void *owner,
    const unsigned char generation[16], u64 lease);
bool msu_native_root_avc_subject_current(void);
int msu_native_root_avc_read_word(u64 address, u32 *word);
void msu_native_root_avc_suspend_for_inline(void);
void msu_native_root_avc_confirm_inline(bool published);
void msu_native_root_avc_release_inline(void);
void msu_native_root_avc_sync(void);
void msu_native_root_avc_schedule_sync(void);
void msu_native_root_io_begin(void);
void msu_native_root_io_end(void);

/* Same private group_info identity as the L3 carrier. The boot-pinned bridge
 * holds one reference; an unpublished authenticated ROOT or installation guard
 * cred receives another through set_groups. fork/exec preserve it; setgroups
 * replaces it. The internal guard copy is never committed to a task. */
static struct group_info *msu_root_groups;
static struct group_info *msu_su_root_groups;
static DEFINE_MUTEX(msu_root_lock);
static struct {
    struct kprobe kp;
    unsigned long oem_pad[16];
} msu_root_avc_probe_holder;
#define msu_root_avc_probe (msu_root_avc_probe_holder.kp)
static unsigned long msu_root_avc_canon_entry;
static u32 msu_root_avc_saved_words[5];
static bool msu_root_avc_probe_registered;
static bool msu_root_avc_probe_disabled;
static bool msu_root_avc_inline_active;
static bool msu_root_avc_rkp_settled;
static atomic_t msu_root_io_active = ATOMIC_INIT(0);

static struct msu_root_avc_subscription {
    const void *owner;
    unsigned char generation[16];
    bool (*eligible)(const void *);
    u64 lease;
} msu_root_avc_subscription;
static struct msu_root_avc_subscription __rcu *msu_root_avc_live;

static int msu_group_refcount(const struct group_info *groups)
{
    if (!groups) return 0;
    return (int)_Generic(&groups->usage,
        const refcount_t *: refcount_read,
        refcount_t *: refcount_read,
        const atomic_t *: atomic_read,
        atomic_t *: atomic_read)(&groups->usage);
}

bool msu_native_root_subject_current(void)
{
    const struct cred *cred;
    struct group_info *groups, *su_groups, *subject_groups;

    if (!msu_runtime_layout_ready()) return false;
    cred = msu_dynamic_current_cred();
    if (!cred || cred != msu_dynamic_current_real_cred() ||
        MSU_DYN_FIELD(cred, cred, user_ns) != &init_user_ns ||
        !uid_eq(MSU_DYN_FIELD(cred, cred, uid), GLOBAL_ROOT_UID) ||
        !uid_eq(MSU_DYN_FIELD(cred, cred, euid), GLOBAL_ROOT_UID)) return false;
    groups = smp_load_acquire(&msu_root_groups);
    su_groups = smp_load_acquire(&msu_su_root_groups);
    subject_groups = MSU_DYN_FIELD(cred, cred, group_info);
    return (groups && subject_groups == groups) ||
        (su_groups && subject_groups == su_groups);
}

/* Used by the inline avc_denied B-jump gate; allows override_creds(io_cred)
 * where current->cred != current->real_cred, matching msu_root_avc_pre. */
bool msu_native_root_avc_subject_current(void)
{
    const struct cred *cred;
    struct group_info *groups, *su_groups, *subject_groups;

    if (!msu_runtime_layout_ready()) return false;
    cred = msu_dynamic_current_cred();
    if (!cred ||
        MSU_DYN_FIELD(cred, cred, user_ns) != &init_user_ns ||
        !uid_eq(MSU_DYN_FIELD(cred, cred, uid), GLOBAL_ROOT_UID) ||
        !uid_eq(MSU_DYN_FIELD(cred, cred, euid), GLOBAL_ROOT_UID)) return false;
    groups = smp_load_acquire(&msu_root_groups);
    su_groups = smp_load_acquire(&msu_su_root_groups);
    subject_groups = MSU_DYN_FIELD(cred, cred, group_info);
    return (groups && subject_groups == groups) ||
        (su_groups && subject_groups == su_groups);
}

static int msu_root_avc_pre(struct kprobe *probe, struct pt_regs *regs)
{
    const struct cred *cred;
    struct group_info *groups = smp_load_acquire(&msu_root_groups);
    struct group_info *su_groups = smp_load_acquire(&msu_su_root_groups);
    struct msu_root_avc_subscription *subscription;
    int handled = 0;

    (void)probe;
    if (!regs) return 0;
    if (groups || su_groups) {
        cred = msu_dynamic_current_cred();
        if (cred &&
            MSU_DYN_FIELD(cred, cred, user_ns) == &init_user_ns &&
            uid_eq(MSU_DYN_FIELD(cred, cred, uid), GLOBAL_ROOT_UID) &&
            uid_eq(MSU_DYN_FIELD(cred, cred, euid), GLOBAL_ROOT_UID) &&
            (MSU_DYN_FIELD(cred, cred, group_info) == groups ||
             MSU_DYN_FIELD(cred, cred, group_info) == su_groups)) {
            regs->regs[0] = 0;
            regs->pstate &= ~0x00000c00ULL;
            regs->pc = regs->regs[30];
            return 1;
        }
    }
    rcu_read_lock();
    subscription = rcu_dereference(msu_root_avc_live);
    if (subscription && subscription->eligible(subscription->owner)) {
        regs->regs[0] = 0;
        regs->pstate &= ~0x00000c00ULL;
        regs->pc = regs->regs[30];
        handled = 1;
    }
    rcu_read_unlock();
    return handled;
}

static int msu_root_register_avc_probe_locked(void)
{
    unsigned long entry, canon_entry, probe_addr;
    u32 first;
    unsigned int i;
    int error;

    if (msu_root_avc_inline_active || msu_root_avc_probe_registered)
        return 0;
    entry = msu_init_bridge_lookup("avc_denied");
    if (!entry) return -ENOENT;
    canon_entry = (unsigned long)msu_untag_kernel_va((u64)entry);
    for (i = 0; i < ARRAY_SIZE(msu_root_avc_saved_words); ++i) {
        if (copy_from_kernel_nofault(&msu_root_avc_saved_words[i],
                (const void *)(canon_entry + i * sizeof(u32)), sizeof(u32)))
            return -EFAULT;
    }
    memset(&msu_root_avc_probe_holder, 0, sizeof(msu_root_avc_probe_holder));
    msu_root_avc_probe.symbol_name = "avc_denied";
    msu_root_avc_probe.pre_handler = msu_root_avc_pre;
    error = register_kprobe(&msu_root_avc_probe);
    if (error == -ENOENT || error == -EINVAL) {
        /* ThinLTO kernels may rename avc_denied to avc_denied.llvm.<hash>. */
        memset(&msu_root_avc_probe_holder, 0, sizeof(msu_root_avc_probe_holder));
        msu_root_avc_probe.addr = (kprobe_opcode_t *)entry;
        msu_root_avc_probe.pre_handler = msu_root_avc_pre;
        error = register_kprobe(&msu_root_avc_probe);
    }
    if (error) return error;
    /* Return before the entry instruction executes. ARM64 may skip BTI landing
     * pads and ftrace NOP slots, as long as no PAC or stack-changing opcode
     * precedes the probe address. */
    probe_addr = (unsigned long)msu_untag_kernel_va((u64)(unsigned long)msu_root_avc_probe.addr);
    if (probe_addr != canon_entry) {
        unsigned long cur = canon_entry;
        if (probe_addr < canon_entry || ((probe_addr - canon_entry) & 3UL) ||
            (probe_addr - canon_entry) > 16UL) {
            unregister_kprobe(&msu_root_avc_probe);
            return -EOPNOTSUPP;
        }
        for (; cur < probe_addr; cur += sizeof(first)) {
            first = msu_root_avc_saved_words[(cur - canon_entry) / sizeof(u32)];
            if (first != 0xd503201fU && (first & 0xffffff3fU) != 0xd503241fU) {
                unregister_kprobe(&msu_root_avc_probe);
                return -EOPNOTSUPP;
            }
        }
    }
    msu_root_avc_canon_entry = canon_entry;
    msu_root_avc_probe_registered = true;
    msu_root_avc_probe_disabled = false;
    return 0;
}

static bool msu_root_avc_needed_locked(void)
{
    if (!msu_root_avc_rkp_settled)
        return true;
    if (atomic_read(&msu_root_io_active) > 0 ||
        msu_management_has_live_sessions() ||
        msu_su_any_uid_granted())
        return true;
    if (msu_group_refcount(msu_root_groups) > 1 ||
        msu_group_refcount(msu_su_root_groups) > 1)
        return true;
    return false;
}

static void msu_root_avc_sync_locked(bool force_active)
{
    bool needed;
#if defined(MSU_INIT_BRIDGE_HOST_IMPORTS)
    typeof(&disable_kprobe) do_disable = msu_native_disable_kprobe;
    typeof(&enable_kprobe) do_enable = msu_native_enable_kprobe;
#else
    typeof(&disable_kprobe) do_disable;
    typeof(&enable_kprobe) do_enable;
#endif

    if (msu_root_avc_inline_active || !msu_root_avc_probe_registered)
        return;
#if !defined(MSU_INIT_BRIDGE_HOST_IMPORTS)
    do_disable = msu_root_disable_kprobe_fn;
    do_enable = msu_root_enable_kprobe_fn;
    if (!msu_root_kprobe_toggle_checked) {
        unsigned long addr = 0;
        int err_disable = msu_init_bridge_resolve_cfi("disable_kprobe",
                (const void *)msu_root_kprobe_toggle_proto, &addr);
        int err_enable;
        if (!err_disable && addr)
            do_disable = (typeof(do_disable))addr;
        addr = 0;
        err_enable = msu_init_bridge_resolve_cfi("enable_kprobe",
                (const void *)msu_root_kprobe_toggle_proto, &addr);
        if (!err_enable && addr)
            do_enable = (typeof(do_enable))addr;
        if (err_disable != -EAGAIN && err_enable != -EAGAIN) {
            msu_root_disable_kprobe_fn = do_disable;
            msu_root_enable_kprobe_fn = do_enable;
            msu_root_kprobe_toggle_checked = true;
        }
    }
#endif
    if (!do_disable || !do_enable)
        return;
    needed = force_active || msu_root_avc_needed_locked();
    if (needed && msu_root_avc_probe_disabled) {
        if (!do_enable(&msu_root_avc_probe))
            msu_root_avc_probe_disabled = false;
    } else if (!needed && !msu_root_avc_probe_disabled) {
        if (!do_disable(&msu_root_avc_probe))
            msu_root_avc_probe_disabled = true;
    }
}

static void msu_root_avc_sync_work_fn(struct work_struct *work)
{
    (void)work;
    if (READ_ONCE(msu_root_avc_inline_active))
        return;
    /* Drain RCU-deferred put_cred_rcu before checking group_info refcounts
     * when transitioning an RKP fallback probe from active to idle. */
    if (READ_ONCE(msu_root_avc_rkp_settled) &&
        atomic_read(&msu_root_io_active) <= 0 &&
        !msu_management_has_live_sessions() &&
        !msu_su_any_uid_granted() &&
        (msu_group_refcount(smp_load_acquire(&msu_root_groups)) > 1 ||
         msu_group_refcount(smp_load_acquire(&msu_su_root_groups)) > 1)) {
        rcu_barrier();
    }
    mutex_lock(&msu_root_lock);
    msu_root_avc_sync_locked(false);
    mutex_unlock(&msu_root_lock);
}

static struct {
    struct work_struct work;
    unsigned long oem_pad[4];
} msu_root_avc_sync_holder = {
    .work = __WORK_INITIALIZER(msu_root_avc_sync_holder.work, msu_root_avc_sync_work_fn),
};

void msu_native_root_avc_schedule_sync(void)
{
    if (READ_ONCE(msu_root_avc_inline_active))
        return;
    schedule_work(&msu_root_avc_sync_holder.work);
}

void msu_native_root_avc_sync(void)
{
    if (READ_ONCE(msu_root_avc_inline_active))
        return;
    if (!in_task() || in_atomic() || irqs_disabled()) {
        msu_native_root_avc_schedule_sync();
        return;
    }
    mutex_lock(&msu_root_lock);
    msu_root_avc_sync_locked(false);
    mutex_unlock(&msu_root_lock);
}

void msu_native_root_io_begin(void)
{
    atomic_inc(&msu_root_io_active);
    if (!READ_ONCE(msu_root_avc_inline_active) &&
        in_task() && !in_atomic() && !irqs_disabled()) {
        mutex_lock(&msu_root_lock);
        msu_root_avc_sync_locked(true);
        mutex_unlock(&msu_root_lock);
    }
}

void msu_native_root_io_end(void)
{
    if (atomic_dec_and_test(&msu_root_io_active))
        msu_native_root_avc_schedule_sync();
}

int msu_native_root_avc_read_word(u64 address, u32 *word)
{
    unsigned long canon;
    int error;

    if (!word) return -EINVAL;
    canon = (unsigned long)msu_untag_kernel_va(address);
    mutex_lock(&msu_root_lock);
    if (msu_root_avc_probe_registered && msu_root_avc_canon_entry &&
        canon >= msu_root_avc_canon_entry &&
        canon <= msu_root_avc_canon_entry + 16UL &&
        !((canon - msu_root_avc_canon_entry) & 3UL)) {
        *word = msu_root_avc_saved_words[(canon - msu_root_avc_canon_entry) / sizeof(u32)];
        error = 0;
    } else {
        error = copy_from_kernel_nofault(word, (const void *)(unsigned long)address,
            sizeof(*word)) ? -EFAULT : 0;
    }
    mutex_unlock(&msu_root_lock);
    return error;
}

void msu_native_root_avc_suspend_for_inline(void)
{
    mutex_lock(&msu_root_lock);
    if (msu_root_avc_probe_registered) {
        unregister_kprobe(&msu_root_avc_probe);
        msu_root_avc_probe_registered = false;
        msu_root_avc_probe_disabled = false;
    }
    mutex_unlock(&msu_root_lock);
}

void msu_native_root_avc_confirm_inline(bool published)
{
    mutex_lock(&msu_root_lock);
    WRITE_ONCE(msu_root_avc_rkp_settled, true);
    if (published) {
        WRITE_ONCE(msu_root_avc_inline_active, true);
    } else {
        WRITE_ONCE(msu_root_avc_inline_active, false);
        if (msu_root_groups || msu_su_root_groups || rcu_access_pointer(msu_root_avc_live)) {
            if (!msu_root_register_avc_probe_locked())
                msu_root_avc_sync_locked(false);
        }
    }
    mutex_unlock(&msu_root_lock);
}

void msu_native_root_avc_release_inline(void)
{
    mutex_lock(&msu_root_lock);
    WRITE_ONCE(msu_root_avc_inline_active, false);
    if (msu_root_groups || msu_su_root_groups || rcu_access_pointer(msu_root_avc_live)) {
        if (!msu_root_register_avc_probe_locked())
            msu_root_avc_sync_locked(false);
    }
    mutex_unlock(&msu_root_lock);
}

static int msu_root_subject_start(void)
{
    struct group_info *groups;
    int error;

    mutex_lock(&msu_root_lock);
    if (!msu_root_avc_inline_active && !msu_root_avc_probe_registered) {
        error = msu_root_register_avc_probe_locked();
        if (error) goto unlock;
    }
    if (!msu_root_groups) {
        groups = groups_alloc(0);
        if (!groups) {
            if (msu_root_avc_probe_registered && !msu_su_root_groups &&
                !rcu_access_pointer(msu_root_avc_live)) {
                unregister_kprobe(&msu_root_avc_probe);
                msu_root_avc_probe_registered = false;
                msu_root_avc_probe_disabled = false;
            }
            error = -ENOMEM;
            goto unlock;
        }
        smp_store_release(&msu_root_groups, groups);
    }
    msu_root_avc_sync_locked(true);
    error = 0;
unlock:
    mutex_unlock(&msu_root_lock);
    return error;
}

int msu_native_root_avc_subscribe(const void *owner,
    const unsigned char generation[16], bool (*eligible)(const void *), u64 *lease)
{
    unsigned int i;
    bool nonzero = false;
    int error;

    if (lease) *lease = 0;
    if (!owner || !generation || !eligible || !lease) return -EINVAL;
    for (i = 0; i < 16; ++i) nonzero |= generation[i] != 0;
    if (!nonzero) return -ESTALE;
    error = msu_root_subject_start();
    if (error) return error;
    mutex_lock(&msu_root_lock);
    if (rcu_access_pointer(msu_root_avc_live)) {
        if (msu_root_avc_subscription.owner != owner) error = -EBUSY;
        else if (memcmp(msu_root_avc_subscription.generation, generation, 16) ||
            msu_root_avc_subscription.eligible != eligible) error = -ESTALE;
        else { *lease = msu_root_avc_subscription.lease; error = 0; }
    } else if (msu_root_avc_subscription.lease &&
        msu_root_avc_subscription.owner == owner &&
        !memcmp(msu_root_avc_subscription.generation, generation, 16)) error = -ESHUTDOWN;
    else if (msu_root_avc_subscription.lease == ~0ULL) error = -EOVERFLOW;
    else {
        msu_root_avc_subscription.owner = owner;
        memcpy(msu_root_avc_subscription.generation, generation, 16);
        msu_root_avc_subscription.eligible = eligible;
        *lease = ++msu_root_avc_subscription.lease;
        rcu_assign_pointer(msu_root_avc_live, &msu_root_avc_subscription);
        msu_root_avc_sync_locked(false);
        error = 0;
    }
    mutex_unlock(&msu_root_lock);
    return error;
}

int msu_native_root_avc_unsubscribe(const void *owner,
    const unsigned char generation[16], u64 lease)
{
    int error = 0;

    if (!owner || !generation || !lease) return -EINVAL;
    mutex_lock(&msu_root_lock);
    if (msu_root_avc_subscription.owner != owner ||
        msu_root_avc_subscription.lease != lease ||
        memcmp(msu_root_avc_subscription.generation, generation, 16)) error = -ESTALE;
    else if (rcu_access_pointer(msu_root_avc_live)) {
        rcu_assign_pointer(msu_root_avc_live, NULL);
        synchronize_rcu();
        msu_root_avc_subscription.eligible = NULL;
        msu_root_avc_sync_locked(false);
    }
    mutex_unlock(&msu_root_lock);
    return error;
}

int msu_native_root_prepare(struct cred *prepared)
{
    int error;

    if (!prepared || prepared == msu_dynamic_current_cred() ||
        prepared == msu_dynamic_current_real_cred() ||
        !uid_eq(MSU_DYN_FIELD(prepared, cred, uid), GLOBAL_ROOT_UID) ||
        !uid_eq(MSU_DYN_FIELD(prepared, cred, euid), GLOBAL_ROOT_UID)) return -EINVAL;
    error = msu_root_subject_start();
    if (!error) {
        set_groups(prepared, smp_load_acquire(&msu_root_groups));
        if (!READ_ONCE(msu_root_avc_inline_active)) {
            mutex_lock(&msu_root_lock);
            msu_root_avc_sync_locked(true);
            mutex_unlock(&msu_root_lock);
        }
    }
    return error;
}

int msu_native_su_root_prepare(struct cred *prepared)
{
    struct group_info *groups;
    int error;

    if (!prepared || prepared == msu_dynamic_current_cred() ||
        prepared == msu_dynamic_current_real_cred() ||
        !uid_eq(MSU_DYN_FIELD(prepared, cred, uid), GLOBAL_ROOT_UID) ||
        !uid_eq(MSU_DYN_FIELD(prepared, cred, euid), GLOBAL_ROOT_UID)) return -EINVAL;
    error = msu_root_subject_start();
    if (error) return error;
    mutex_lock(&msu_root_lock);
    groups = msu_su_root_groups;
    if (!groups) {
        groups = groups_alloc(1);
        if (!groups) { error = -ENOMEM; goto unlock; }
        /* Preserve the default Profile's {0}; only object identity is private. */
        groups->gid[0] = GLOBAL_ROOT_GID;
        smp_store_release(&msu_su_root_groups, groups);
    }
    set_groups(prepared, groups);
    msu_root_avc_sync_locked(true);
unlock:
    mutex_unlock(&msu_root_lock);
    return error;
}
