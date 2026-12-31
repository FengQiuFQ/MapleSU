// SPDX-License-Identifier: GPL-3.0-only
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <asm/ptrace.h>
#include "manager_dynamic_layout.h"
#include "manager_credential_profile.h"
#include "native_lookup.h"

/* Also declared by the optional ROOT_ENV backend; this TU is staged even when
 * that backend is absent. Keep its producer independent of those headers. */
int msu_native_root_avc_subscribe(const void *owner,
    const unsigned char generation[16], bool (*eligible)(const void *), u64 *lease);
int msu_native_root_avc_unsubscribe(const void *owner,
    const unsigned char generation[16], u64 lease);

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
static struct msu_root_avc_subscription {
    const void *owner;
    unsigned char generation[16];
    bool (*eligible)(const void *);
    u64 lease;
} msu_root_avc_subscription;
static struct msu_root_avc_subscription __rcu *msu_root_avc_live;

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
        if (uid_eq(MSU_DYN_FIELD(cred, cred, uid), GLOBAL_ROOT_UID) &&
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

static int msu_root_subject_start(void)
{
    struct group_info *groups;
    unsigned long entry;
    u32 first;
    int error;

    if (smp_load_acquire(&msu_root_groups)) return 0;
    mutex_lock(&msu_root_lock);
    if (msu_root_groups) { error = 0; goto unlock; }
    entry = msu_init_bridge_lookup("avc_denied");
    if (!entry) { error = -ENOENT; goto unlock; }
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
    if (error) goto unlock;
    /* Return before the entry instruction executes. ARM64 may skip BTI landing
     * pads and ftrace NOP slots, as long as no PAC or stack-changing opcode
     * precedes the probe address. */
    {
        unsigned long probe_addr =
            (unsigned long)msu_untag_kernel_va((u64)(unsigned long)msu_root_avc_probe.addr);
        unsigned long canon_entry = (unsigned long)msu_untag_kernel_va((u64)entry);
        if (probe_addr != canon_entry) {
            unsigned long cur = canon_entry;
            if (probe_addr < canon_entry || ((probe_addr - canon_entry) & 3UL) ||
                (probe_addr - canon_entry) > 16UL) {
                error = -EOPNOTSUPP;
                goto unregister;
            }
            for (; cur < probe_addr; cur += sizeof(first)) {
                if (copy_from_kernel_nofault(&first, (const void *)cur, sizeof(first)) ||
                    (first != 0xd503201fU && (first & 0xffffff3fU) != 0xd503241fU)) {
                    error = -EOPNOTSUPP;
                    goto unregister;
                }
            }
        }
    }
    groups = groups_alloc(0);
    if (!groups) { error = -ENOMEM; goto unregister; }
    smp_store_release(&msu_root_groups, groups);
    error = 0;
    goto unlock;
unregister:
    unregister_kprobe(&msu_root_avc_probe);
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
    if (!error) set_groups(prepared, smp_load_acquire(&msu_root_groups));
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
unlock:
    mutex_unlock(&msu_root_lock);
    return error;
}
