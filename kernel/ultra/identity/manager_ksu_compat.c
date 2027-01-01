// SPDX-License-Identifier: GPL-3.0-only
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/ioctl.h>
#include <linux/irqflags.h>
#include <linux/limits.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/preempt.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <linux/wait.h>
#include <asm/ptrace.h>
#include "manager_dynamic_layout.h"
#include "manager_ksu_compat.h"
#include "manager_credential_profile.h"
#include "manager_su_runtime_factory.h"
#include "manager_resident_host.h"
#include "su_install_registry.h"

#ifndef MSU_KSU_COMPAT_RAW_RESIDENT
#define MSU_KSU_COMPAT_RAW_RESIDENT 0
#endif
#if MSU_KSU_COMPAT_RAW_RESIDENT != 0 && MSU_KSU_COMPAT_RAW_RESIDENT != 1
#error "MSU_KSU_COMPAT_RAW_RESIDENT must be 0 or 1"
#endif
#if MSU_KSU_COMPAT_RAW_RESIDENT
#include "manager_resident_abi.h"
#else
#include <linux/module.h>
#endif

struct msu_ksu_descriptor { u64 fence; };
struct msu_ksu_policy_reader {
    struct mutex read_mutex;
    atomic64_t generation;
};
struct msu_ksu_install_work {
    struct callback_head resume;
    struct task_struct *task;
    struct mm_struct *mm;
    const struct cred *cred;
    unsigned long exec_id;
    int __user *output;
    u64 fence;
};
static DEFINE_SPINLOCK(msu_ksu_lock);
static atomic64_t msu_ksu_policy_generation = ATOMIC64_INIT(1);
static DECLARE_WAIT_QUEUE_HEAD(msu_ksu_policy_wait);
static struct {
    bool opened, closed;
    u32 users;
#if MSU_KSU_COMPAT_RAW_RESIDENT
    const struct msu_resident_slot *slot;
    const void *memory;
    u64 allocation_bytes;
#endif
} msu_ksu;

extern bool msu_boot_events_check_safemode(void);

static int msu_ksu_root(void)
{
    const struct cred *cred;
    if (!msu_runtime_layout_ready()) return -EAGAIN;
    if (!in_task() || in_atomic() || irqs_disabled()) return -EWOULDBLOCK;
    cred = msu_dynamic_current_cred();
    if (!cred || cred != msu_dynamic_current_real_cred() ||
        MSU_DYN_FIELD(cred, cred, user_ns) != &init_user_ns ||
        __kuid_val(MSU_DYN_FIELD(cred, cred, uid)) ||
        __kuid_val(MSU_DYN_FIELD(cred, cred, euid))) return -EPERM;
    return 0;
}

int msu_ksu_compat_bind_boot_resident(const struct msu_resident_slot *slot,
    const void *memory, u64 allocation_bytes)
{
#if MSU_KSU_COMPAT_RAW_RESIDENT
    unsigned long irq, start = (unsigned long)memory, end;
    unsigned long code = (unsigned long)msu_ksu_compat_bind_boot_resident;
    unsigned long data = (unsigned long)&msu_ksu;
    int error = 0;
    if (!msu_runtime_layout_ready()) return -EAGAIN;
    if (!slot || ((unsigned long)slot & 63U) || !memory ||
        allocation_bytes < sizeof(msu_ksu) || allocation_bytes > ~0UL - start)
        return -EINVAL;
    end = start + allocation_bytes;
    if (code < start || code >= end || data < start || data > end - sizeof(msu_ksu) ||
        ((unsigned long)slot >= start && (unsigned long)slot < end)) return -EINVAL;
    if (smp_load_acquire(&slot->boot_magic) != MSU_RESIDENT_BOOT_MAGIC ||
        smp_load_acquire(&slot->state) != MSU_RESIDENT_INITIALIZING ||
        READ_ONCE(slot->memory) || READ_ONCE(slot->allocation_bytes)) return -ESTALE;
    spin_lock_irqsave(&msu_ksu_lock, irq);
    if (msu_ksu.closed || msu_ksu.opened || msu_ksu.users) error = -EBUSY;
    else if (msu_ksu.slot && (msu_ksu.slot != slot || msu_ksu.memory != memory ||
        msu_ksu.allocation_bytes != allocation_bytes)) error = -ESTALE;
    else { msu_ksu.slot = slot; msu_ksu.memory = memory; msu_ksu.allocation_bytes = allocation_bytes; }
    spin_unlock_irqrestore(&msu_ksu_lock, irq);
    return error;
#else
    (void)slot; (void)memory; (void)allocation_bytes;
    return -EOPNOTSUPP;
#endif
}
int msu_ksu_compat_open(void)
{
    unsigned long irq;
    int error = 0;
    if (!msu_runtime_layout_ready()) return -EAGAIN;
    spin_lock_irqsave(&msu_ksu_lock, irq);
    if (msu_ksu.closed) error = -ESHUTDOWN;
#if MSU_KSU_COMPAT_RAW_RESIDENT
    else if (!msu_ksu.slot) error = -ENODEV;
#endif
    else msu_ksu.opened = true;
    spin_unlock_irqrestore(&msu_ksu_lock, irq);
    return error;
}
int msu_ksu_compat_close(void)
{
    unsigned long irq;
    int error;
    spin_lock_irqsave(&msu_ksu_lock, irq);
    msu_ksu.closed = true;
    error = msu_ksu.users ? -EINPROGRESS : 0;
    spin_unlock_irqrestore(&msu_ksu_lock, irq);
    wake_up_interruptible_all(&msu_ksu_policy_wait);
    return error;
}
u64 msu_ksu_compat_uid_policy_generation(void)
{
    return (u64)atomic64_read(&msu_ksu_policy_generation);
}
void msu_ksu_compat_uid_policy_notify(void)
{
    (void)atomic64_inc_return(&msu_ksu_policy_generation);
    wake_up_interruptible_poll(&msu_ksu_policy_wait, EPOLLIN | EPOLLRDNORM);
}
static int msu_ksu_get(void)
{
    unsigned long irq;
    int error = 0;
    spin_lock_irqsave(&msu_ksu_lock, irq);
    if (!msu_ksu.opened || msu_ksu.closed) error = -ESHUTDOWN;
    else if (msu_ksu.users == ~0U) error = -EOVERFLOW;
#if MSU_KSU_COMPAT_RAW_RESIDENT
    else if (!msu_ksu.slot ||
        smp_load_acquire(&msu_ksu.slot->boot_magic) != MSU_RESIDENT_BOOT_MAGIC ||
        smp_load_acquire(&msu_ksu.slot->state) != MSU_RESIDENT_READY ||
        READ_ONCE(msu_ksu.slot->memory) != (unsigned long)msu_ksu.memory ||
        READ_ONCE(msu_ksu.slot->allocation_bytes) != msu_ksu.allocation_bytes) error = -ENODEV;
#else
    else if (!THIS_MODULE || !try_module_get(THIS_MODULE)) error = -ENODEV;
#endif
    else ++msu_ksu.users;
    spin_unlock_irqrestore(&msu_ksu_lock, irq);
    return error;
}
static void msu_ksu_put(void)
{
    unsigned long irq;
    spin_lock_irqsave(&msu_ksu_lock, irq);
    --msu_ksu.users;
    spin_unlock_irqrestore(&msu_ksu_lock, irq);
#if !MSU_KSU_COMPAT_RAW_RESIDENT
    module_put(THIS_MODULE);
#endif
    /* A published READY raw resident is boot-owned, including callback return
     * paths. Failed initialization admits neither task_work nor descriptors. */
}
static bool msu_ksu_policy_reader_ready(const struct msu_ksu_policy_reader *reader)
{
    return msu_ksu_compat_uid_policy_generation() != (u64)atomic64_read(&reader->generation);
}
static ssize_t msu_ksu_policy_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
    struct msu_ksu_policy_reader *reader = MSU_DYN_FIELD(file, file, private_data);
    struct msu_ksu_compat_uid_policy_event event;
    unsigned int flags = READ_ONCE(MSU_DYN_FIELD(file, file, f_flags));
    int ret;
    (void)ppos;
    if (!msu_runtime_layout_ready() || !reader) return -EAGAIN;
    if (!count) return 0;
    if (count < sizeof(event)) return -EINVAL;
    if (flags & O_NONBLOCK) {
        if (!mutex_trylock(&reader->read_mutex))
            return -EAGAIN;
    } else {
        ret = mutex_lock_interruptible(&reader->read_mutex);
        if (ret) return ret;
    }
    while (!msu_ksu_policy_reader_ready(reader)) {
        if (READ_ONCE(msu_ksu.closed)) {
            ret = -ESHUTDOWN;
            goto out;
        }
        if (flags & O_NONBLOCK) {
            ret = -EAGAIN;
            goto out;
        }
        ret = wait_event_interruptible(msu_ksu_policy_wait,
            msu_ksu_policy_reader_ready(reader) || READ_ONCE(msu_ksu.closed));
        if (ret) goto out;
    }
    if (READ_ONCE(msu_ksu.closed) && !msu_ksu_policy_reader_ready(reader)) {
        ret = -ESHUTDOWN;
        goto out;
    }
    event.generation = msu_ksu_compat_uid_policy_generation();
    if (msu_copy_to_user_sleepable((u64)(unsigned long)buf, &event, sizeof(event))) {
        ret = -EFAULT;
        goto out;
    }
    /* A change during copy_to_user must remain visible to the next read. */
    atomic64_set(&reader->generation, (s64)event.generation);
    ret = sizeof(event);
out:
    mutex_unlock(&reader->read_mutex);
    return ret;
}
static __poll_t msu_ksu_policy_poll(struct file *file, poll_table *wait)
{
    struct msu_ksu_policy_reader *reader = MSU_DYN_FIELD(file, file, private_data);
    __poll_t mask = 0;
    if (!msu_runtime_layout_ready() || !reader) return EPOLLERR;
    poll_wait(file, &msu_ksu_policy_wait, wait);
    if (msu_ksu_policy_reader_ready(reader)) mask |= EPOLLIN | EPOLLRDNORM;
    if (READ_ONCE(msu_ksu.closed)) mask |= EPOLLHUP;
    return mask;
}
static int msu_ksu_policy_release(struct inode *inode, struct file *file)
{
    (void)inode;
    kfree(MSU_DYN_FIELD(file, file, private_data));
    msu_ksu_put();
    return 0;
}
static const struct file_operations msu_ksu_policy_fops = {
#if !MSU_KSU_COMPAT_RAW_RESIDENT
    .owner = THIS_MODULE,
#endif
    .read = msu_ksu_policy_read,
    .poll = msu_ksu_policy_poll,
    .release = msu_ksu_policy_release,
};
static u8 msu_ksu_should_umount(u32 full_uid, bool granted,
    enum msu_su_non_root_umount_policy policy)
{
    const u32 app_uid = full_uid % 100000U;
    const bool target_app = full_uid <= 0x7fffffffU &&
        ((app_uid >= 10000U && app_uid <= 29999U) ||
         (app_uid >= 90000U && app_uid <= 99999U) ||
         app_uid == 1053U);
    return (!granted && target_app &&
        policy != MSU_SU_NON_ROOT_UMOUNT_DISABLED) ? 1 : 0;
}
static long msu_ksu_get_uid_policy_event_fd(u64 fence, void __user *output)
{
    struct msu_ksu_compat_uid_policy_event_fd cmd;
    struct msu_ksu_policy_reader *reader;
    struct file *event_file;
    int fd, error;
    if (msu_copy_from_user_sleepable(&cmd, (u64)(unsigned long)output, sizeof(cmd)))
        return -EFAULT;
    if (cmd.flags || cmd.reserved || cmd.generation > msu_ksu_compat_uid_policy_generation())
        return -EINVAL;
    error = msu_ksu_get();
    if (error) return error;
    reader = kzalloc(sizeof(*reader), GFP_KERNEL);
    if (!reader) { msu_ksu_put(); return -ENOMEM; }
    mutex_init(&reader->read_mutex);
    atomic64_set(&reader->generation, (s64)cmd.generation);
    fd = get_unused_fd_flags(O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        msu_ksu_put();
        kfree(reader);
        return fd;
    }
    event_file = anon_inode_getfile("[ksu_uid_policy]", &msu_ksu_policy_fops,
        reader, O_RDONLY | O_CLOEXEC);
    if (IS_ERR(event_file)) {
        error = PTR_ERR(event_file);
        put_unused_fd(fd);
        msu_ksu_put();
        kfree(reader);
        return error;
    }
    error = msu_su_runtime_ksu_validate(fence);
    if (error) {
        put_unused_fd(fd);
        fput(event_file);
        return error;
    }
    fd_install(fd, event_file);
    return fd;
}
static long msu_ksu_get_uid_policy_snapshot(u64 fence, void __user *output)
{
    struct msu_ksu_compat_uid_policy_snapshot cmd;
    struct msu_su_uid_policy_row *raw_rows = NULL;
    struct msu_ksu_compat_uid_policy *entries = NULL;
    u64 snap_gen;
    u32 appid = MSU_KSU_COMPAT_INVALID_APPID;
    u32 cap, total_count = 0, i;
    int error;
    if (msu_copy_from_user_sleepable(&cmd, (u64)(unsigned long)output, sizeof(cmd)))
        return -EFAULT;
    if (cmd.reserved[0] || cmd.reserved[1] || cmd.reserved[2])
        return -EINVAL;
    snap_gen = msu_ksu_compat_uid_policy_generation();
    smp_rmb();
    error = msu_manager_resident_ksu_appid(&appid);
    if (error) return error;
    cap = min_t(u32, cmd.capacity, (u32)MSU_SU_REGISTRY_MAX_UIDS);
    if (cap) {
        raw_rows = kvmalloc_array(cap, sizeof(*raw_rows), GFP_KERNEL);
        entries = kvmalloc_array(cap, sizeof(*entries), GFP_KERNEL);
        if (!raw_rows || !entries) {
            kvfree(raw_rows);
            kvfree(entries);
            return -ENOMEM;
        }
    }
    error = msu_su_runtime_ksu_snapshot(fence, raw_rows, cap, &total_count);
    if (error) goto out;
    for (i = 0; i < min_t(u32, total_count, cap); ++i) {
        bool granted = raw_rows[i].granted;
        enum msu_su_non_root_umount_policy policy = raw_rows[i].policy;
        if (appid != MSU_KSU_COMPAT_INVALID_APPID &&
            raw_rows[i].full_uid % 100000U == appid) {
            granted = true;
            policy = MSU_SU_NON_ROOT_UMOUNT_DISABLED;
        }
        entries[i].uid = raw_rows[i].full_uid;
        entries[i].allow_su = granted ? 1 : 0;
        entries[i].umount_modules = msu_ksu_should_umount(raw_rows[i].full_uid, granted, policy);
        entries[i].reserved = 0;
    }
    cmd.generation = snap_gen;
    cmd.count = total_count;
    cmd.manager_appid = appid;
    cmd.default_umount_modules = 1;
    error = msu_su_runtime_ksu_validate(fence);
    if (error) goto out;
    if (total_count > cmd.capacity) {
        error = -ENOSPC;
    } else if (total_count && msu_copy_to_user_sleepable(cmd.entries, entries,
        (size_t)total_count * sizeof(*entries))) {
        error = -EFAULT;
        goto out;
    }
    if (msu_copy_to_user_sleepable((u64)(unsigned long)output, &cmd, sizeof(cmd)))
        error = -EFAULT;
out:
    kvfree(entries);
    kvfree(raw_rows);
    return error;
}
static long msu_ksu_ioctl(struct file *file, unsigned int command, unsigned long argument)
{
    const struct msu_ksu_descriptor *descriptor = MSU_DYN_FIELD(file, file, private_data);
    struct msu_ksu_compat_info info = {
        MSU_KSU_COMPAT_VERSION, MSU_KSU_COMPAT_FLAG_LKM, 0, MSU_KSU_COMPAT_UAPI_VERSION
    };
    struct msu_ksu_compat_uid uid;
    struct msu_ksu_compat_safemode safemode = { 0 };
    struct msu_ksu_compat_feature feature;
    enum msu_su_non_root_umount_policy policy;
    u32 appid = MSU_KSU_COMPAT_INVALID_APPID;
    bool granted = false;
    void __user *output = (void __user *)argument;
    size_t size;
    int error;
    if (command != MSU_KSU_COMPAT_GET_INFO && command != MSU_KSU_COMPAT_GET_INFO_LEGACY &&
        command != MSU_KSU_COMPAT_REPORT_EVENT &&
        command != MSU_KSU_COMPAT_CHECK_SAFEMODE && command != MSU_KSU_COMPAT_GET_FEATURE &&
        command != MSU_KSU_COMPAT_UID_GRANTED_ROOT && command != MSU_KSU_COMPAT_UID_SHOULD_UMOUNT &&
        command != MSU_KSU_COMPAT_GET_MANAGER_APPID &&
        command != MSU_KSU_COMPAT_ADD_TRY_UMOUNT &&
        command != MSU_KSU_COMPAT_GET_UID_POLICY_SNAPSHOT &&
        command != MSU_KSU_COMPAT_GET_UID_POLICY_EVENT_FD) return -ENOTTY;
    error = msu_ksu_root();
    if (error) return error;
    error = msu_su_runtime_ksu_validate(descriptor->fence);
    if (error) return error;
    if (command == MSU_KSU_COMPAT_REPORT_EVENT) {
        struct msu_ksu_compat_report_event ev;
        if (msu_copy_from_user_sleepable(&ev, (u64)(unsigned long)output, sizeof(ev)))
            return -EFAULT;
        return 0;
    }
    if (command == MSU_KSU_COMPAT_ADD_TRY_UMOUNT) {
        struct msu_ksu_compat_add_try_umount um;
        if (msu_copy_from_user_sleepable(&um, (u64)(unsigned long)output, sizeof(um)))
            return -EFAULT;
        return 0;
    }
    if (command == MSU_KSU_COMPAT_GET_INFO || command == MSU_KSU_COMPAT_GET_INFO_LEGACY) {
        size = command == MSU_KSU_COMPAT_GET_INFO ? sizeof(info) : 3 * sizeof(u32);
        return msu_copy_to_user_sleepable((u64)(unsigned long)output, &info, size);
    }
    if (command == MSU_KSU_COMPAT_CHECK_SAFEMODE) {
        safemode.in_safe_mode = msu_boot_events_check_safemode() ? 1 : 0;
        return msu_copy_to_user_sleepable((u64)(unsigned long)output, &safemode, sizeof(safemode));
    }
    if (command == MSU_KSU_COMPAT_GET_FEATURE) {
        if (msu_copy_from_user_sleepable(&feature, (u64)(unsigned long)output, sizeof(feature)))
            return -EFAULT;
        feature.value = 0;
        feature.supported = 0;
        return msu_copy_to_user_sleepable((u64)(unsigned long)output, &feature, sizeof(feature));
    }
    if (command == MSU_KSU_COMPAT_GET_UID_POLICY_EVENT_FD)
        return msu_ksu_get_uid_policy_event_fd(descriptor->fence, output);
    if (command == MSU_KSU_COMPAT_GET_UID_POLICY_SNAPSHOT)
        return msu_ksu_get_uid_policy_snapshot(descriptor->fence, output);
    error = msu_manager_resident_ksu_appid(&appid);
    if (error) return error;
    if (command == MSU_KSU_COMPAT_GET_MANAGER_APPID)
        return msu_copy_to_user_sleepable((u64)(unsigned long)output, &appid, sizeof(appid));
    if (msu_copy_from_user_sleepable(&uid, (u64)(unsigned long)output, sizeof(uid)))
        return -EFAULT;
    error = msu_su_runtime_ksu_query(descriptor->fence, uid.uid, &granted, &policy);
    if (error) return error;
    if (appid != MSU_KSU_COMPAT_INVALID_APPID && uid.uid % 100000U == appid) {
        granted = true;
        policy = MSU_SU_NON_ROOT_UMOUNT_DISABLED;
    }
#ifdef MSU_BOOT_SDK_NATIVE
    if (command == MSU_KSU_COMPAT_UID_GRANTED_ROOT && !uid.uid)
        granted = msu_native_root_subject_current();
#endif
    if (command == MSU_KSU_COMPAT_UID_GRANTED_ROOT) {
        uid.value = granted ? 1 : 0;
    } else {
        uid.value = msu_ksu_should_umount(uid.uid, granted, policy);
    }
    error = msu_su_runtime_ksu_validate(descriptor->fence);
    if (error) return error;
    return msu_copy_to_user_sleepable((u64)(unsigned long)output, &uid, sizeof(uid));
}
#ifdef CONFIG_COMPAT
static long msu_ksu_compat_ioctl(struct file *file, unsigned int command, unsigned long argument)
{
    return msu_ksu_ioctl(file, command, (unsigned long)compat_ptr(argument));
}
#endif
static int msu_ksu_release(struct inode *inode, struct file *file)
{
    (void)inode;
    kfree(MSU_DYN_FIELD(file, file, private_data));
    msu_ksu_put();
    return 0;
}
static const struct file_operations msu_ksu_fops = {
#if !MSU_KSU_COMPAT_RAW_RESIDENT
    .owner = THIS_MODULE,
#endif
    .unlocked_ioctl = msu_ksu_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = msu_ksu_compat_ioctl,
#endif
    .release = msu_ksu_release,
};
#define MSU_KSU_FIELD(type, field) offsetof(type, field), sizeof(((type *)0)->field)
const u32 msu_ksu_compat_layout[MSU_KSU_COMPAT_LAYOUT_WORDS]
    __attribute__((section(".msu.ksu-compat.layout"), used)) = {
    2, sizeof(struct file_operations), __alignof__(struct file_operations),
    MSU_KSU_FIELD(struct file_operations, owner),
    MSU_KSU_FIELD(struct file_operations, read),
    MSU_KSU_FIELD(struct file_operations, poll),
    MSU_KSU_FIELD(struct file_operations, unlocked_ioctl),
#ifdef CONFIG_COMPAT
    MSU_KSU_FIELD(struct file_operations, compat_ioctl),
#else
    ~0U, 0,
#endif
    MSU_KSU_FIELD(struct file_operations, release),
    sizeof(struct callback_head), MSU_KSU_FIELD(struct callback_head, func),
    sizeof(struct poll_table_struct), MSU_KSU_FIELD(struct poll_table_struct, _qproc),
};
#undef MSU_KSU_FIELD
_Static_assert(sizeof(msu_ksu_compat_layout) == 84, "KSU compat layout ABI");
_Static_assert(sizeof(struct msu_ksu_compat_uid) == 8, "KSU fullUID query ABI");
_Static_assert(sizeof(struct msu_ksu_compat_info) == 16, "KSU GET_INFO ABI");
_Static_assert(sizeof(struct msu_ksu_compat_feature) == 24, "KSU GET_FEATURE ABI");
_Static_assert(sizeof(struct msu_ksu_compat_uid_policy) == 8, "KSU UID_POLICY ABI");
_Static_assert(sizeof(struct msu_ksu_compat_uid_policy_snapshot) == 32, "KSU GET_UID_POLICY_SNAPSHOT ABI");
_Static_assert(sizeof(struct msu_ksu_compat_uid_policy_event_fd) == 16, "KSU GET_UID_POLICY_EVENT_FD ABI");
_Static_assert(sizeof(struct msu_ksu_compat_uid_policy_event) == 8, "KSU UID_POLICY_EVENT ABI");
_Static_assert(MSU_KSU_COMPAT_GET_UID_POLICY_SNAPSHOT ==
    _IOC(_IOC_READ | _IOC_WRITE, 'K', 24, sizeof(struct msu_ksu_compat_uid_policy_snapshot)),
    "KSU GET_UID_POLICY_SNAPSHOT cmd");
_Static_assert(MSU_KSU_COMPAT_GET_UID_POLICY_EVENT_FD ==
    _IOC(_IOC_WRITE, 'K', 25, sizeof(struct msu_ksu_compat_uid_policy_event_fd)),
    "KSU GET_UID_POLICY_EVENT_FD cmd");

static void msu_ksu_install_resume(struct callback_head *callback)
{
    struct msu_ksu_install_work *work = container_of(callback, struct msu_ksu_install_work, resume);
    struct msu_ksu_descriptor *descriptor;
    struct file *file;
    int fd, error = msu_ksu_root();
    /* A saved userspace pointer belongs to precisely this task/mm/exec/cred.
     * Exit or replacement must not receive even an error at an old address. */
    if (current != work->task || msu_dynamic_current_cred() != work->cred ||
        MSU_DYN_FIELD(current, task_struct, mm) != work->mm ||
        MSU_DYN_FIELD(current, task_struct, self_exec_id) != work->exec_id ||
        (READ_ONCE(MSU_DYN_FIELD(current, task_struct, flags)) & PF_EXITING)) goto out;
    if (!error) error = msu_su_runtime_ksu_validate(work->fence);
    if (error) goto report;
    descriptor = kzalloc(sizeof(*descriptor), GFP_KERNEL);
    if (!descriptor) { error = -ENOMEM; goto report; }
    descriptor->fence = work->fence;
    error = msu_ksu_get();
    if (error) { kfree(descriptor); goto report; }
    fd = get_unused_fd_flags(O_CLOEXEC);
    if (fd < 0) { error = fd; msu_ksu_put(); kfree(descriptor); goto report; }
    file = anon_inode_getfile("[ksu_driver]", &msu_ksu_fops, descriptor, O_RDWR);
    if (IS_ERR(file)) {
        error = PTR_ERR(file); put_unused_fd(fd); msu_ksu_put(); kfree(descriptor); goto report;
    }
    error = msu_su_runtime_ksu_validate(work->fence);
    if (!error && msu_copy_to_user_sleepable((u64)(unsigned long)work->output, &fd, sizeof(fd)))
        error = -EFAULT;
    if (error) { put_unused_fd(fd); fput(file); goto out; }
    fd_install(fd, file);
    goto out;
report:
    if (msu_copy_to_user_sleepable((u64)(unsigned long)work->output, &error, sizeof(error)))
        goto out;
out:
    msu_dynamic_put_cred(work->cred);
    msu_dynamic_mmdrop(work->mm);
    msu_dynamic_put_task_struct(work->task);
    kfree(work);
    msu_ksu_put();
}
bool msu_ksu_compat_reboot(const struct pt_regs *regs, long *result)
{
    struct msu_ksu_install_work *work;
    const struct pt_regs *canon_regs;
    u64 fence;
    int error;
    if (!regs || !result ||
        msu_untag_kernel_va((u64)(unsigned long)regs) !=
            msu_untag_kernel_va((u64)(unsigned long)msu_dynamic_task_pt_regs(current)))
        return false;
    canon_regs = (const struct pt_regs *)(unsigned long)msu_untag_kernel_va((u64)(unsigned long)regs);
    if ((u32)READ_ONCE(canon_regs->regs[0]) != 0xdeadbeefU ||
        (u32)READ_ONCE(canon_regs->regs[1]) != 0xcafebabeU ||
        READ_ONCE(canon_regs->regs[2]) || msu_ksu_root() ||
        !MSU_DYN_FIELD(current, task_struct, mm)) return false;
    error = msu_su_runtime_ksu_fence(&fence);
    if (error) { *result = error; return true; }
    error = msu_ksu_get();
    if (error) { *result = error; return true; }
    work = kzalloc(sizeof(*work), GFP_KERNEL);
    if (!work) { msu_ksu_put(); *result = -ENOMEM; return true; }
    work->task = current; msu_dynamic_get_task_struct(work->task);
    work->mm = MSU_DYN_FIELD(current, task_struct, mm); msu_dynamic_mmgrab(work->mm);
    work->cred = msu_dynamic_get_current_cred();
    work->exec_id = MSU_DYN_FIELD(current, task_struct, self_exec_id);
    work->output = (int __user *)(unsigned long)(is_compat_task() ?
        (u32)READ_ONCE(canon_regs->regs[3]) : READ_ONCE(canon_regs->regs[3]));
    work->fence = fence; work->resume.func = msu_ksu_install_resume;
    error = task_work_add(current, &work->resume, TWA_RESUME);
    if (error) {
        msu_dynamic_put_cred(work->cred); msu_dynamic_mmdrop(work->mm);
        msu_dynamic_put_task_struct(work->task); kfree(work); msu_ksu_put();
    }
    /* Fixed KSU's kprobe also leaves the invalid magic reboot's EINVAL result;
     * userspace obtains the descriptor through arg4 on its resume callback. */
    *result = error ? error : -EINVAL;
    return true;
}
