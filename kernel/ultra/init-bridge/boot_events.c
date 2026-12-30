// SPDX-License-Identifier: GPL-3.0-only
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/slab.h>
#include <linux/irqflags.h>
#include <linux/input-event-codes.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/timekeeping.h>
#include <linux/limits.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/workqueue.h>
#include <asm/ptrace.h>
#include <asm/stat.h>
#include "manager_dynamic_layout.h"
#include "boot_events.h"
#ifndef MSU_BOOT_EVENTS_RAW_RESIDENT
#define MSU_BOOT_EVENTS_RAW_RESIDENT 0
#endif
#if MSU_BOOT_EVENTS_RAW_RESIDENT
#include "manager_resident_abi.h"

/* The raw carrier verifies every embedded native object and every directly
 * accessed callback/iterator/register member against the input Image BTF. */
#define MSU_BOOT_ABI_MEMBER(type, member) \
    offsetof(struct type, member), sizeof(((struct type *)0)->member)
const u32 msu_boot_events_abi_words[] __used __section(".msu.boot_events.abi") = {
    0x4d534245U, 2, 176, 1,
    sizeof(struct file_operations), __alignof__(struct file_operations),
    MSU_BOOT_ABI_MEMBER(file_operations, owner), MSU_BOOT_ABI_MEMBER(file_operations, read),
    MSU_BOOT_ABI_MEMBER(file_operations, read_iter), MSU_BOOT_ABI_MEMBER(file_operations, release),
    sizeof(struct kprobe), __alignof__(struct kprobe),
    MSU_BOOT_ABI_MEMBER(kprobe, symbol_name), MSU_BOOT_ABI_MEMBER(kprobe, pre_handler),
    sizeof(struct kiocb), __alignof__(struct kiocb),
    MSU_BOOT_ABI_MEMBER(kiocb, ki_filp), MSU_BOOT_ABI_MEMBER(kiocb, ki_pos),
    MSU_BOOT_ABI_MEMBER(kiocb, ki_complete), MSU_BOOT_ABI_MEMBER(kiocb, ki_flags),
    sizeof(struct iov_iter), __alignof__(struct iov_iter), MSU_BOOT_ABI_MEMBER(iov_iter, count),
    sizeof(struct pt_regs), __alignof__(struct pt_regs), MSU_BOOT_ABI_MEMBER(pt_regs, regs),
    MSU_BOOT_ABI_MEMBER(pt_regs, pc),
    sizeof(struct stat), __alignof__(struct stat), MSU_BOOT_ABI_MEMBER(stat, st_size),
};
#undef MSU_BOOT_ABI_MEMBER
_Static_assert(sizeof(msu_boot_events_abi_words) == 176, "boot events native ABI words");
/* A typed native import also binds the vfs_read argument contract used below;
 * the symbol-name string alone would not carry that proof. */
static typeof(&vfs_read) msu_boot_native_vfs_read __used = vfs_read;
#else
#include "preinit.h"
#endif

#ifndef CONFIG_ARM64
#error "Ultra init boot events require the target ARM64 calling convention"
#endif

#define MSU_BOOT_RC_BYTES 512
#define MSU_BOOT_HELPER_BYTES 28
#define MSU_MODULE_RC_BYTES (1024U * 1024U)

enum boot_event_state { EVENTS_OFF, EVENTS_ARMED, EVENTS_BINDING, EVENTS_BOUND, EVENTS_CLOSED, EVENTS_STOPPED };
static int boot_read_pre(struct kprobe *probe, struct pt_regs *regs);
static ssize_t boot_read(struct file *file, char __user *buffer, size_t count, loff_t *position);
static ssize_t boot_read_iter(struct kiocb *request, struct iov_iter *to);
static int boot_release(struct inode *inode, struct file *file);
static long boot_fstat(const struct pt_regs *regs);
extern asmlinkage long __arm64_sys_newfstat(const struct pt_regs *regs);

static struct {
    struct kprobe probe;
    unsigned long probe_oem_pad[16];
    struct kprobe stat_probe;
    unsigned long stat_probe_oem_pad[16];
    struct kprobe input_probe;
    unsigned long input_probe_oem_pad[16];
    u64 input_start_ns;
    u64 volumedown_last_ns;
    unsigned int volumedown_count;
    int input_stopped;
    struct file_operations proxy;
    const struct file_operations *original;
    struct task_struct *owner;
    struct file *file;
    loff_t native_size, next;
    size_t emitted, rc_bytes, module_rc_bytes;
    char *module_rc;
    int module_rc_error;
    bool module_rc_loaded;
    char rc[MSU_BOOT_RC_BYTES];
    int state;
    bool linear, registered, stat_registered, input_registered, volumedown_held, safemode_latched, stat_passthrough, registration_ref, started;
} events = {
    .probe = { .symbol_name = "vfs_read", .pre_handler = boot_read_pre },
    .stat_probe = { .symbol_name = "__arm64_sys_newfstat", .pre_handler = boot_read_pre },
    .input_probe = { .symbol_name = "input_event", .pre_handler = boot_read_pre },
};
static DEFINE_MUTEX(event_lifecycle);
static DEFINE_MUTEX(event_io);

static void boot_remove_probe(struct work_struct *work)
{
    (void)work;
    mutex_lock(&event_lifecycle);
    if (events.input_registered && READ_ONCE(events.input_stopped)) {
        unregister_kprobe(&events.input_probe);
        events.input_registered = false;
    }
    if (events.registered && smp_load_acquire(&events.state) >= EVENTS_BOUND) {
        unregister_kprobe(&events.probe);
        events.registered = false;
    }
    if (events.stat_registered && smp_load_acquire(&events.state) == EVENTS_CLOSED) {
        unregister_kprobe(&events.stat_probe);
        events.stat_registered = false;
    }
    mutex_unlock(&event_lifecycle);
}
static struct {
    struct work_struct work;
    unsigned long oem_pad[8];
} boot_remove_work_holder = {
    .work = __WORK_INITIALIZER(boot_remove_work_holder.work, boot_remove_probe),
};
#define boot_remove_work (boot_remove_work_holder.work)

#if MSU_BOOT_EVENTS_RAW_RESIDENT
static struct {
    const struct msu_resident_slot *slot;
    const void *memory;
    u64 allocation_bytes;
} boot_resident;

int msu_boot_events_bind_boot_resident(const struct msu_resident_slot *slot,
    const void *memory, u64 allocation_bytes)
{
    unsigned long start = (unsigned long)memory, end;
    unsigned long code = (unsigned long)msu_boot_events_bind_boot_resident;
    unsigned long data = (unsigned long)&events;
    unsigned long owner = (unsigned long)&boot_resident;
    if (!msu_runtime_layout_ready()) return -EAGAIN;
    if (!slot || ((unsigned long)slot & 63U) || !memory ||
        allocation_bytes < sizeof(events) || allocation_bytes < sizeof(boot_resident) ||
        allocation_bytes > ~0UL - start) return -EINVAL;
    end = start + allocation_bytes;
    if (code < start || code >= end || data < start || data > end - sizeof(events) ||
        owner < start || owner > end - sizeof(boot_resident) ||
        ((unsigned long)slot >= start && (unsigned long)slot < end)) return -EINVAL;
    if (smp_load_acquire(&slot->boot_magic) != MSU_RESIDENT_BOOT_MAGIC ||
        smp_load_acquire(&slot->state) != MSU_RESIDENT_INITIALIZING ||
        READ_ONCE(slot->memory) || READ_ONCE(slot->allocation_bytes)) return -ESTALE;
    if (boot_resident.slot)
        return boot_resident.slot == slot && boot_resident.memory == memory &&
            boot_resident.allocation_bytes == allocation_bytes ? 0 : -ESTALE;
    boot_resident.slot = slot;
    boot_resident.memory = memory;
    boot_resident.allocation_bytes = allocation_bytes;
    return 0;
}

static bool boot_resident_ready(void)
{
    return boot_resident.slot &&
        smp_load_acquire(&boot_resident.slot->boot_magic) == MSU_RESIDENT_BOOT_MAGIC &&
        smp_load_acquire(&boot_resident.slot->state) == MSU_RESIDENT_READY &&
        READ_ONCE(boot_resident.slot->memory) == (unsigned long)boot_resident.memory &&
        READ_ONCE(boot_resident.slot->allocation_bytes) == boot_resident.allocation_bytes;
}
#endif

_Static_assert(__builtin_types_compatible_p(typeof(&boot_read),
    typeof(((struct file_operations *)0)->read)), "native read callback");
_Static_assert(__builtin_types_compatible_p(typeof(&boot_read_iter),
    typeof(((struct file_operations *)0)->read_iter)), "native read_iter callback");
_Static_assert(__builtin_types_compatible_p(typeof(&boot_release),
    typeof(((struct file_operations *)0)->release)), "native release callback");
_Static_assert(__builtin_types_compatible_p(typeof(&boot_read_pre),
    typeof(((struct kprobe *)0)->pre_handler)), "native kprobe pre-handler");

/* The trusted root-only producer publishes one complete next-boot snapshot.
 * Read it only in the sleepable native read/stat path, never in the kprobe. The
 * preferred metadata parent is shared with module-tools module-initrc; a new
 * parent does not resurrect a stale file from a lower-priority location. */
static struct file *module_rc_open(const char *path, bool directory)
{
    struct file *file = filp_open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK |
        (directory ? O_DIRECTORY : 0), 0);
    struct inode *inode;
    if (IS_ERR(file)) return file;
    inode = msu_dynamic_file_inode(file);
    if (!uid_eq(MSU_DYN_FIELD(inode, inode, i_uid), GLOBAL_ROOT_UID) || (MSU_DYN_FIELD(inode, inode, i_mode) & (S_IWGRP | S_IWOTH)) ||
        (directory ? !S_ISDIR(MSU_DYN_FIELD(inode, inode, i_mode)) : (!S_ISREG(MSU_DYN_FIELD(inode, inode, i_mode)) || MSU_DYN_FIELD(inode, inode, i_nlink) != 1))) {
        fput(file);
        return ERR_PTR(-EACCES);
    }
    return file;
}

static int load_module_rc(void)
{
    struct file *file;
    const char *base = "/metadata/maplesu", *path = "/metadata/maplesu/modules.rc";
    char *buffer = NULL;
    loff_t size, position = 0;
    ssize_t count;
    int error = 0;
    if (events.module_rc_loaded) return events.module_rc_error;
    events.module_rc_loaded = true;
    if (!in_task() || in_atomic() || irqs_disabled()) return -EWOULDBLOCK;
    file = module_rc_open("/metadata", true);
    if (IS_ERR(file)) return PTR_ERR(file) == -ENOENT ? 0 : PTR_ERR(file);
    fput(file);
    file = module_rc_open("/metadata/vold", true);
    if (!IS_ERR(file)) {
        base = "/metadata/vold/maplesu"; path = "/metadata/vold/maplesu/modules.rc";
        fput(file);
    } else {
        if (PTR_ERR(file) != -ENOENT) return PTR_ERR(file);
        file = module_rc_open("/metadata/watchdog", true);
        if (!IS_ERR(file)) {
            base = "/metadata/watchdog/maplesu"; path = "/metadata/watchdog/maplesu/modules.rc";
            fput(file);
        } else if (PTR_ERR(file) != -ENOENT) return PTR_ERR(file);
    }
    file = module_rc_open(base, true);
    if (IS_ERR(file)) return PTR_ERR(file) == -ENOENT ? 0 : PTR_ERR(file);
    fput(file);
    file = module_rc_open(path, false);
    if (IS_ERR(file)) return PTR_ERR(file) == -ENOENT ? 0 : PTR_ERR(file);
    size = READ_ONCE(MSU_DYN_FIELD(msu_dynamic_file_inode(file), inode, i_size));
    if (size < 0 || size > MSU_MODULE_RC_BYTES) { error = -EFBIG; goto out; }
    if (!size) goto out;
    buffer = kvmalloc((size_t)size, GFP_KERNEL);
    if (!buffer) { error = -ENOMEM; goto out; }
    while (position < size) {
        count = kernel_read(file, buffer + (size_t)position, (size_t)(size - position), &position);
        if (count < 0) { error = (int)count; goto out; }
        if (!count) { error = -EIO; goto out; }
    }
    if (READ_ONCE(MSU_DYN_FIELD(msu_dynamic_file_inode(file), inode, i_size)) != size) { error = -ESTALE; goto out; }
    events.module_rc = buffer;
    events.module_rc_bytes = (size_t)size;
    buffer = NULL;
out:
    kvfree(buffer);
    fput(file);
    return error;
}

static void prepare_module_rc(void)
{
    int error;
    if (events.module_rc_loaded) return;
    error = load_module_rc();
    events.module_rc_error = error;
    /* KernelSU skips a broken custom rc after diagnostics. Failing the base
     * init.rc read would also discard unrelated Android boot actions. */
    if (error) pr_warn("MapleSU module initrc skipped: %d\n", error);
}

static const char *append_source(size_t *bytes)
{
    if (events.emitted < events.rc_bytes) {
        *bytes = events.rc_bytes - events.emitted;
        return events.rc + events.emitted;
    }
    *bytes = events.rc_bytes + events.module_rc_bytes - events.emitted;
    return events.module_rc + (events.emitted - events.rc_bytes);
}

static void boot_report_base_copied(size_t before)
{
    if (before < events.rc_bytes && events.emitted >= events.rc_bytes)
        pr_info("[MSU-BOOT] stage=base-copied copied=%zu required=%zu\n",
            events.emitted, events.rc_bytes);
}

static void free_consumed_module_rc(void)
{
    if (events.emitted == events.rc_bytes + events.module_rc_bytes) {
        kvfree(events.module_rc);
        events.module_rc = NULL;
    }
}

static bool event_reader(struct file *file, loff_t position)
{
    return READ_ONCE(events.linear) && current == events.owner && READ_ONCE(MSU_DYN_FIELD(current, task_struct, pid)) == 1 &&
        file == events.file && position == events.next &&
        READ_ONCE(MSU_DYN_FIELD(msu_dynamic_file_inode(file), inode, i_size)) == events.native_size;
}

static bool append_at_eof(struct file *file, loff_t before, loff_t after, bool eligible)
{
    if (!eligible || before != after || !event_reader(file, before) ||
        before != events.native_size + (loff_t)events.emitted) {
        WRITE_ONCE(events.linear, false);
        return false;
    }
    return events.emitted < events.rc_bytes + events.module_rc_bytes;
}

static ssize_t boot_read(struct file *file, char __user *buffer, size_t count, loff_t *position)
{
    loff_t before = *position;
    ssize_t result;
    bool eligible;
    size_t amount, copied, available, before_copy;
    const char *source;

    if (current != events.owner || file != events.file) {
        WRITE_ONCE(events.linear, false);
        return events.original->read(file, buffer, count, position);
    }
    mutex_lock(&event_io);
    eligible = event_reader(file, before);
    if (!eligible) WRITE_ONCE(events.linear, false);
    result = events.original->read(file, buffer, count, position);
    if (result) {
        if (eligible && result > 0) events.next = *position;
        goto out;
    }
    if (!count) goto out;
    if (eligible) prepare_module_rc();
    if (!append_at_eof(file, before, *position, eligible)) goto out;
    source = append_source(&available);
    amount = min(count, available);
    copied = amount - copy_to_user(buffer, source, amount);
    before_copy = events.emitted;
    events.emitted += copied;
    boot_report_base_copied(before_copy);
    *position += (loff_t)copied;
    events.next = *position;
    result = copied ? (ssize_t)copied : -EFAULT;
    free_consumed_module_rc();
out:
    mutex_unlock(&event_io);
    return result;
}

static ssize_t boot_read_iter(struct kiocb *request, struct iov_iter *to)
{
    loff_t before = request->ki_pos;
    ssize_t result;
    bool eligible;
    size_t copied, available, before_copy;
    const char *source;

    if (!is_sync_kiocb(request) || (request->ki_flags & IOCB_NOWAIT) ||
        current != events.owner || request->ki_filp != events.file) {
        WRITE_ONCE(events.linear, false);
        return events.original->read_iter(request, to);
    }
    mutex_lock(&event_io);
    eligible = event_reader(request->ki_filp, before);
    if (!eligible) WRITE_ONCE(events.linear, false);
    result = events.original->read_iter(request, to);
    if (result) {
        if (eligible && result > 0) events.next = request->ki_pos;
        goto out;
    }
    if (!iov_iter_count(to)) goto out;
    if (eligible) prepare_module_rc();
    if (!append_at_eof(request->ki_filp, before, request->ki_pos, eligible)) goto out;
    source = append_source(&available);
    copied = copy_to_iter(source, available, to);
    before_copy = events.emitted;
    events.emitted += copied;
    boot_report_base_copied(before_copy);
    request->ki_pos += (loff_t)copied;
    events.next = request->ki_pos;
    result = copied ? (ssize_t)copied : -EFAULT;
    free_consumed_module_rc();
out:
    mutex_unlock(&event_io);
    return result;
}

static int boot_release(struct inode *inode, struct file *file)
{
    int result = 0;

    /* VFS invokes release only after the last file reference: no read can still
     * be entered or waiting to branch into this proxy. Keep proxy.owner intact;
     * LKM __fput drops its module reference after this callback returns. A raw
     * proxy is backed by the permanent matching READY Image allocation. */
    mutex_lock(&event_io);
    if (events.original->release) result = events.original->release(inode, file);
    if (events.emitted < events.rc_bytes)
        pr_warn("[MSU-BOOT] stage=incomplete copied=%zu required=%zu linear=%u native_bytes=%lld next=%lld\n",
            events.emitted, events.rc_bytes, events.linear ? 1U : 0U,
            (long long)events.native_size, (long long)events.next);
    kvfree(events.module_rc);
    events.module_rc = NULL;
    fops_put(events.original);
    msu_dynamic_put_task_struct(events.owner);
    events.owner = NULL;
    events.file = NULL;
    smp_store_release(&events.state, EVENTS_CLOSED);
    mutex_unlock(&event_io);
    schedule_work(&boot_remove_work);
    return result;
}

static bool bind_boot_file(struct file *file)
{
    struct inode *inode;
    loff_t size;
    char path[128], *resolved;
    const struct file_operations *original;

    if (smp_load_acquire(&events.state) == EVENTS_BOUND) return file == events.file;
    if (smp_load_acquire(&events.state) != EVENTS_ARMED || !file ||
        !(MSU_DYN_FIELD(file, file, f_mode) & FMODE_READ) || (MSU_DYN_FIELD(file, file, f_mode) & FMODE_WRITE)) return false;
    inode = msu_dynamic_file_inode(file);
    if (!S_ISREG(MSU_DYN_FIELD(inode, inode, i_mode)) || !uid_eq(MSU_DYN_FIELD(inode, inode, i_uid), GLOBAL_ROOT_UID) ||
        (MSU_DYN_FIELD(inode, inode, i_mode) & (S_IWGRP | S_IWOTH)) ||
        !uid_eq(MSU_DYN_FIELD(MSU_DYN_FIELD(file, file, f_cred), cred, euid), GLOBAL_ROOT_UID)) return false;
    resolved = d_path(&MSU_DYN_FIELD(file, file, f_path), path, sizeof(path));
    if (IS_ERR(resolved) ||
        (strcmp(resolved, "/system/etc/init/hw/init.rc") &&
         strcmp(resolved, "/init.rc"))) return false;
    /* Init has reached rc parsing: no later exec may consume an unused blob. */
#if !MSU_BOOT_EVENTS_RAW_RESIDENT
    msu_preinit_release();
#endif
    size = READ_ONCE(MSU_DYN_FIELD(inode, inode, i_size));
    original = READ_ONCE(MSU_DYN_FIELD(file, file, f_op));
    if (size < 0 || size > S64_MAX - MSU_BOOT_RC_BYTES - MSU_MODULE_RC_BYTES || !original ||
        (!original->read && !original->read_iter)) return false;
    if (cmpxchg(&events.state, EVENTS_ARMED, EVENTS_BINDING) != EVENTS_ARMED) return false;

    /* fdget() may hold a transient file reference for init's shared fd table.
     * The syscall owns that reference; proxy publication neither gets nor puts
     * it. The file's original fops reference transfers until final release. */
    events.proxy = *original;
#if MSU_BOOT_EVENTS_RAW_RESIDENT
    /* This is a raw Image allocation, not an LKM. The matching READY slot
     * owns all callback code/data, including the release return tail. */
    events.proxy.owner = NULL;
#else
    events.proxy.owner = THIS_MODULE;
#endif
    /* vfs_read selects read first, otherwise its synchronous read_iter path.
     * Intercept only that choice: an original read may call read_iter itself. */
    if (original->read) events.proxy.read = boot_read;
    else events.proxy.read_iter = boot_read_iter;
    events.proxy.release = boot_release;
    if (!fops_get(&events.proxy)) {
        smp_store_release(&events.state, EVENTS_ARMED);
        return false;
    }
    events.original = original;
    events.file = file;
    events.native_size = size;
    events.next = 0;
    events.emitted = 0;
    WRITE_ONCE(events.linear, true);
    /* The newly acquired file-owned module ref precedes callback publication.
     * Original owner refs and all copied native operations remain valid. */
    smp_store_release(&events.state, EVENTS_BOUND);
    WRITE_ONCE(MSU_DYN_FIELD(file, file, f_op), &events.proxy);
    pr_info("[MSU-BOOT] stage=bound native_bytes=%lld rc_bytes=%zu reader=%s\n",
        (long long)size, events.rc_bytes, original->read ? "read" : "read_iter");
    /* unregister_kprobe sleeps: retire this one-shot probe outside its handler.
     * The file's fops owner and registration_ref retain separate lifetimes. */
    schedule_work(&boot_remove_work);
    return true;
}

static long boot_fstat(const struct pt_regs *regs)
{
    struct file *file = fget((unsigned int)regs->regs[0]);
    struct stat __user *raw_stat = (struct stat __user *)regs->regs[1];
    typeof(raw_stat->st_size) size, projected;
    size_t extra;
    long result, error;

    /* Only this owner task is redirected. Its original syscall, including any
     * nested native call, must run once without re-entering this wrapper. */
    WRITE_ONCE(events.stat_passthrough, true);
    result = __arm64_sys_newfstat(regs);
    WRITE_ONCE(events.stat_passthrough, false);
    if (result || !file) goto out;

    mutex_lock(&event_io);
    if (smp_load_acquire(&events.state) == EVENTS_ARMED &&
        READ_ONCE(MSU_DYN_FIELD(file, file, f_pos))) goto unlock;
    if (!bind_boot_file(file) || !READ_ONCE(events.linear)) goto unlock;
    error = msu_copy_from_user_sleepable(&size, (u64)(unsigned long)&raw_stat->st_size, sizeof(size));
    if (error) goto copy_error;
    /* fget pins the captured file, not a concurrently shared fd slot. Never
     * project an original result which disagrees with that file's native size. */
    if (size != events.native_size ||
        READ_ONCE(MSU_DYN_FIELD(msu_dynamic_file_inode(file), inode, i_size)) != events.native_size) goto unlock;
    prepare_module_rc();
    extra = events.rc_bytes + events.module_rc_bytes;
    if (size < 0 || size > S64_MAX - (loff_t)extra) {
        pr_warn("[MSU-BOOT] stage=size-overflow native_bytes=%lld extra=%zu\n", (long long)size, extra);
        goto unlock;
    }
    projected = size + extra;
    error = msu_copy_to_user_sleepable((u64)(unsigned long)&raw_stat->st_size, &projected, sizeof(projected));
    if (error) goto copy_error;
    pr_info("[MSU-BOOT] stage=size-projected native_bytes=%lld rc_bytes=%zu module_rc_bytes=%zu\n",
        (long long)size, events.rc_bytes, events.module_rc_bytes);
    goto unlock;
copy_error:
    pr_warn("[MSU-BOOT] stage=size-copy error=%ld\n", error);
unlock:
    mutex_unlock(&event_io);
out:
    if (file) fput(file);
    return result;
}

static int boot_read_pre(struct kprobe *probe, struct pt_regs *regs)
{
    int state;
    loff_t *position;
    if (probe == &events.input_probe) {
        unsigned int type, code;
        int value;
#if MSU_BOOT_EVENTS_RAW_RESIDENT
        if (!boot_resident_ready()) return 0;
#endif
        if (READ_ONCE(events.input_stopped)) return 0;
        if (READ_ONCE(events.input_start_ns) &&
            ktime_get_mono_fast_ns() - READ_ONCE(events.input_start_ns) > 45000000000ULL) {
            if (!xchg(&events.input_stopped, 1))
                schedule_work(&boot_remove_work);
            return 0;
        }
        type = (unsigned int)regs_get_kernel_argument(regs, 1);
        code = (unsigned int)regs_get_kernel_argument(regs, 2);
        value = (int)regs_get_kernel_argument(regs, 3);
        if (type == EV_KEY && code == KEY_VOLUMEDOWN) {
            if (value == 0) {
                WRITE_ONCE(events.volumedown_held, false);
            } else if (value == 1 && !READ_ONCE(events.volumedown_held)) {
                u64 now = ktime_get_mono_fast_ns();
                u64 last = READ_ONCE(events.volumedown_last_ns);
                WRITE_ONCE(events.volumedown_held, true);
                if (!last || now - last >= 40000000ULL) {
                    unsigned int count = READ_ONCE(events.volumedown_count) + 1U;
                    WRITE_ONCE(events.volumedown_last_ns, now);
                    WRITE_ONCE(events.volumedown_count, count);
                    if (count >= 3U) {
                        WRITE_ONCE(events.safemode_latched, true);
                        if (!xchg(&events.input_stopped, 1))
                            schedule_work(&boot_remove_work);
                    }
                }
            }
        }
        return 0;
    }
    if (current != events.owner || READ_ONCE(MSU_DYN_FIELD(current, task_struct, pid)) != 1) return 0;
    state = smp_load_acquire(&events.state);
    if (state != EVENTS_ARMED && state != EVENTS_BOUND) return 0;
#if MSU_BOOT_EVENTS_RAW_RESIDENT
    /* Only the permanently boot-owned READY allocation may publish callbacks
     * or redirect a syscall beyond the probe handler's lifetime. */
    if (!boot_resident_ready()) return 0;
#endif
    if (probe == &events.stat_probe) {
        if (READ_ONCE(events.stat_passthrough)) return 0;
        regs->pstate &= ~0x00000c00ULL;
        regs->pc = (unsigned long)boot_fstat;
        return 1;
    }
    if (state != EVENTS_ARMED) return 0;
    position = (loff_t *)regs_get_kernel_argument(regs, 3);
    if (position && !*position)
        bind_boot_file((struct file *)regs_get_kernel_argument(regs, 0));
    return 0;
}

int msu_boot_events_start(const struct msu_deployment_namespace_record *deployment)
{
    char helper[MSU_BOOT_HELPER_BYTES];
    int bytes, error;

    if (!in_task() || in_atomic() || irqs_disabled()) return -EWOULDBLOCK;
    if (READ_ONCE(MSU_DYN_FIELD(current, task_struct, pid)) != 1) return -EPERM;
    if (!msu_deployment_namespace_valid(deployment)) return -EINVAL;
#if MSU_BOOT_EVENTS_RAW_RESIDENT
    if (!boot_resident.slot ||
        smp_load_acquire(&boot_resident.slot->state) != MSU_RESIDENT_INITIALIZING ||
        READ_ONCE(boot_resident.slot->memory) || READ_ONCE(boot_resident.slot->allocation_bytes))
        return -ENODEV;
#endif
    bytes = snprintf(helper, sizeof(helper), "/data/%.*s/init",
        (int)sizeof(deployment->name), (const char *)deployment->name);
    if (bytes != (int)sizeof(helper) - 1) return -EOVERFLOW;
    mutex_lock(&event_lifecycle);
    if (events.started) { error = -EALREADY; goto out; }
    /* post-mount is already synchronous inside the real post-fs-data consumer,
     * after properties_and_mount. Do not run it early or run it twice here. */
    /* Bootstrap uses init's existing context before any optional SU domain is
     * created. An empty seclabel requires a ROM-specific automatic transition. */
    bytes = snprintf(events.rc, sizeof(events.rc),
        "\non post-fs-data\n    exec u:r:init:s0 root -- %s --boot-event post-fs-data\n"
        "\non nonencrypted\n    exec u:r:init:s0 root -- %s --boot-event service\n"
        "\non property:vold.decrypt=trigger_restart_framework\n    exec u:r:init:s0 root -- %s --boot-event service\n"
        "\non property:sys.boot_completed=1\n    exec u:r:init:s0 root -- %s --boot-event boot-completed\n\n",
        helper, helper, helper, helper);
    if (bytes < 0 || (size_t)bytes >= sizeof(events.rc)) { error = -EOVERFLOW; goto clear; }
    events.rc_bytes = bytes;
    msu_dynamic_get_task_struct(current);
    events.owner = current;
#if !MSU_BOOT_EVENTS_RAW_RESIDENT
    if (!try_module_get(THIS_MODULE)) { error = -ENODEV; goto owner; }
    events.registration_ref = true;
#endif
    smp_store_release(&events.state, EVENTS_ARMED);
    events.started = true;
    error = register_kprobe(&events.probe);
    if (error) {
        events.started = false;
        smp_store_release(&events.state, EVENTS_OFF);
#if !MSU_BOOT_EVENTS_RAW_RESIDENT
        events.registration_ref = false;
        module_put(THIS_MODULE);
#endif
        goto owner;
    }
    events.registered = true;
    error = register_kprobe(&events.stat_probe);
    if (error) {
        unregister_kprobe(&events.probe);
        events.registered = false;
        events.started = false;
        smp_store_release(&events.state, EVENTS_OFF);
#if !MSU_BOOT_EVENTS_RAW_RESIDENT
        events.registration_ref = false;
        module_put(THIS_MODULE);
#endif
        goto owner;
    }
    events.stat_registered = true;
    events.input_start_ns = ktime_get_mono_fast_ns();
    events.volumedown_last_ns = 0;
    events.volumedown_count = 0;
    events.volumedown_held = false;
    events.safemode_latched = false;
    WRITE_ONCE(events.input_stopped, 0);
    if (!register_kprobe(&events.input_probe))
        events.input_registered = true;
    else
        pr_warn("[MSU-BOOT] stage=input-probe-skipped\n");
    pr_info("[MSU-BOOT] stage=armed rc_bytes=%zu\n", events.rc_bytes);
    goto out;
owner:
    msu_dynamic_put_task_struct(events.owner);
    events.owner = NULL;
clear:
    memzero_explicit(events.rc, sizeof(events.rc));
    events.rc_bytes = 0;
out:
    mutex_unlock(&event_lifecycle);
    memzero_explicit(helper, sizeof(helper));
    return error;
}

int msu_boot_events_stop(void)
{
    int error = 0;

    if (!in_task() || in_atomic() || irqs_disabled()) return -EWOULDBLOCK;
#if !MSU_BOOT_EVENTS_RAW_RESIDENT
    msu_preinit_release();
#endif
    mutex_lock(&event_lifecycle);
    WRITE_ONCE(events.input_stopped, 1);
    if (events.input_registered) {
        unregister_kprobe(&events.input_probe);
        events.input_registered = false;
    }
    if (events.registered) {
        unregister_kprobe(&events.probe);
        events.registered = false;
    }
    if (events.stat_registered) {
        unregister_kprobe(&events.stat_probe);
        events.stat_registered = false;
    }
    mutex_unlock(&event_lifecycle);
    /* unregister drains handlers before cancellation, so no producer can queue
     * new work afterward. The worker takes event_lifecycle: never wait under it. */
    cancel_work_sync(&boot_remove_work);
    mutex_lock(&event_lifecycle);
    if (smp_load_acquire(&events.state) == EVENTS_BOUND) {
        error = -EBUSY;
        goto out;
    }
    /* Never change/free proxy fops, even when release has reported CLOSED:
     * __fput may still be about to read its owner for the final fops_put. */
    mutex_lock(&event_io);
    if (events.owner) { msu_dynamic_put_task_struct(events.owner); events.owner = NULL; }
    kvfree(events.module_rc);
    events.module_rc = NULL;
    events.module_rc_bytes = 0;
    memzero_explicit(events.rc, sizeof(events.rc));
    events.rc_bytes = 0;
    smp_store_release(&events.state, EVENTS_STOPPED);
    mutex_unlock(&event_io);
    if (events.registration_ref) {
        events.registration_ref = false;
#if !MSU_BOOT_EVENTS_RAW_RESIDENT
        module_put(THIS_MODULE);
#endif
    }
out:
    mutex_unlock(&event_lifecycle);
    return error;
}

bool msu_boot_events_check_safemode(void)
{
    bool safemode;

#if MSU_BOOT_EVENTS_RAW_RESIDENT
    if (!boot_resident_ready())
        return false;
#endif
    if (!READ_ONCE(events.started))
        return false;
    if (!xchg(&events.input_stopped, 1))
        schedule_work(&boot_remove_work);
    safemode = READ_ONCE(events.safemode_latched) ||
        READ_ONCE(events.volumedown_count) >= 3U;
    if (safemode) {
        WRITE_ONCE(events.safemode_latched, true);
        pr_info("[MSU-BOOT] stage=safemode-detected count=%u\n",
            READ_ONCE(events.volumedown_count));
    }
    return safemode;
}
