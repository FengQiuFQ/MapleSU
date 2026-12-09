"""Boot-event unit fixture; real product C, mock VFS/kernel only.

No rc file/helper is installed or run. Reset models a new boot, not a production
restart. Mock refcounts check ownership order, not real target RCU/CFI behavior.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

BRIDGE = Path(__file__).resolve().parents[1]
REPO = BRIDGE.parents[3]
CC = os.environ.get("BRIDGE_FIXTURE_CC", "C:/msys64/ucrt64/bin/gcc.exe" if os.name == "nt" else "gcc")
# Windows is LLP64; keep this mocked-kernel executable below 4 GiB so the
# production ARM64 unsigned-long PC assignment retains its full host address.
# Target ABI/CFI compatibility remains a separate native build check.
HOST_FLAGS = (["-Wno-pointer-to-int-cast", "-Wl,--image-base,0x400000,--disable-dynamicbase"]
              if os.name == "nt" else [])
DEFINITIONS = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
/* Keep every original condition; terminate without the Windows CRT dialog. */
#undef assert
#define assert(expression) do { if (!(expression)) { \
    fprintf(stderr, "fixture assertion line %d: %s\n", __LINE__, #expression); \
    exit(EXIT_FAILURE); \
} } while (0)
#ifndef EWOULDBLOCK
#define EWOULDBLOCK EAGAIN
#endif
#ifndef ENODATA
#define ENODATA 61
#endif
#ifndef ESTALE
#define ESTALE 116
#endif
#define EIOCBQUEUED 529
#define CONFIG_ARM64 1
#define __user
#define asmlinkage
#define S64_MAX INT64_MAX
#define FMODE_READ 1
#define FMODE_WRITE 2
#define S_ISREG(x) (((x) & 0170000) == 0100000)
#define S_IWGRP 0020
#define S_IWOTH 0002
#define GLOBAL_ROOT_UID 0
#define uid_eq(x, y) ((x) == (y))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define smp_store_release(p, v) (*(p) = (v))
#define smp_load_acquire(p) (*(p))
#define min(a, b) ((a) < (b) ? (a) : (b))
#define cmpxchg(p, from, to) ({ int old_value = *(p); if (old_value == (from)) *(p) = (to); old_value; })
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define ERR_PTR(error) ((void *)(intptr_t)(error))
#define PTR_ERR(p) ((intptr_t)(p))
#define GFP_KERNEL 0
#define O_RDONLY 0
#define O_CLOEXEC 1
#define O_NOFOLLOW 2
#define O_NONBLOCK 4
#define O_DIRECTORY 8
#define S_ISDIR(x) (((x) & 0170000) == 0040000)
#define __used __attribute__((used))
#define __section(name) __attribute__((section(name)))
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int64_t loff_t;
struct task_struct { int pid, refs; } init_task = {1, 1}, other_task = {2, 1};
struct task_struct *fixture_current = &init_task;
#define current fixture_current
int task_pid_nr(struct task_struct *task) { return task->pid; }
struct task_struct *get_task_struct(struct task_struct *task) { ++task->refs; return task; }
void put_task_struct(struct task_struct *task) { assert(task && task->refs > 1); --task->refs; }
struct module { int refs; } bridge_module, fs_module;
#define THIS_MODULE (&bridge_module)
int deny_file_ref, module_get_calls;
bool try_module_get(struct module *module) {
    if (!module) return true;
    ++module_get_calls;
    if (deny_file_ref && module_get_calls == 2) return false;
    ++module->refs; return true;
}
void module_put(struct module *module) { if (module) { assert(module->refs > 0); --module->refs; } }
struct mutex { int held; };
#define DEFINE_MUTEX(name) struct mutex name = {0}
void mutex_lock(struct mutex *lock) { assert(!lock->held); lock->held = 1; }
void mutex_unlock(struct mutex *lock) { assert(lock->held); lock->held = 0; }
struct cred { int euid; } file_cred;
struct inode { unsigned int i_mode; int i_uid; loff_t size; unsigned int i_nlink; } rc_inode;
struct path { const char *name; };
struct file;
struct kiocb;
struct iov_iter { char *buffer; size_t count, used; };
struct file_operations {
    struct module *owner;
    ssize_t (*read)(struct file *, char *, size_t, loff_t *);
    ssize_t (*read_iter)(struct kiocb *, struct iov_iter *);
    int (*release)(struct inode *, struct file *);
};
struct file {
    unsigned int f_mode;
    int refs;
    const struct cred *f_cred;
    struct path f_path;
    const struct file_operations *f_op;
    struct inode *inode;
    loff_t f_pos;
} rc_file;
struct kiocb { struct file *ki_filp; loff_t ki_pos; void (*ki_complete)(void); int ki_flags; };
#define IOCB_NOWAIT 1
bool is_sync_kiocb(struct kiocb *request) { return !request->ki_complete; }
struct inode *file_inode(struct file *file) { return file->inode; }
#define MSU_DYN_FIELD(object, type, member) ((object)->member)
#define f_count refs
#define i_size size
long atomic_long_read(const int *value) { return *value; }
struct inode *msu_dynamic_file_inode(struct file *file) { return file_inode(file); }
void msu_dynamic_get_task_struct(struct task_struct *task) { get_task_struct(task); }
void msu_dynamic_put_task_struct(struct task_struct *task) { put_task_struct(task); }
bool msu_runtime_layout_ready(void) { return true; }
static const char module_bytes[] = "\non boot\n    write /dev/kmsg FIXTURE_MODULE_RC\n";
static bool module_enabled;
static int module_opens, module_reads;
static struct inode metadata_inode, module_inode;
static struct file metadata_file, module_file;
static struct file *fd_files[16];
static int fget_calls, fput_calls;
extern int atomic_context, irq_off;
struct file *fget(unsigned int fd) {
    ++fget_calls;
    struct file *file = fd < 16 ? fd_files[fd] : NULL;
    if (file) ++file->refs;
    return file;
}
struct file *filp_open(const char *path, int flags, int mode) {
    (void)flags; (void)mode; assert(!atomic_context && !irq_off);
    if (!module_enabled) return ERR_PTR(-ENOENT);
    struct file *file = NULL;
    if (!strcmp(path, "/metadata") || !strcmp(path, "/metadata/maplesu")) file = &metadata_file;
    if (!strcmp(path, "/metadata/maplesu/modules.rc")) file = &module_file;
    if (!file) return ERR_PTR(-ENOENT);
    ++module_opens; ++file->refs; return file;
}
void fput(struct file *file) { assert(file && file->refs > 0); --file->refs; ++fput_calls; }
void *kvmalloc(size_t bytes, int flags) { (void)flags; return malloc(bytes); }
void kvfree(void *pointer) { free(pointer); }
ssize_t kernel_read(struct file *file, void *buffer, size_t bytes, loff_t *position) {
    assert(file == &module_file && file->refs == 1 && !atomic_context && !irq_off);
    ++module_reads;
    size_t count = min(bytes, sizeof module_bytes - 1 - (size_t)*position);
    memcpy(buffer, module_bytes + *position, count); *position += (loff_t)count;
    return (ssize_t)count;
}
#include <stdarg.h>
static char diagnostic_text[32768];
static size_t diagnostic_used;
static void fixture_diagnostic(const char *format, ...) {
    va_list arguments; va_start(arguments, format);
    int written = vsnprintf(diagnostic_text + diagnostic_used,
        sizeof(diagnostic_text) - diagnostic_used, format, arguments);
    va_end(arguments);
    assert(written >= 0 && (size_t)written < sizeof(diagnostic_text) - diagnostic_used);
    diagnostic_used += (size_t)written;
}
static int __attribute__((unused)) diagnostic_count(const char *text) {
    int count = 0; const char *at = diagnostic_text;
    while ((at = strstr(at, text))) { ++count; at += strlen(text); }
    return count;
}
#define pr_info(...) fixture_diagnostic(__VA_ARGS__)
#define pr_warn(...) fixture_diagnostic(__VA_ARGS__)
int preinit_releases;
void msu_preinit_release(void) { ++preinit_releases; }
int file_count(struct file *file) { return file->refs; }
loff_t i_size_read(struct inode *inode) { return inode->size; }
const struct file_operations *fops_get(const struct file_operations *ops) {
    return try_module_get(ops->owner) ? ops : NULL;
}
void fops_put(const struct file_operations *ops) { module_put(ops->owner); }
int path_error;
char *d_path(const struct path *path, char *buffer, int bytes) {
    if (path_error) return (char *)(intptr_t)-EIO;
    int length = snprintf(buffer, (size_t)bytes, "%s", path->name);
    assert(length >= 0 && length < bytes); return buffer;
}
size_t copy_limit = SIZE_MAX;
size_t copy_to_user(char *to, const char *from, size_t bytes) {
    size_t copied = min(bytes, copy_limit); memcpy(to, from, copied); return bytes - copied;
}
static long copy_from_error, copy_to_error;
static int copy_from_calls, copy_to_calls;
long copy_from_user_nofault(void *to, const void *from, size_t bytes) {
    ++copy_from_calls; if (copy_from_error) return copy_from_error;
    memcpy(to, from, bytes); return 0;
}
long copy_to_user_nofault(void *to, const void *from, size_t bytes) {
    ++copy_to_calls; if (copy_to_error) return copy_to_error;
    memcpy(to, from, bytes); return 0;
}
size_t iov_iter_count(struct iov_iter *to) { return to->count; }
size_t copy_to_iter(const char *from, size_t bytes, struct iov_iter *to) {
    size_t copied = min(min(bytes, to->count), copy_limit);
    memcpy(to->buffer + to->used, from, copied); to->used += copied; to->count -= copied; return copied;
}
void memzero_explicit(void *value, size_t bytes) {
    volatile unsigned char *p = value; while (bytes--) *p++ = 0;
}
struct pt_regs { uintptr_t regs[31], pc; };
/* A mocked syscall boundary, not the target's native struct stat ABI. */
struct stat { loff_t st_size; };
#define args regs
uintptr_t regs_get_kernel_argument(struct pt_regs *regs, unsigned int n) { return regs->args[n]; }
struct kprobe { const char *symbol_name; int (*pre_handler)(struct kprobe *, struct pt_regs *); };
int probe_error, second_probe_error, registrations, removals, atomic_context, irq_off;
static struct kprobe *registered_probes[2];
static struct kprobe *stat_probe(void) {
    for (size_t i = 0; i < 2; ++i)
        if (registered_probes[i] && !strcmp(registered_probes[i]->symbol_name, "__arm64_sys_newfstat"))
            return registered_probes[i];
    return NULL;
}
bool in_task(void) { return true; }
int in_atomic(void) { return atomic_context; }
int irqs_disabled(void) { return irq_off; }
int register_kprobe(struct kprobe *probe) {
    assert(!strcmp(probe->symbol_name, "vfs_read") || !strcmp(probe->symbol_name, "__arm64_sys_newfstat"));
#if MSU_BOOT_EVENTS_RAW_RESIDENT
    assert(bridge_module.refs == 0);
#else
    assert(bridge_module.refs == 1);
#endif
    ++registrations;
    if (probe_error) return probe_error;
    if (registrations == 2 && second_probe_error) return second_probe_error;
    for (size_t i = 0; i < 2; ++i) if (!registered_probes[i]) {
        registered_probes[i] = probe; return 0;
    }
    assert(false); return -ENOSPC;
}
void unregister_kprobe(struct kprobe *probe) {
    assert(!atomic_context && !irq_off);
#if !MSU_BOOT_EVENTS_RAW_RESIDENT
    assert(bridge_module.refs >= 1);
#endif
    bool found = false;
    for (size_t i = 0; i < 2; ++i) if (registered_probes[i] == probe) {
        registered_probes[i] = NULL; found = true;
    }
    assert(found); ++removals;
}
static long stat_error;
static bool stat_nested, stat_size_override;
static loff_t stat_size;
static int stat_calls, stat_nested_calls;
asmlinkage long __arm64_sys_newfstat(const struct pt_regs *regs) {
    ++stat_calls;
    if (stat_nested && stat_probe()) {
        struct pt_regs entry = {.regs = {(uintptr_t)regs}};
        ++stat_nested_calls;
        assert(stat_probe()->pre_handler(stat_probe(), &entry) == 0 && !entry.pc);
    }
    if (stat_error) return stat_error;
    unsigned int fd = (unsigned int)regs->regs[0];
    struct file *file = fd < 16 ? fd_files[fd] : NULL;
    struct stat *value = (struct stat *)regs->regs[1];
    if (!file) return -EBADF;
    if (!value) return -EFAULT;
    value->st_size = stat_size_override ? stat_size : file->inode->size;
    return 0;
}
struct work_struct { void (*func)(struct work_struct *); bool pending; };
#define DECLARE_WORK(name, callback) struct work_struct name = {.func = callback}
struct work_struct *queued_work;
struct mutex *work_excluded_mutex;
int work_schedules, work_runs, work_cancels;
bool run_work_during_cancel;
bool schedule_work(struct work_struct *work) {
    if (work->pending) return false;
    assert(!queued_work); work->pending = true; queued_work = work; ++work_schedules; return true;
}
bool cancel_work_sync(struct work_struct *work) {
    assert(!work_excluded_mutex->held && !atomic_context && !irq_off);
    ++work_cancels;
    if (!work->pending) return false;
    assert(queued_work == work); queued_work = NULL; work->pending = false;
    /* Model the worker winning dispatch before cancellation can take effect. */
    if (run_work_during_cancel) { ++work_runs; work->func(work); return false; }
    return true;
}
void run_queued_work(void) {
    struct work_struct *work = queued_work;
    if (!work) return;
    assert(!work_excluded_mutex->held && !atomic_context && !irq_off);
    queued_work = NULL; work->pending = false; ++work_runs; work->func(work);
}
ssize_t vfs_read(struct file *file, char *buffer, size_t bytes, loff_t *position) {
    return file->f_op->read(file, buffer, bytes, position);
}
"""
CASES = r"""
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "boot events fixture line %d: %s\n", __LINE__, #x); return 1; } } while (0)
static const char original_bytes[] = "ORIGINAL-RC\n";
struct file_operations native_ops;
loff_t position;
ssize_t native_error;
int release_calls, native_calls, use_nested_iter;
size_t native_chunk;
int native_release(struct inode *inode, struct file *file) {
    (void)inode; (void)file; assert(fs_module.refs == 1); ++release_calls; return -EIO;
}
ssize_t native_iter(struct kiocb *request, struct iov_iter *to) {
    ++native_calls;
    if (!is_sync_kiocb(request) || (request->ki_flags & IOCB_NOWAIT)) assert(!event_io.held);
    if (native_error) return native_error;
    if (request->ki_pos < 0) return -EINVAL;
    if (request->ki_pos >= (loff_t)(sizeof original_bytes - 1)) return 0;
    size_t bytes = min(to->count, (sizeof original_bytes - 1) - (size_t)request->ki_pos);
    bytes = min(bytes, native_chunk);
    memcpy(to->buffer + to->used, original_bytes + request->ki_pos, bytes);
    to->used += bytes; to->count -= bytes; request->ki_pos += bytes; return (ssize_t)bytes;
}
ssize_t native_read(struct file *file, char *buffer, size_t count, loff_t *offset) {
    if (use_nested_iter) {
        struct kiocb request = {file, *offset, NULL, 0}; struct iov_iter to = {buffer, count, 0};
        ssize_t result = file->f_op->read_iter(&request, &to); *offset = request.ki_pos; return result;
    }
    ++native_calls;
    if (native_error) return native_error;
    if (*offset < 0) return -EINVAL;
    if (*offset >= (loff_t)(sizeof original_bytes - 1)) return 0;
    size_t bytes = min(count, (sizeof original_bytes - 1) - (size_t)*offset);
    bytes = min(bytes, native_chunk); memcpy(buffer, original_bytes + *offset, bytes);
    *offset += bytes; return (ssize_t)bytes;
}
static void reset_boot(bool iter) {
    assert(!queued_work && !event_lifecycle.held && !event_io.held);
    diagnostic_used = 0; diagnostic_text[0] = 0;
    memset(&events, 0, sizeof events);
    events.probe.symbol_name = "vfs_read"; events.probe.pre_handler = boot_read_pre;
#if FIXTURE_HAS_STAT_PROBE
    events.stat_probe.symbol_name = "__arm64_sys_newfstat"; events.stat_probe.pre_handler = boot_read_pre;
#endif
    event_lifecycle.held = event_io.held = 0;
    work_excluded_mutex = &event_lifecycle;
    bridge_module.refs = 0; fs_module.refs = 1; init_task.refs = other_task.refs = 1;
    fixture_current = &init_task; deny_file_ref = module_get_calls = 0;
    probe_error = second_probe_error = registrations = removals = atomic_context = irq_off = path_error = 0;
    memset(registered_probes, 0, sizeof registered_probes);
    release_calls = native_calls = use_nested_iter = 0;
    work_schedules = work_runs = work_cancels = 0;
    run_work_during_cancel = false;
    copy_limit = native_chunk = SIZE_MAX; native_error = 0; position = 0;
    rc_inode.i_mode = 0100644; rc_inode.i_uid = file_cred.euid = 0;
    rc_inode.size = sizeof original_bytes - 1;
    native_ops = (struct file_operations){&fs_module, iter ? NULL : native_read, native_iter, native_release};
    rc_file = (struct file){FMODE_READ, 1, &file_cred, {"/system/etc/init/hw/init.rc"}, &native_ops, &rc_inode, 0};
    memset(fd_files, 0, sizeof fd_files); fd_files[7] = &rc_file;
    fget_calls = fput_calls = stat_calls = stat_nested_calls = copy_from_calls = copy_to_calls = 0;
    copy_from_error = copy_to_error = stat_error = 0;
    stat_nested = stat_size_override = module_enabled = false; stat_size = 0;
    module_opens = module_reads = 0;
    metadata_inode = (struct inode){0040700, 0, 0, 1};
    module_inode = (struct inode){0100600, 0, sizeof module_bytes - 1, 1};
    metadata_file = (struct file){FMODE_READ, 0, &file_cred, {"/metadata"}, NULL, &metadata_inode, 0};
    module_file = (struct file){FMODE_READ, 0, &file_cred, {"/metadata/maplesu/modules.rc"}, NULL, &module_inode, 0};
}
static struct msu_deployment_namespace_record deployment(void) {
    struct msu_deployment_namespace_record record = {
        .magic = MSU_DEPLOYMENT_NAMESPACE_MAGIC, .schema = MSU_DEPLOYMENT_NAMESPACE_SCHEMA,
        .bytes = sizeof(struct msu_deployment_namespace_record),
    };
    memcpy(record.name, "aB3dE6gH9jK2mN5p", 16); return record;
}
static int arm(void) {
    struct msu_deployment_namespace_record record = deployment();
    return msu_boot_events_start(&record);
}
static int bind_file(void) {
    struct pt_regs regs = {.regs = {(uintptr_t)&rc_file, 0, 0, (uintptr_t)&position}};
    int was_atomic = atomic_context; atomic_context = 1;
    int result = events.probe.pre_handler(&events.probe, &regs);
    atomic_context = was_atomic; return result;
}
static ssize_t read_file(char *buffer, size_t count) {
    if (rc_file.f_op->read) {
        ssize_t result = rc_file.f_op->read(&rc_file, buffer, count, &position);
        rc_file.f_pos = position; return result;
    }
    struct kiocb request = {&rc_file, position, NULL, 0}; struct iov_iter to = {buffer, count, 0};
    ssize_t result = rc_file.f_op->read_iter(&request, &to); position = request.ki_pos;
    rc_file.f_pos = position; return result;
}
static long __attribute__((unused)) fixture_fstat(unsigned int fd, struct stat *value) {
    struct pt_regs syscall = {.regs = {fd, (uintptr_t)value}};
    struct pt_regs entry = {.regs = {(uintptr_t)&syscall}};
    struct kprobe *probe = stat_probe();
    int redirect = 0, was_atomic = atomic_context;
    if (probe) {
        atomic_context = 1; redirect = probe->pre_handler(probe, &entry); atomic_context = was_atomic;
    }
    if (!redirect) return __arm64_sys_newfstat(&syscall);
    assert(redirect == 1 && entry.pc && entry.regs[0] == (uintptr_t)&syscall);
#if FIXTURE_HAS_STAT_PROBE
    assert(entry.pc == (uintptr_t)boot_fstat);
#endif
    return ((long (*)(const struct pt_regs *))entry.pc)((const struct pt_regs *)entry.regs[0]);
}
static int close_file(bool stop_before_fops_put) {
    CHECK(rc_file.refs == 1); /* Final fd ownership, after all syscall pins return. */
    CHECK(rc_file.f_op == &events.proxy && bridge_module.refs >= 1);
    CHECK(rc_file.f_op->release(&rc_inode, &rc_file) == -EIO);
    CHECK(fs_module.refs == 0 && init_task.refs == 1 && release_calls == 1);
    if (stop_before_fops_put) {
        CHECK(msu_boot_events_stop() == 0 && bridge_module.refs == 1);
        CHECK(rc_file.f_op->owner == THIS_MODULE);
    }
    fops_put(rc_file.f_op); /* The actual VFS does this after release returns. */
    CHECK(msu_boot_events_stop() == 0 && bridge_module.refs == 0);
    CHECK(removals == 2 && !events.owner && !events.rc_bytes && !queued_work);
    return 0;
}
static int check_stream(bool iter, int references) {
    reset_boot(iter); CHECK(arm() == 0 && registrations == 2 && init_task.refs == 2);
    rc_file.refs = references; /* fdget() pins a shared files table's file during read. */
    char suffix[MSU_BOOT_RC_BYTES], output[MSU_BOOT_RC_BYTES + sizeof original_bytes + 1];
    size_t suffix_bytes = events.rc_bytes, used = 0; memcpy(suffix, events.rc, suffix_bytes);
    CHECK(events.rc[0] == '\n' && strstr(events.rc, "exec u:r:init:s0 root -- /data/aB3dE6gH9jK2mN5p/init --boot-event post-fs-data"));
    CHECK(strstr(events.rc, "on nonencrypted") && strstr(events.rc, "vold.decrypt=trigger_restart_framework"));
    CHECK(strstr(events.rc, "sys.boot_completed=1") && !strstr(events.rc, "--boot-event post-mount"));
    CHECK(!strstr(events.rc, "setenforce") && !strstr(events.rc, "setprop ") && !strstr(events.rc, "daemon"));
    CHECK(bind_file() == 0 && rc_file.f_op == &events.proxy && bridge_module.refs == 2 && fs_module.refs == 1);
    CHECK(events.registered && removals == 0);
    run_queued_work();
    CHECK(removals == 1 && !events.registered && work_schedules == 1 && work_runs == 1);
    CHECK(events.registration_ref && bridge_module.refs == 2 && !queued_work);
    CHECK(msu_boot_events_stop() == -EBUSY && removals == 2 && bridge_module.refs == 2);
    native_chunk = 3;
    for (;;) {
        ssize_t got = read_file(output + used, 5);
        CHECK(got >= 0 && got <= 5);
        if (!got) break;
        used += (size_t)got; CHECK(used <= sizeof output);
    }
    CHECK(used == sizeof original_bytes - 1 + suffix_bytes);
    CHECK(!memcmp(output, original_bytes, sizeof original_bytes - 1));
    CHECK(!memcmp(output + sizeof original_bytes - 1, suffix, suffix_bytes));
    CHECK(position == (loff_t)used && events.emitted == suffix_bytes);
    CHECK(read_file(output, sizeof output) == 0);
    CHECK(rc_file.refs == references); /* Proxy ownership must not consume fdget's pin. */
    if (references == 2) --rc_file.refs; /* fdput() returns the transient syscall pin. */
    CHECK(close_file(iter) == 0);
    CHECK(arm() == -EALREADY); /* A published proxy is never reused. */
    return 0;
}
static int check_stop_pending_work(bool iter) {
    reset_boot(iter); CHECK(arm() == 0 && bind_file() == 0);
    CHECK(queued_work && work_schedules == 1 && !work_runs);
    CHECK(msu_boot_events_stop() == -EBUSY && removals == 2 && !events.registered);
    CHECK(!queued_work && work_cancels == 1 && !work_runs && bridge_module.refs == 2);
    CHECK(rc_file.f_op == &events.proxy && events.registration_ref && events.state == EVENTS_BOUND);
    run_queued_work(); CHECK(removals == 2 && !work_runs);
    CHECK(close_file(false) == 0);
    reset_boot(iter); CHECK(arm() == 0 && bind_file() == 0);
    run_work_during_cancel = true;
    CHECK(msu_boot_events_stop() == -EBUSY && removals == 2 && !events.registered);
    CHECK(!queued_work && work_cancels == 1 && work_runs == 1 && bridge_module.refs == 2);
    CHECK(close_file(true) == 0);
    reset_boot(iter); CHECK(arm() == 0);
    CHECK(msu_boot_events_stop() == 0 && removals == 2 && !queued_work && !work_schedules);
    CHECK(bridge_module.refs == 0 && init_task.refs == 1);
    return 0;
}
static int check_failures(bool iter) {
    reset_boot(iter); CHECK(arm() == 0 && bind_file() == 0);
    char bytes[MSU_BOOT_RC_BYTES]; ssize_t got = read_file(bytes, sizeof bytes);
    CHECK(got == (ssize_t)(sizeof original_bytes - 1) && events.emitted == 0);
    native_error = -EIO;
    CHECK(read_file(bytes, sizeof bytes) == -EIO && !events.emitted);
    native_error = 0;
    CHECK(read_file(bytes, 0) == 0 && !events.emitted);
    copy_limit = 3; CHECK(read_file(bytes, 9) == 3 && events.emitted == 3);
    CHECK(!memcmp(bytes, events.rc, 3));
    copy_limit = 0; CHECK(read_file(bytes, 9) == -EFAULT && events.emitted == 3);
    copy_limit = SIZE_MAX; CHECK(read_file(bytes, 9) == 9 && events.emitted == 12);
    CHECK(!memcmp(bytes, events.rc + 3, 9));
    position = 0; CHECK(read_file(bytes, 2) == 2 && !events.linear);
    CHECK(close_file(false) == 0);
    reset_boot(iter); rc_file.refs = 2; CHECK(arm() == 0 && bind_file() == 0);
    fixture_current = &other_task;
    CHECK(read_file(bytes, sizeof bytes) == (ssize_t)(sizeof original_bytes - 1) && !events.linear && !events.emitted);
    fixture_current = &init_task; CHECK(read_file(bytes, sizeof bytes) == 0);
    CHECK(rc_file.refs == 2); --rc_file.refs;
    CHECK(close_file(false) == 0);
    return 0;
}
static int check_observations(bool iter) {
    reset_boot(iter); CHECK(arm() == 0);
    CHECK(diagnostic_count("stage=armed ") == 1);
    CHECK(diagnostic_count("stage=bound ") == 0);
    CHECK(strstr(events.rc, "write /dev/kmsg \"MSU_BOOT_ACTION post-fs-data\"\n    exec u:r:init:s0 root --"));
    CHECK(events.rc_bytes < sizeof(events.rc));
    CHECK(bind_file() == 0); run_queued_work();
    CHECK(diagnostic_count("stage=bound ") == 1);
    CHECK(diagnostic_count("stage=base-copied ") == 0);
    char bytes[MSU_BOOT_RC_BYTES];
    CHECK(read_file(bytes, sizeof bytes) == (ssize_t)(sizeof original_bytes - 1));
    copy_limit = 3; CHECK(read_file(bytes, 7) == 3);
    CHECK(diagnostic_count("stage=base-copied ") == 0);
    copy_limit = 0; CHECK(read_file(bytes, 7) == -EFAULT);
    CHECK(diagnostic_count("stage=base-copied ") == 0);
    copy_limit = SIZE_MAX;
    for (;;) { ssize_t got = read_file(bytes, 7); CHECK(got >= 0); if (!got) break; }
    CHECK(diagnostic_count("stage=base-copied ") == 1);
    CHECK(read_file(bytes, sizeof bytes) == 0);
    CHECK(diagnostic_count("stage=base-copied ") == 1);
    CHECK(close_file(false) == 0);
    CHECK(diagnostic_count("stage=incomplete ") == 0);

    reset_boot(iter); CHECK(arm() == 0 && bind_file() == 0); run_queued_work();
    CHECK(read_file(bytes, sizeof bytes) == (ssize_t)(sizeof original_bytes - 1));
    copy_limit = 3; CHECK(read_file(bytes, 7) == 3);
    position = 0; CHECK(read_file(bytes, 1) == 1 && !events.linear);
    CHECK(close_file(false) == 0);
    CHECK(diagnostic_count("stage=incomplete ") == 1);
    CHECK(diagnostic_count("stage=base-copied ") == 0);
    CHECK(strstr(diagnostic_text, "stage=incomplete copied=3 "));

    reset_boot(iter); probe_error = -EPERM;
    CHECK(arm() == -EPERM);
    CHECK(diagnostic_count("stage=armed ") == 0);
    CHECK(diagnostic_count("stage=bound ") == 0);
    CHECK(diagnostic_count("stage=base-copied ") == 0);
    return 0;
}

static void completed(void) {}
int main(void) {
    CHECK(check_observations(false) == 0 && check_observations(true) == 0);
    CHECK(check_stream(false, 1) == 0 && check_stream(true, 1) == 0);
    CHECK(check_stream(false, 2) == 0 && check_stream(true, 2) == 0);
    CHECK(check_stop_pending_work(false) == 0 && check_stop_pending_work(true) == 0);
    CHECK(check_failures(false) == 0 && check_failures(true) == 0);
    for (int which = 0; which < 8; ++which) {
        reset_boot(false); CHECK(arm() == 0);
        switch (which) {
        case 0: rc_file.f_path.name = "/system/etc/init/hw/init.rc.extra"; break;
        case 1: rc_inode.i_uid = 1000; break;
        case 2: rc_inode.i_mode |= S_IWGRP; break;
        case 3: file_cred.euid = 1000; break;
        case 4: rc_file.f_mode |= FMODE_WRITE; break;
        case 5: position = 1; break;
        case 6: path_error = 1; break;
        case 7: fixture_current = &other_task; break;
        }
        CHECK(bind_file() == 0 && rc_file.f_op == &native_ops && events.state == EVENTS_ARMED && !queued_work);
        fixture_current = &init_task; CHECK(msu_boot_events_stop() == 0 && bridge_module.refs == 0);
    }
    reset_boot(false); struct msu_deployment_namespace_record record = deployment();
    CHECK(msu_boot_events_start(NULL) == -EINVAL && !registrations);
    record.bytes = 0; CHECK(msu_boot_events_start(&record) == -EINVAL && !registrations);
    record = deployment(); record.name[0] = '/';
    CHECK(msu_boot_events_start(&record) == -EINVAL && !registrations);
    reset_boot(false); probe_error = -EPERM;
    CHECK(arm() == -EPERM && !events.owner && !events.rc_bytes && bridge_module.refs == 0 && init_task.refs == 1 && !queued_work);
    reset_boot(false); CHECK(arm() == 0); deny_file_ref = 1;
    CHECK(bind_file() == 0 && rc_file.f_op == &native_ops && bridge_module.refs == 1 && fs_module.refs == 1 && !queued_work);
    CHECK(msu_boot_events_stop() == 0 && bridge_module.refs == 0);
    reset_boot(false); CHECK(arm() == 0 && bind_file() == 0); use_nested_iter = 1;
    char output[64]; CHECK(rc_file.f_op->read_iter == native_iter);
    CHECK(read_file(output, sizeof output) == (ssize_t)(sizeof original_bytes - 1));
    CHECK(close_file(false) == 0);
    reset_boot(true); CHECK(arm() == 0 && bind_file() == 0);
    struct kiocb request = {&rc_file, 0, completed, 0}; struct iov_iter to = {output, sizeof output, 0};
    native_error = -EIOCBQUEUED; CHECK(rc_file.f_op->read_iter(&request, &to) == -EIOCBQUEUED);
    CHECK(!events.linear && !events.emitted);
    native_error = -EAGAIN; request.ki_complete = NULL; request.ki_flags = IOCB_NOWAIT;
    CHECK(rc_file.f_op->read_iter(&request, &to) == -EAGAIN && !events.emitted);
    CHECK(close_file(true) == 0);
    return 0;
}
"""


class BootEventsChecks(unittest.TestCase):
    def test_native_stream_and_lifetime_fixture(self):
        originals = {BRIDGE / name: (BRIDGE / name).read_bytes() for name in ("boot_events.c", "boot_events.h")}
        headers = {}
        for name in ("manager_deployment_namespace.h", "manager_claim_loader.h"):
            path = REPO / "runtime/ultra/identity/kernel" / name
            data = path.read_bytes()
            headers[name] = data
            originals[path] = data
        with tempfile.TemporaryDirectory(prefix="bridge-boot-events-") as directory:
            output = Path(directory)
            for header in ("cred", "dcache", "err", "fs", "file", "fcntl", "slab", "irqflags", "kernel", "kprobes", "limits", "module",
                           "mutex", "pid", "preempt", "sched", "sched/task", "string", "uaccess", "uio", "workqueue"):
                path = output / "linux" / (header + ".h")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("/* kernel mock declarations preincluded */\n")
            for name in ("ptrace", "stat"):
                path = output / "asm" / (name + ".h")
                path.parent.mkdir(exist_ok=True)
                path.write_text("/* ARM64 syscall boundary mocked */\n")
            (output / "manager_dynamic_layout.h").write_text("/* focused dynamic field fixture */\n")
            (output / "preinit.h").write_text("void msu_preinit_release(void);\n")
            for name in ("boot_events.c", "boot_events.h"):
                (output / name).write_bytes(originals[BRIDGE / name])
            for name, data in headers.items():
                (output / name).write_bytes(data)
            source = output / "fixture.c"
            source.write_text('#define FIXTURE_HAS_STAT_PROBE 1\n' + DEFINITIONS + '\n#include "boot_events.c"\n' + CASES)
            binary = output / "fixture.exe"
            environment = dict(os.environ)
            if os.name == "nt":
                environment["PATH"] = str(Path(CC).resolve().parent) + os.pathsep + environment.get("PATH", "")
            subprocess.run([CC, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-UNDEBUG", *HOST_FLAGS,
                            "-I" + str(output), str(source), "-o", str(binary)], check=True, timeout=25, env=environment)
            subprocess.run([str(binary)], check=True, timeout=5, env=environment)
        for path, data in originals.items():
            self.assertEqual(path.read_bytes(), data, "input changed: " + str(path))


if __name__ == "__main__":
    unittest.main()
