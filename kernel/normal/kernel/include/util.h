#ifndef __KSU_H_UTIL
#define __KSU_H_UTIL

#include "linux/fdtable.h" // IWYU pragma: keep
#include <linux/version.h>
#include <linux/syscalls.h>
#include <linux/namei.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/cred.h>
#include <linux/mm.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>

#include "arch.h"

#if defined(__aarch64__)
#define KSU_SYS_PREFIX(name) __arm64_sys_##name
#elif defined(__x86_64__)
#define KSU_SYS_PREFIX(name) __x64_sys_##name
#elif defined(__riscv)
#define KSU_SYS_PREFIX(name) __riscv_sys_##name
#else // wire up your arch here.
static_assert(1 == 0, "Unsupported architecture!");
#define KSU_SYS_PREFIX(name) sys_##name
#endif

/**
 * ksyscall: call syscalls from kernelspace
 * - tries to copy unistd's syscall()
 *
 * usage: ksyscall(close, fd);
 */
#define __ksyscall(name, a, b, c, d, e, f)                                                                             \
    ({                                                                                                                 \
        extern long KSU_SYS_PREFIX(name)(const struct pt_regs *);                                                      \
        struct pt_regs __ksu_regs = { 0 };                                                                             \
        PT_REGS_SYSCALL_PARM1(&__ksu_regs) = (unsigned long)(a);                                                       \
        PT_REGS_PARM2(&__ksu_regs) = (unsigned long)(b);                                                               \
        PT_REGS_PARM3(&__ksu_regs) = (unsigned long)(c);                                                               \
        PT_REGS_SYSCALL_PARM4(&__ksu_regs) = (unsigned long)(d);                                                       \
        PT_REGS_PARM5(&__ksu_regs) = (unsigned long)(e);                                                               \
        PT_REGS_PARM6(&__ksu_regs) = (unsigned long)(f);                                                               \
        (long)KSU_SYS_PREFIX(name)(&__ksu_regs);                                                                       \
    })

// https://elixir.bootlin.com/musl/v1.2.6/source/src/internal/syscall.h#L45
#define ksyscall_0(name) __ksyscall(name, 0, 0, 0, 0, 0, 0)
#define ksyscall_1(name, a) __ksyscall(name, a, 0, 0, 0, 0, 0)
#define ksyscall_2(name, a, b) __ksyscall(name, a, b, 0, 0, 0, 0)
#define ksyscall_3(name, a, b, c) __ksyscall(name, a, b, c, 0, 0, 0)
#define ksyscall_4(name, a, b, c, d) __ksyscall(name, a, b, c, d, 0, 0)
#define ksyscall_5(name, a, b, c, d, e) __ksyscall(name, a, b, c, d, e, 0)
#define ksyscall_6(name, a, b, c, d, e, f) __ksyscall(name, a, b, c, d, e, f)

#define __ksyscall_arg_n(_1, _2, _3, _4, _5, _6, _7, N, ...) N
#define __ksyscall_count_args(...) __ksyscall_arg_n(__VA_ARGS__, 6, 5, 4, 3, 2, 1, 0)
#define __ksyscall_concat(a, b) a##b
#define __ksyscall_exp(func, arg) __ksyscall_concat(func, arg)
#define ksyscall(...) __ksyscall_exp(ksyscall_, __ksyscall_count_args(__VA_ARGS__))(__VA_ARGS__)

static inline void __user *userspace_stack_buffer(const void *d, size_t len)
{
    // To avoid having to mmap a page in userspace, just write below the stack
    // pointer, preserving any top-byte tag without arithmetic borrow.
    unsigned long raw_sp = current_user_stack_pointer();
    unsigned long untagged_sp = (unsigned long)untagged_addr(raw_sp);
    char __user *p;

    if (!untagged_sp || untagged_sp <= len || (untagged_sp & (1UL << 55)))
        return NULL;
    p = (char __user *)(raw_sp - len);

    return copy_to_user(p, d, len) ? NULL : p;
}

#define ksu_close_fd(fd) ({ ksyscall(close, fd); })

static inline struct file *ksu_filp_open_nonotify(const char *path, int flags)
{
    struct path p;
    struct file *f;
    int ret;
    ret = kern_path(path, (flags & O_NOFOLLOW) ? 0 : LOOKUP_FOLLOW, &p);
    if (ret) {
        return ERR_PTR(ret);
    }

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
    f = dentry_open_nonotify(&p, flags, current_cred());
#else
    f = dentry_open(&p, flags | __FMODE_NONOTIFY, current_cred());
#endif

    path_put(&p);
    return f;
}

static inline bool ksu_can_retry_untagged(unsigned long addr)
{
    if (addr & (1UL << 55))
        return false;
#if defined(CONFIG_ARM64) && defined(TIF_TAGGED_ADDR)
    if (test_thread_flag(TIF_TAGGED_ADDR))
        return false;
#endif
    return (unsigned long)untagged_addr(addr) != addr;
}

static inline long ksu_strncpy_from_user_retry(char *dst, const char __user *src, long count)
{
    long ret;

    if (unlikely(!src))
        return -EFAULT;
    ret = strncpy_from_user(dst, src, count);
    if (ret >= 0)
        return ret;
    if (ksu_can_retry_untagged((unsigned long)src)) {
        const char __user *untagged = (const char __user *)untagged_addr((unsigned long)src);
        ret = strncpy_from_user(dst, untagged, count);
    }
    return ret;
}

static inline unsigned long ksu_copy_from_user_retry(void *to, const void __user *from, unsigned long n)
{
    unsigned long rem;

    if (unlikely(!from))
        return n ? n : 1;
    rem = copy_from_user(to, from, n);
    if (!rem || rem < n)
        return rem;
    if (ksu_can_retry_untagged((unsigned long)from)) {
        const void __user *untagged = (const void __user *)untagged_addr((unsigned long)from);
        rem = copy_from_user(to, untagged, n);
    }
    return rem;
}

static inline unsigned long ksu_copy_to_user_retry(void __user *to, const void *from, unsigned long n)
{
    unsigned long rem;

    if (unlikely(!to))
        return n ? n : 1;
    rem = copy_to_user(to, from, n);
    if (!rem || rem < n)
        return rem;
    if (ksu_can_retry_untagged((unsigned long)to)) {
        void __user *untagged = (void __user *)untagged_addr((unsigned long)to);
        rem = copy_to_user(untagged, from, n);
    }
    return rem;
}

#endif
