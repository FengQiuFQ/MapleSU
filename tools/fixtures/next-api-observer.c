#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#ifdef __BIONIC__
#define PTRACE_REQUEST int
#else
#define PTRACE_REQUEST enum __ptrace_request
#endif

static __thread int logging;
static void event(const char *format, ...) {
    if (logging) return;
    logging = 1;
    int saved = errno;
    char line[768];
    int prefix = snprintf(line, sizeof(line), "[DEBUG-zn-api] pid=%d ", getpid());
    va_list args;
    va_start(args, format);
    int length = vsnprintf(line + prefix, sizeof(line) - (size_t)prefix, format, args);
    va_end(args);
    if (length > 0) {
        size_t size = (size_t)prefix + (size_t)length;
        if (size >= sizeof(line)) size = sizeof(line) - 1;
        line[size++] = '\n';
        const char *path = getenv("MAPLESU_NEXT_API_LOG");
        int fd = path && *path ? (int)syscall(SYS_openat, AT_FDCWD, path,
                O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600) : -1;
        syscall(SYS_write, fd >= 0 ? fd : STDERR_FILENO, line, size);
        if (fd >= 0) syscall(SYS_close, fd);
    }
    errno = saved;
    logging = 0;
}

__attribute__((constructor)) static void observer_loaded(void) {
    event("observer loaded; native return values and errno preserved");
}

long ptrace(PTRACE_REQUEST request, ...) {
    int incoming = errno;
    va_list args;
    va_start(args, request);
    pid_t pid = va_arg(args, pid_t);
    void *address = va_arg(args, void *);
    void *data = va_arg(args, void *);
    va_end(args);
    long (*original)(PTRACE_REQUEST, ...) = dlsym(RTLD_NEXT, "ptrace");
    errno = incoming;
    long result = original(request, pid, address, data);
    int saved = errno;
    event("ptrace req=%u target=%d addr=%p data=%p result=%ld errno=%d",
          (unsigned)request, pid, address, data, result, saved);
#ifdef __aarch64__
    if ((request == PTRACE_GETREGSET || request == PTRACE_SETREGSET) && result == 0 &&
        address == (void *)1 && data) {
        const struct iovec *iov = data;
        if (iov->iov_base && iov->iov_len == 272) {
            const uint64_t *regs = iov->iov_base;
            event("registers req=%u bytes=%zu x0=%lld x8=%llu pc=%llx sp=%llx",
                  (unsigned)request, iov->iov_len, (long long)regs[0],
                  (unsigned long long)regs[8], (unsigned long long)regs[32],
                  (unsigned long long)regs[31]);
        }
    }
#endif
    errno = saved;
    return result;
}

#define VM_OBSERVER(name) \
ssize_t name(pid_t pid, const struct iovec *local, unsigned long local_count, \
             const struct iovec *remote, unsigned long remote_count, unsigned long flags) { \
    int incoming = errno; \
    ssize_t (*original)(pid_t, const struct iovec *, unsigned long, const struct iovec *, unsigned long, unsigned long) = dlsym(RTLD_NEXT, #name); \
    errno = incoming; \
    ssize_t result = original(pid, local, local_count, remote, remote_count, flags); \
    int saved = errno; \
    event(#name " target=%d remote=%p size=%zu count=%lu result=%zd errno=%d", \
          pid, remote_count ? remote[0].iov_base : NULL, \
          remote_count ? remote[0].iov_len : 0, remote_count, result, saved); \
    errno = saved; \
    return result; \
}
VM_OBSERVER(process_vm_readv)
VM_OBSERVER(process_vm_writev)

int open(const char *path, int flags, ...) {
    int incoming = errno;
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args; va_start(args, flags); mode = (mode_t)va_arg(args, int); va_end(args);
    }
    int (*original)(const char *, int, ...) = dlsym(RTLD_NEXT, "open");
    errno = incoming;
    int result = original(path, flags, mode);
    int saved = errno;
    if (strncmp(path, "/proc/", 6) == 0 || strstr(path, "libpayload") || strstr(path, "libzn_loader"))
        event("open path=%s flags=%x result=%d errno=%d", path, flags, result, saved);
    errno = saved;
    return result;
}

int openat(int directory, const char *path, int flags, ...) {
    int incoming = errno;
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args; va_start(args, flags); mode = (mode_t)va_arg(args, int); va_end(args);
    }
    int (*original)(int, const char *, int, ...) = dlsym(RTLD_NEXT, "openat");
    errno = incoming;
    int result = original(directory, path, flags, mode);
    int saved = errno;
    if (result < 0 || strncmp(path, "/proc/", 6) == 0 ||
        strstr(path, "libpayload") || strstr(path, "libzn_loader"))
        event("openat directory=%d path=%s flags=%x result=%d errno=%d",
              directory, path, flags, result, saved);
    errno = saved;
    return result;
}

#define FILE_IO_OBSERVER(name, qualifier) \
ssize_t name(int fd, qualifier void *buffer, size_t count, off64_t offset) { \
    int incoming = errno; \
    ssize_t (*original)(int, qualifier void *, size_t, off64_t) = dlsym(RTLD_NEXT, #name); \
    errno = incoming; \
    ssize_t result = original(fd, buffer, count, offset); \
    int saved = errno; \
    event(#name " fd=%d count=%zu offset=%llx result=%zd errno=%d", fd, count, (unsigned long long)offset, result, saved); \
    errno = saved; \
    return result; \
}
FILE_IO_OBSERVER(pread64, )
FILE_IO_OBSERVER(pwrite64, const)
