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
#include <sys/socket.h>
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
    int saved = errno;
    char context[200] = {0};
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/attr/current", O_RDONLY | O_CLOEXEC, 0);
    if (fd >= 0) {
        long length = syscall(SYS_read, fd, context, sizeof(context) - 1);
        if (length > 0 && context[length - 1] == '\n') context[length - 1] = 0;
        syscall(SYS_close, fd);
    }
    event("observer loaded context=%s; native return values and errno preserved", context);
    errno = saved;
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
            event("registers req=%u bytes=%zu x0=%lld x8=%llu pc=%llx sp=%llx x1=%llx x2=%llx x3=%llx x4=%llx x5=%llx",
                  (unsigned)request, iov->iov_len, (long long)regs[0],
                  (unsigned long long)regs[8], (unsigned long long)regs[32],
                  (unsigned long long)regs[31], (unsigned long long)regs[1],
                  (unsigned long long)regs[2], (unsigned long long)regs[3],
                  (unsigned long long)regs[4], (unsigned long long)regs[5]);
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
    if (strcmp(#name, "process_vm_readv") == 0 && pid == 1 && local_count == 1 && \
        local[0].iov_len == sizeof(struct msghdr) && result == (ssize_t)sizeof(struct msghdr)) { \
        const struct msghdr *message = local[0].iov_base; \
        event("remote msghdr name=%p namelen=%u iov=%p iovlen=%zu control=%p controllen=%zu flags=%x", \
              message->msg_name, message->msg_namelen, message->msg_iov, \
              (size_t)message->msg_iovlen, message->msg_control, \
              (size_t)message->msg_controllen, message->msg_flags); \
    } \
    errno = saved; \
    return result; \
}
VM_OBSERVER(process_vm_readv)
VM_OBSERVER(process_vm_writev)

static void message_metadata(const char *stage, const struct msghdr *message) {
    if (!message) return;
    event("%s iovlen=%zu controllen=%zu flags=%x", stage,
          (size_t)message->msg_iovlen, (size_t)message->msg_controllen, message->msg_flags);
    if (!message->msg_control || message->msg_controllen > 4096) return;
    unsigned int count = 0;
    for (struct cmsghdr *control = CMSG_FIRSTHDR(message); control && count++ < 8;
         control = CMSG_NXTHDR((struct msghdr *)message, control)) {
        int transferred = -1;
        if (control->cmsg_level == SOL_SOCKET && control->cmsg_type == SCM_RIGHTS &&
            control->cmsg_len >= CMSG_LEN(sizeof(int)))
            memcpy(&transferred, CMSG_DATA(control), sizeof(transferred));
        event("%s cmsg level=%d type=%d bytes=%zu fd=%d", stage,
              control->cmsg_level, control->cmsg_type, (size_t)control->cmsg_len, transferred);
    }
}

ssize_t sendmsg(int fd, const struct msghdr *message, int flags) {
    int incoming = errno;
    ssize_t (*original)(int, const struct msghdr *, int) = dlsym(RTLD_NEXT, "sendmsg");
    message_metadata("sendmsg before", message);
    errno = incoming;
    ssize_t result = original(fd, message, flags);
    int saved = errno;
    event("sendmsg fd=%d flags=%x result=%zd errno=%d", fd, flags, result, saved);
    errno = saved;
    return result;
}

ssize_t recvmsg(int fd, struct msghdr *message, int flags) {
    int incoming = errno;
    ssize_t (*original)(int, struct msghdr *, int) = dlsym(RTLD_NEXT, "recvmsg");
    errno = incoming;
    ssize_t result = original(fd, message, flags);
    int saved = errno;
    event("recvmsg fd=%d flags=%x result=%zd errno=%d", fd, flags, result, saved);
    if (result >= 0) message_metadata("recvmsg after", message);
    errno = saved;
    return result;
}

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
