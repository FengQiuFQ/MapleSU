#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <asm/ptrace.h>
typedef struct user_pt_regs registers;
__asm__(".text\n.p2align 2\n.global probe_syscall_stub\n"
        ".hidden probe_syscall_stub\n.type probe_syscall_stub, %function\n"
        "probe_syscall_stub:\nsvc #0\nbrk #0\n"
        ".size probe_syscall_stub, .-probe_syscall_stub\n");
#elif defined(__x86_64__)
#include <sys/user.h>
typedef struct user_regs_struct registers;
__asm__(".text\n.p2align 2\n.global probe_syscall_stub\n"
        ".hidden probe_syscall_stub\n.type probe_syscall_stub, @function\n"
        "probe_syscall_stub:\nsyscall\nint3\n"
        ".size probe_syscall_stub, .-probe_syscall_stub\n");
#else
#error Supported diagnostic architectures are ARM64 and x86_64
#endif
extern void probe_syscall_stub(void);

static volatile unsigned long word = 0x1234567812345678UL;
struct child_control { unsigned ready; unsigned finish; };

static long long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

static pid_t bounded_wait(pid_t child, int *status) {
    const long long deadline = now_ms() + 1500;
    do {
        pid_t result = waitpid(child, status, __WALL | WNOHANG);
        if (result > 0 || (result < 0 && errno != EINTR)) return result;
        usleep(1000);
    } while (now_ms() < deadline);
    errno = ETIMEDOUT;
    return 0;
}

static int confirm_tracer(pid_t child) {
    char path[80], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", child);
    FILE *file = fopen(path, "r");
    if (!file) return 0;
    int tracer = -1;
    while (fgets(line, sizeof(line), file)) {
        if (sscanf(line, "TracerPid: %d", &tracer) == 1) break;
    }
    fclose(file);
    printf("actual_tracer=%d expected=%d\n", tracer, getpid());
    return tracer == getpid();
}

static int memory_roundtrip(pid_t child) {
    unsigned long value = 0;
    struct iovec local = {&value, sizeof(value)};
    struct iovec remote = {(void *)&word, sizeof(word)};
    errno = 0;
    ssize_t read_count = process_vm_readv(child, &local, 1, &remote, 1, 0);
    printf("process_vm_readv bytes=%zd errno=%d value=%lx\n", read_count, errno, value);
    if (read_count != (ssize_t)sizeof(word) || value != word) return 0;
    const unsigned long original = value;
    value = 0x7766554433221100UL;
    errno = 0;
    ssize_t write_count = process_vm_writev(child, &local, 1, &remote, 1, 0);
    printf("process_vm_writev bytes=%zd errno=%d\n", write_count, errno);
    errno = 0;
    unsigned long changed = (unsigned long)ptrace(PTRACE_PEEKDATA, child, (void *)&word, 0);
    const int peek_error = errno;
    value = original;
    errno = 0;
    ssize_t restore_count = process_vm_writev(child, &local, 1, &remote, 1, 0);
    printf("process_vm_restore bytes=%zd errno=%d changed=%lx\n", restore_count, errno, changed);
    return write_count == (ssize_t)sizeof(word) && restore_count == (ssize_t)sizeof(word) &&
        peek_error == 0 && changed == 0x7766554433221100UL;
}

static int remote_syscall(pid_t child, long number, const unsigned long args[6], long *result) {
    registers saved = {0};
    struct iovec vector = {&saved, sizeof(saved)};
    errno = 0;
    if (ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &vector) != 0 || vector.iov_len != sizeof(saved)) {
        printf("remote_getregset errno=%d bytes=%zu expected=%zu\n", errno, vector.iov_len, sizeof(saved));
        return 0;
    }
    registers call = saved;
#if defined(__aarch64__)
    for (unsigned i = 0; i < 6; ++i) call.regs[i] = args[i];
    call.regs[8] = (unsigned long)number;
    call.pc = (uintptr_t)probe_syscall_stub;
#else
    call.rdi = args[0]; call.rsi = args[1]; call.rdx = args[2];
    call.r10 = args[3]; call.r8 = args[4]; call.r9 = args[5];
    call.rax = (unsigned long)number; call.orig_rax = (unsigned long)-1;
    call.rip = (uintptr_t)probe_syscall_stub;
#endif
    vector.iov_base = &call;
    errno = 0;
    long set = ptrace(PTRACE_SETREGSET, child, (void *)NT_PRSTATUS, &vector);
    printf("remote_setregset syscall=%ld result=%ld errno=%d bytes=%zu\n", number, set, errno, vector.iov_len);
    if (set != 0) return 0;
    errno = 0;
    long continued = ptrace(PTRACE_CONT, child, 0, 0);
    int status = 0;
    pid_t waited = continued == 0 ? bounded_wait(child, &status) : -1;
    printf("remote_wait syscall=%ld continue=%ld waited=%d status=%x errno=%d\n", number, continued, waited, status, errno);
    if (waited != child || !WIFSTOPPED(status)) return 0;
    vector.iov_base = &call;
    vector.iov_len = sizeof(call);
    errno = 0;
    long got = ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &vector);
    int passed = got == 0 && vector.iov_len == sizeof(call) && WSTOPSIG(status) == SIGTRAP && (status >> 16) == 0;
#if defined(__aarch64__)
    *result = (long)call.regs[0];
    passed = passed && call.pc == (uintptr_t)probe_syscall_stub + 4;
#else
    *result = (long)call.rax;
    passed = passed && call.rip == (uintptr_t)probe_syscall_stub + 3;
#endif
    printf("remote_result syscall=%ld value=%ld errno=%d trap_confirmed=%d\n", number, *result, errno, passed);
    vector.iov_base = &saved;
    vector.iov_len = sizeof(saved);
    errno = 0;
    long restored = ptrace(PTRACE_SETREGSET, child, (void *)NT_PRSTATUS, &vector);
    printf("remote_register_restore result=%ld errno=%d\n", restored, errno);
    return passed && restored == 0;
}

int main(void) {
    setbuf(stdout, NULL);
    printf("remote_probe_uid=%d pid=%d register_bytes=%zu\n", getuid(), getpid(), sizeof(registers));
    struct child_control *control = mmap(NULL, sizeof(*control), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (control == MAP_FAILED) return 2;
    pid_t child = fork();
    if (child < 0) return 2;
    if (child == 0) {
        __atomic_store_n(&control->ready, 1, __ATOMIC_RELEASE);
        while (!__atomic_load_n(&control->finish, __ATOMIC_ACQUIRE)) {
#if defined(__aarch64__)
            __asm__ volatile("yield");
#else
            __asm__ volatile("pause");
#endif
        }
        _exit(word == 0x1234567812345678UL ? 0 : 4);
    }
    const long long deadline = now_ms() + 1500;
    while (!__atomic_load_n(&control->ready, __ATOMIC_ACQUIRE) && now_ms() < deadline) usleep(1000);
    int passed = __atomic_load_n(&control->ready, __ATOMIC_ACQUIRE) != 0;
    errno = 0;
    long seized = ptrace(PTRACE_SEIZE, child, 0, 0);
    printf("owned_child=%d seize=%ld errno=%d\n", child, seized, errno);
    passed = passed && seized == 0 && confirm_tracer(child);
    long interrupted = seized == 0 ? ptrace(PTRACE_INTERRUPT, child, 0, 0) : -1;
    int status = 0;
    pid_t waited = interrupted == 0 ? bounded_wait(child, &status) : -1;
    int stopped = waited == child && WIFSTOPPED(status);
    passed = passed && stopped;
    int memory_ok = stopped && memory_roundtrip(child);
    printf("OWNED_MEMORY_IO_%s\n", memory_ok ? "PASS" : "FAIL");
    passed = passed && memory_ok;
    if (stopped) {
        const unsigned long no_args[6] = {0};
        long value = -1;
        int called = remote_syscall(child, SYS_getpid, no_args, &value);
        passed = passed && called && value == child;
        if (called && value == child) {
            const unsigned long alloc_args[6] = {0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (unsigned long)-1, 0};
            int allocated = remote_syscall(child, SYS_mmap, alloc_args, &value);
            int valid_address = allocated && (unsigned long)value < (unsigned long)-4095;
            passed = passed && valid_address;
            if (valid_address) {
                const unsigned long free_args[6] = {(unsigned long)value, 4096, 0, 0, 0, 0};
                int released = remote_syscall(child, SYS_munmap, free_args, &value);
                passed = passed && released && value == 0;
            }
        }
        long detached = ptrace(PTRACE_DETACH, child, 0, 0);
        printf("detach=%ld errno=%d\n", detached, errno);
        passed = passed && detached == 0;
    }
    __atomic_store_n(&control->finish, 1, __ATOMIC_RELEASE);
    waited = bounded_wait(child, &status);
    passed = passed && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (waited != child || (!WIFEXITED(status) && !WIFSIGNALED(status))) {
        kill(child, SIGKILL);
        const long long cleanup_deadline = now_ms() + 1500;
        do {
            waited = bounded_wait(child, &status);
        } while (waited == child && WIFSTOPPED(status) && now_ms() < cleanup_deadline);
    }
    munmap(control, sizeof(*control));
    printf("OWNED_REMOTE_CALL_%s\n", passed ? "PASS" : "FAIL");
    return passed ? 0 : 1;
}
