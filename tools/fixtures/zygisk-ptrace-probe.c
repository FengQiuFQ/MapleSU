#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <elf.h>

static volatile unsigned long word = 0x1234567812345678UL;
static long long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}
static int bounded_wait(pid_t child, int *status, int flags, int ms) {
    long long deadline = now_ms() + ms;
    do {
        int result = waitpid(child, status, flags | WNOHANG);
        if (result != 0) return result;
        usleep(1000);
    } while (now_ms() < deadline);
    errno = ETIMEDOUT;
    return 0;
}
static void proc_status(pid_t child) {
    char path[80], line[256];
    snprintf(path, sizeof(path), "/proc/%d/status", child);
    FILE *file = fopen(path, "r");
    if (!file) { printf("status_open errno=%d\n", errno); return; }
    while (fgets(line, sizeof(line), file))
        if (!strncmp(line, "TracerPid:", 10) || !strncmp(line, "State:", 6) ||
            !strncmp(line, "Seccomp:", 8)) printf("child_%s", line);
    fclose(file);
}
int main(void) {
    setbuf(stdout, NULL);
    printf("probe_uid=%d pid=%d\n", getuid(), getpid());
    errno = 0;
    long invalid = ptrace(PTRACE_SEIZE, 999999999, 0, 0);
    printf("invalid_libc result=%ld errno=%d\n", invalid, errno);
    errno = 0;
    invalid = syscall(SYS_ptrace, PTRACE_SEIZE, 999999999, 0, 0);
    printf("invalid_syscall result=%ld errno=%d\n", invalid, errno);
    int pipefd[2];
    if (pipe(pipefd)) return 2;
    pid_t child = fork();
    if (child < 0) return 2;
    if (child == 0) {
        close(pipefd[1]);
        char byte;
        if (read(pipefd[0], &byte, 1) != 1) _exit(3);
        _exit(word == 0x1234567812345678UL ? 0 : 4);
    }
    close(pipefd[0]);
    printf("owned_child=%d marker_address=%p\n", child, (void *)&word);
    errno = 0;
    long seize = ptrace(PTRACE_SEIZE, child, 0, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC);
    printf("seize result=%ld errno=%d\n", seize, errno);
    proc_status(child);
    errno = 0;
    long interrupt = ptrace(PTRACE_INTERRUPT, child, 0, 0);
    printf("interrupt result=%ld errno=%d\n", interrupt, errno);
    int status = 0;
    int waited = bounded_wait(child, &status, __WALL, 1200);
    printf("stop_wait result=%d errno=%d status=%x stopped=%d\n", waited, errno, status,
        waited == child && WIFSTOPPED(status));
    int passed = seize == 0 && interrupt == 0 && waited == child && WIFSTOPPED(status);
    if (passed) {
        unsigned long regs[64] = {0};
        struct iovec vector = {regs, sizeof(regs)};
        errno = 0;
        long got = ptrace(PTRACE_GETREGSET, child, (void *)NT_PRSTATUS, &vector);
        printf("getregset result=%ld errno=%d bytes=%zu\n", got, errno, vector.iov_len);
        errno = 0;
        unsigned long original = (unsigned long)ptrace(PTRACE_PEEKDATA, child, (void *)&word, 0);
        int peek_errno = errno;
        printf("peek result=%lx errno=%d\n", original, peek_errno);
        errno = 0;
        long poked = ptrace(PTRACE_POKEDATA, child, (void *)&word, (void *)0x7766554433221100UL);
        printf("poke result=%ld errno=%d\n", poked, errno);
        unsigned long changed = (unsigned long)ptrace(PTRACE_PEEKDATA, child, (void *)&word, 0);
        long restored = ptrace(PTRACE_POKEDATA, child, (void *)&word, (void *)original);
        printf("roundtrip changed=%lx restored=%ld\n", changed, restored);
        passed = got == 0 && vector.iov_len > 0 && peek_errno == 0 &&
            original == word && poked == 0 && changed == 0x7766554433221100UL && restored == 0;
        errno = 0;
        long detached = ptrace(PTRACE_DETACH, child, 0, 0);
        printf("detach result=%ld errno=%d\n", detached, errno);
        passed = passed && detached == 0;
    }
    if (write(pipefd[1], "1", 1) != 1) passed = 0;
    close(pipefd[1]);
    int final = bounded_wait(child, &status, __WALL, 1200);
    printf("exit_wait result=%d status=%x\n", final, status);
    if (final != child) {
        kill(child, SIGKILL);
        bounded_wait(child, &status, __WALL, 1200);
    }
    passed = passed && final == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    printf("OWNED_PTRACE_%s\n", passed ? "PASS" : "FAIL");
    return passed ? 0 : 1;
}
