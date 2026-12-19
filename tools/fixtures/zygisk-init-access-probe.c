#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

/* Read-only target check: system init by default; own process for cloud control.
 * --init-context changes only this diagnostic process, never the target. */
static int set_init_context(void) {
    const char context[] = "u:r:init:s0";
    const char *paths[] = {"/proc/self/attr/current", "/proc/self/attr/exec"};
    for (unsigned i = 0; i < 2; ++i) {
        errno = 0;
        int fd = open(paths[i], O_WRONLY | O_CLOEXEC);
        if (fd < 0) { printf("context_open path=%s errno=%d\n", paths[i], errno); return 0; }
        errno = 0;
        ssize_t count = write(fd, context, sizeof(context) - 1);
        printf("context_write path=%s bytes=%zd errno=%d\n", paths[i], count, errno);
        close(fd);
        if (count != (ssize_t)sizeof(context) - 1) return 0;
    }
    return 1;
}

static void current_identity(void) {
    char value[2048];
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    ssize_t count = fd >= 0 ? read(fd, value, sizeof(value) - 1) : -1;
    if (fd >= 0) close(fd);
    if (count >= 0) { value[count] = 0; printf("actual_context=%s\n", value); }
    FILE *file = fopen("/proc/self/status", "r");
    if (!file) return;
    while (fgets(value, sizeof(value), file))
        if (!strncmp(value, "Uid:", 4) || !strncmp(value, "CapEff:", 7) ||
            !strncmp(value, "Seccomp:", 8)) printf("actual_%s", value);
    fclose(file);
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    pid_t target = 1;
    int transition = 0;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--self")) target = getpid();
        else if (!strcmp(argv[i], "--init-context")) transition = 1;
        else return 2;
    }
    printf("access_probe_uid=%d pid=%d target=%d\n", getuid(), getpid(), target);
    if (transition && !set_init_context()) { current_identity(); return 1; }
    current_identity();
    char path[80], exe[4096], line[8192];
    snprintf(path, sizeof(path), "/proc/%d/exe", target);
    ssize_t length = readlink(path, exe, sizeof(exe) - 1);
    if (length < 0) { printf("target_exe errno=%d\n", errno); return 1; }
    exe[length] = 0;
    printf("target_exe=%s\n", exe);
    snprintf(path, sizeof(path), "/proc/%d/maps", target);
    FILE *maps = fopen(path, "r");
    if (!maps) { printf("target_maps errno=%d\n", errno); return 1; }
    unsigned long long begin = 0, end = 0, offset = 0;
    int found = 0;
    while (fgets(line, sizeof(line), maps)) {
        char perms[5] = {0};
        if (sscanf(line, "%llx-%llx %4s %llx", &begin, &end, perms, &offset) == 4 &&
            offset == 0 && perms[0] == 'r' && strstr(line, exe)) { found = 1; break; }
    }
    fclose(maps);
    if (!found) { puts("target_elf_mapping_missing"); return 1; }
    printf("target_address=%llx\n", begin);
    unsigned char bytes[4] = {0};
    struct iovec local = {bytes, sizeof(bytes)}, remote = {(void *)(uintptr_t)begin, sizeof(bytes)};
    errno = 0;
    ssize_t count = process_vm_readv(target, &local, 1, &remote, 1, 0);
    printf("libc_process_vm_readv bytes=%zd errno=%d data=%02x%02x%02x%02x\n", count, errno, bytes[0], bytes[1], bytes[2], bytes[3]);
    int libc_ok = count == (ssize_t)sizeof(bytes) && !memcmp(bytes, "\177ELF", 4);
    memset(bytes, 0, sizeof(bytes));
    errno = 0;
    long raw_count = syscall(SYS_process_vm_readv, target, &local, 1, &remote, 1, 0);
    printf("raw_process_vm_readv bytes=%ld errno=%d data=%02x%02x%02x%02x\n", raw_count, errno, bytes[0], bytes[1], bytes[2], bytes[3]);
    int raw_ok = raw_count == (long)sizeof(bytes) && !memcmp(bytes, "\177ELF", 4);
    snprintf(path, sizeof(path), "/proc/%d/mem", target);
    errno = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    printf("target_mem_open fd=%d errno=%d\n", fd, errno);
    int mem_ok = 0;
    if (fd >= 0) {
        memset(bytes, 0, sizeof(bytes));
        errno = 0;
        count = pread(fd, bytes, sizeof(bytes), (off_t)begin);
        printf("target_mem_pread bytes=%zd errno=%d data=%02x%02x%02x%02x\n", count, errno, bytes[0], bytes[1], bytes[2], bytes[3]);
        mem_ok = count == (ssize_t)sizeof(bytes) && !memcmp(bytes, "\177ELF", 4);
        close(fd);
    }
    printf("READ_ONLY_TARGET_ACCESS_%s\n", libc_ok && raw_ok && mem_ok ? "PASS" : "FAIL");
    return libc_ok && raw_ok && mem_ok ? 0 : 1;
}
