// SPDX-License-Identifier: GPL-3.0-or-later
#define _GNU_SOURCE
#include "legacy_direct_loader.h"
#include "legacy_direct_bind.h"
#include "work_layout.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static int write_value(const char *path, const char *value, size_t length)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    int error = 0;
    for (size_t at = 0; at < length;) {
        ssize_t count = write(fd, value + at, length - at);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { error = count < 0 ? -errno : -EIO; break; }
        at += (size_t)count;
    }
    if (close(fd) < 0 && !error) error = -errno;
    return error;
}

static int horizontal_space(char value)
{
    return value == ' ' || value == '\t';
}

static int parse_kallsyms_record(char *line, size_t length, uint64_t *address,
    char *type, char **name, int *is_module)
{
    if (!length) return -EINVAL;
    while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
        line[--length] = 0;
    }
    if (!length) return -ENOENT;
    char *at = line;
    uint64_t value = 0;
    size_t digits = 0;
    while (isxdigit((unsigned char)*at)) {
        unsigned int digit = *at >= '0' && *at <= '9' ? (unsigned int)(*at - '0') :
            (unsigned int)(tolower((unsigned char)*at) - 'a' + 10);
        if (++digits > 16) return -EINVAL;
        value = (value << 4) | digit;
        ++at;
    }
    if (!digits || !horizontal_space(*at)) return -EINVAL;
    while (horizontal_space(*at)) ++at;
    if (!*at || isspace((unsigned char)*at)) return -EINVAL;
    *type = *at++;
    if (!horizontal_space(*at)) return -EINVAL;
    while (horizontal_space(*at)) ++at;
    char *symbol = at;
    while (*at && !isspace((unsigned char)*at)) ++at;
    if (at == symbol) return -EINVAL;
    *is_module = 0;
    if (*at) {
        *at++ = 0;
        while (horizontal_space(*at)) ++at;
        if (*at == '[') *is_module = 1;
    }
    *address = value;
    *name = symbol;
    return 0;
}

static size_t stripped_symbol_len(const char *symbol)
{
    const char *dollar = strchr(symbol, '$');
    const char *llvm = strstr(symbol, ".llvm.");
    const char *cut = NULL;
    if (dollar && llvm) cut = dollar < llvm ? dollar : llvm;
    else if (dollar) cut = dollar;
    else if (llvm) cut = llvm;
    return cut ? (size_t)(cut - symbol) : strlen(symbol);
}

static int valid_kallsyms_type(char type)
{
    const char lower = (char)tolower((unsigned char)type);
    return lower == 't' || lower == 'd' || lower == 'r' ||
        lower == 'b' || lower == 'w' || lower == 'v' || lower == 'a';
}

/*
 * Rank symbol matches so exact global kernel exports always win over local
 * duplicate names or ThinLTO-suffixed symbols (`.llvm.<hash>` / `$`), without
 * failing on duplicate static names in vmlinux kallsyms.
 */
static unsigned char match_rank(const char *raw_name, size_t base_len, char type,
    const char *target, size_t target_len)
{
    const unsigned char global = isupper((unsigned char)type) ? 1 : 0;
    if (strlen(raw_name) == target_len && !memcmp(raw_name, target, target_len)) {
        return global ? 4 : 3;
    }
    if (base_len == target_len && !memcmp(raw_name, target, target_len)) {
        return global ? 2 : 1;
    }
    return 0;
}

static int resolve_boot_symbols(void *context, const char *const *names, uint64_t *addresses, size_t count)
{
    (void)context;
    if (!count) return 0;

    size_t *name_lens = calloc(count, sizeof(*name_lens));
    unsigned char *ranks = calloc(count, sizeof(*ranks));
    if (!name_lens || !ranks) {
        free(name_lens);
        free(ranks);
        return -ENOMEM;
    }
    for (size_t i = 0; i < count; ++i) {
        name_lens[i] = strlen(names[i]);
    }

    int mounted = 0;
    int created = mkdir("/proc", 0755) == 0;
    if (!created && errno != EEXIST) {
        const int err = -errno;
        free(name_lens);
        free(ranks);
        return err;
    }
    if (access("/proc/kallsyms", R_OK) != 0) {
        if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0) {
            const int err = -errno;
            if (created) (void)rmdir("/proc");
            free(name_lens);
            free(ranks);
            return err;
        }
        mounted = 1;
    }

    int restore = 0;
    char saved[32] = {0};
    FILE *setting = fopen("/proc/sys/kernel/kptr_restrict", "re");
    if (setting) {
        if (fgets(saved, sizeof(saved), setting) && !ferror(setting)) {
            restore = write_value("/proc/sys/kernel/kptr_restrict", "1", 1) == 0;
        }
        (void)fclose(setting);
    }

    int error = 0;
    FILE *symbols = fopen("/proc/kallsyms", "re");
    if (!symbols) {
        error = -errno;
    } else {
        char *line = NULL;
        size_t capacity = 0;
        ssize_t length;
        while ((length = getline(&line, &capacity, symbols)) >= 0) {
            uint64_t address = 0;
            char type = 0;
            char *name = NULL;
            int is_module = 0;
            const int parsed = parse_kallsyms_record(line, (size_t)length, &address, &type, &name, &is_module);
            if (parsed == -ENOENT) continue;
            if (parsed < 0) continue;
            if (is_module) break; /* Kernel symbols precede module symbols in /proc/kallsyms. */
            if (!address || !valid_kallsyms_type(type)) continue;

            const size_t base_len = stripped_symbol_len(name);
            const char first = name[0];
            for (size_t index = 0; index < count; ++index) {
                if (ranks[index] == 4 || names[index][0] != first) continue;
                const unsigned char rank = match_rank(name, base_len, type, names[index], name_lens[index]);
                if (rank > ranks[index]) {
                    ranks[index] = rank;
                    addresses[index] = address;
                }
            }
        }
        if (ferror(symbols) && !error) error = -EIO;
        free(line);
        if (fclose(symbols) != 0 && !error) error = -errno;
    }

    if (restore) {
        (void)write_value("/proc/sys/kernel/kptr_restrict", saved, strlen(saved));
    }
    if (mounted && umount2("/proc", MNT_DETACH) < 0 && !error) error = -errno;
    if (created && rmdir("/proc") < 0 && !error) error = -errno;

    free(name_lens);
    free(ranks);
    return error;
}

static int open_component_log(void)
{
    const char *const paths[] = {"/dev/kmsg", "/kmsg"};
    for (size_t index = 0; index < sizeof(paths) / sizeof(paths[0]); ++index) {
        const int fd = open(paths[index], O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) continue;
        if (lseek(fd, 0, SEEK_END) >= 0) return fd;
        (void)close(fd);
    }
    const char *path = "/.maplesu_ultra/kmsg";
    if (mknod(path, S_IFCHR | 0600, makedev(1, 11)) < 0) return -1;
    const int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    (void)unlink(path);
    if (fd >= 0 && lseek(fd, 0, SEEK_END) < 0) { (void)close(fd); return -1; }
    return fd;
}

static int component_log_magic(int fd, const char *current, char required[256])
{
    char record[16384];
    int matched = 0;
    for (;;) {
        const ssize_t count = read(fd, record, sizeof(record));
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        char candidate[256];
        if (msu_required_vermagic(record, (size_t)count, current, candidate, sizeof(candidate)) == 1) {
            memcpy(required, candidate, sizeof(candidate));
            matched = 1;
        }
    }
    return matched;
}

long msu_load_bridge_fd(int fd, const char *parameters)
{
    struct stat status;
    if (fstat(fd, &status) < 0) return -1;
    if (status.st_size <= 0 || (uintmax_t)status.st_size > SIZE_MAX) { errno = EINVAL; return -1; }
    size_t bytes = (size_t)status.st_size;
    if (bytes > 64U * 1024U * 1024U) { errno = EFBIG; return -1; }
    unsigned char *module = malloc(bytes);
    if (!module) return -1;
    int error = 0;
    for (size_t at = 0; at < bytes;) {
        ssize_t count = pread(fd, module + at, bytes - at, (off_t)at);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { error = count < 0 ? errno : EIO; break; }
        at += (size_t)count;
    }
    long result = -1;
    if (!error) {
        const int selected = msu_load_bridge_layout(module, &bytes);
        if (selected < 0) error = -selected;
    }
    if (!error) {
        const int bound = msu_bind_legacy_direct(module, bytes, resolve_boot_symbols, NULL);
        if (bound < 0) error = -bound;
        else {
            char current[256] = {0}, required[256] = {0};
            const int has_vermagic = msu_component_vermagic(module, bytes, current, sizeof(current));
            if (has_vermagic < 0) error = -has_vermagic;
            else {
                const int log_fd = has_vermagic > 0 ? open_component_log() : -1;
                result = syscall(SYS_init_module, module, bytes, parameters);
                if (result < 0) {
                    error = errno;
                    if (has_vermagic > 0 && log_fd >= 0 &&
                        component_log_magic(log_fd, current, required) == 1 &&
                        !msu_replace_component_vermagic(&module, &bytes, current, required)) {
                        result = syscall(SYS_init_module, module, bytes, parameters);
                        error = result < 0 ? errno : 0;
                    }
                }
                if (log_fd >= 0) (void)close(log_fd);
            }
        }
    }
    free(module);
    if (error) errno = error;
    return result;
}
