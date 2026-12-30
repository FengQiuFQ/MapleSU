// SPDX-License-Identifier: GPL-3.0-or-later
#define _GNU_SOURCE
#include "handoff.h"
#include "legacy_direct_loader.h"
#include "../../../../../kernel/ultra/identity/manager_deployment_namespace.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#ifdef MAPLESU_ULTRA_INIT_OS_FIXTURE
#include "tests/os_fixture.h"
#else
#include <ctype.h>
#include <dirent.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#endif
#include <unistd.h>

static void report_failure(const char *operation, const char *path, int error) {
    char diagnostic[192];
    const int length = snprintf(diagnostic, sizeof(diagnostic),
        "MapleSU early init: %s %s failed errno=%d\n", operation, path, error);
    if (length > 0 && (size_t)length < sizeof(diagnostic)) {
#ifndef MAPLESU_ULTRA_INIT_OS_FIXTURE
        int created_dev = 0, created_node = 0;
        int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
        if (kfd < 0 && errno == ENOENT) {
            if (mkdir("/dev", 0755) == 0) created_dev = 1;
            if (mknod("/dev/.msu_kmsg", S_IFCHR | 0600, makedev(1, 11)) == 0) {
                created_node = 1;
                kfd = open("/dev/.msu_kmsg", O_WRONLY | O_CLOEXEC);
            }
        }
        if (kfd >= 0) {
            (void)write(kfd, diagnostic, (size_t)length);
            (void)close(kfd);
        }
        if (created_node) (void)unlink("/dev/.msu_kmsg");
        if (created_dev) (void)rmdir("/dev");
#endif
        (void)write(STDERR_FILENO, diagnostic, (size_t)length);
    }
}

static void clear_parameters(char *parameters, size_t bytes) {
    volatile unsigned char *at = (volatile unsigned char *)parameters;
    while (bytes--) *at++ = 0;
}

static int read_deployment(char parameters[128]) {
    const char *path = "/.maplesu_ultra/deployment";
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        const int error = errno;
        // Standard carriers require their verified public deployment record.
        report_failure("open", path, error);
        return 0;
    }
    unsigned char encoded[sizeof(struct msu_deployment_namespace_record) + 1];
    struct msu_deployment_namespace_record record;
    size_t bytes = 0;
    int error = 0;
    while (bytes < sizeof(encoded)) {
        ssize_t count = read(fd, encoded + bytes, sizeof(encoded) - bytes);
        if (count < 0) {
            if (errno == EINTR) continue;
            error = errno;
            break;
        }
        if (count == 0) break;
        bytes += (size_t)count;
    }
    if (!error && bytes != sizeof(record)) error = EINVAL;
    if (!error) {
        memcpy(&record, encoded, sizeof(record));
        if (!msu_deployment_namespace_valid(&record)) error = EINVAL;
    }
    if (error) report_failure("read", path, error);
    const int closed = close(fd);
    const int close_error = closed < 0 ? errno : 0;
    if (close_error) report_failure("close", path, close_error);
    if (unlink(path) < 0) report_failure("unlink", path, errno);
    if (error || close_error) return 0;
    const size_t used = strlen(parameters);
    const int count = snprintf(parameters + used, 128 - used, "%sdeployment_namespace=%.*s",
        used ? " " : "", (int)sizeof(record.name), (const char *)record.name);
    if (count < 0 || (size_t)count >= 128 - used) {
        report_failure("parameters", path, EINVAL);
        return 0;
    }
    return 1;
}

static void load_bridge_once(void) {
    const char *path = "/.maplesu_ultra/bridge.ko";
    char parameters[128] = {0};
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        report_failure("open", path, errno);
        (void)read_deployment(parameters);
        clear_parameters(parameters, sizeof(parameters));
        return;
    }
    const int valid_deployment = read_deployment(parameters);
    // Ordinary imports retain normal loading. Explicit legacy direct calls use
    // pinned-KSU SHN_ABS binding; signature/version failures are never retried.
    const long loaded = valid_deployment ? msu_load_bridge_fd(fd, parameters) : 0;
    const int load_error = loaded < 0 ? errno : 0;
    clear_parameters(parameters, sizeof(parameters));
    const int closed = close(fd);
    const int close_error = closed < 0 ? errno : 0;
    if (load_error) report_failure("load_module", path, load_error);
    if (close_error) report_failure("close", path, close_error);
    /* Always remove staged early-boot files from rootfs so neither memory nor
     * root-detection traces remain after handing off to real /init. */
    (void)unlink(path);
    (void)unlink("/.maplesu_ultra/deployment");
    (void)rmdir("/.maplesu_ultra");
}

#ifndef MAPLESU_ULTRA_INIT_OS_FIXTURE
static int vr_token_matches(const char *token, size_t len) {
    while (len > 0 && (token[len - 1] == ':' || token[len - 1] == ',')) len--;
    const char *slash = NULL;
    for (size_t i = 0; i < len; i++) {
        if (token[i] == '/') slash = token + i + 1;
    }
    if (slash) {
        len -= (size_t)(slash - token);
        token = slash;
    }
    static const char *const suffixes[] = { ".gz", ".xz", ".zst", ".lz4" };
    for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
        const size_t slen = strlen(suffixes[i]);
        if (len > slen && memcmp(token + len - slen, suffixes[i], slen) == 0) {
            len -= slen;
            break;
        }
    }
    if (len > 3 && memcmp(token + len - 3, ".ko", 3) == 0) len -= 3;
    return len == 2 &&
        (token[0] == 'v' || token[0] == 'V') &&
        (token[1] == 'r' || token[1] == 'R');
}

static char *read_small_text_file(const char *path, size_t max_bytes, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (size_t)st.st_size > max_bytes) {
        (void)close(fd);
        return NULL;
    }
    const size_t cap = (size_t)st.st_size;
    char *buf = (char *)malloc(cap + 1);
    if (!buf) {
        (void)close(fd);
        return NULL;
    }
    size_t used = 0;
    while (used < cap) {
        ssize_t n = read(fd, buf + used, cap - used);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            (void)close(fd);
            return NULL;
        }
        if (n == 0) break;
        used += (size_t)n;
    }
    (void)close(fd);
    buf[used] = '\0';
    if (out_len) *out_len = used;
    return buf;
}

static int non_vr_depends_on_vr(const char *dir) {
    char dep_path[320];
    int n = snprintf(dep_path, sizeof(dep_path), "%s/modules.dep", dir);
    if (n <= 0 || (size_t)n >= sizeof(dep_path)) return 0;
    size_t len = 0;
    char *text = read_small_text_file(dep_path, 512U * 1024U, &len);
    if (!text) return 0;
    int dependent = 0;
    const char *line = text;
    const char *end = text + len;
    while (line < end) {
        const char *nl = (const char *)memchr(line, '\n', (size_t)(end - line));
        const char *line_end = nl ? nl : end;
        const char *colon = (const char *)memchr(line, ':', (size_t)(line_end - line));
        if (colon) {
            const char *mod = line;
            while (mod < colon && isspace((unsigned char)*mod)) mod++;
            const char *mod_end = colon;
            while (mod_end > mod && isspace((unsigned char)mod_end[-1])) mod_end--;
            if (!vr_token_matches(mod, (size_t)(mod_end - mod))) {
                const char *p = colon + 1;
                while (p < line_end) {
                    while (p < line_end && isspace((unsigned char)*p)) p++;
                    const char *tok = p;
                    while (p < line_end && !isspace((unsigned char)*p)) p++;
                    if (p > tok && vr_token_matches(tok, (size_t)(p - tok))) {
                        dependent = 1;
                        break;
                    }
                }
            }
        }
        if (dependent || !nl) break;
        line = nl + 1;
    }
    free(text);
    return dependent;
}

static int blocklist_has_vr(const char *blocklist_path) {
    size_t len = 0;
    char *text = read_small_text_file(blocklist_path, 128U * 1024U, &len);
    if (!text) return 0;
    int found = 0;
    const char *line = text;
    const char *end = text + len;
    while (line < end) {
        const char *nl = (const char *)memchr(line, '\n', (size_t)(end - line));
        const char *line_end = nl ? nl : end;
        const char *comment = (const char *)memchr(line, '#', (size_t)(line_end - line));
        const char *scan_end = comment ? comment : line_end;
        const char *p = line;
        while (p < scan_end && isspace((unsigned char)*p)) p++;
        const char *t1 = p;
        while (p < scan_end && !isspace((unsigned char)*p)) p++;
        if ((size_t)(p - t1) == 9 && memcmp(t1, "blocklist", 9) == 0) {
            while (p < scan_end && isspace((unsigned char)*p)) p++;
            const char *t2 = p;
            while (p < scan_end && !isspace((unsigned char)*p)) p++;
            if (vr_token_matches(t2, (size_t)(p - t2))) {
                found = 1;
                break;
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    free(text);
    return found;
}

static void neutralize_vr_in_dir(const char *dir) {
    static const char *const candidates[] = {
        "vr.ko", "vr.ko.gz", "vr.ko.xz", "vr.ko.zst", "vr.ko.lz4"
    };
    int has_vr = 0;
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        char candidate[320];
        int n = snprintf(candidate, sizeof(candidate), "%s/%s", dir, candidates[i]);
        if (n <= 0 || (size_t)n >= sizeof(candidate)) continue;
        struct stat st;
        if (lstat(candidate, &st) == 0 && S_ISREG(st.st_mode)) {
            has_vr = 1;
            break;
        }
    }
    if (!has_vr || non_vr_depends_on_vr(dir)) return;

    char blocklist_path[320];
    int n = snprintf(blocklist_path, sizeof(blocklist_path), "%s/modules.blocklist", dir);
    if (n <= 0 || (size_t)n >= sizeof(blocklist_path)) return;
    if (blocklist_has_vr(blocklist_path)) return;

    int fd = open(blocklist_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd >= 0) {
        static const char entry[] = "\nblocklist vr\n";
        (void)write(fd, entry, sizeof(entry) - 1);
        (void)close(fd);
    }
}

static void neutralize_first_stage_vr(void) {
    static const char *const roots[] = {
        "/lib/modules",
        "/first_stage_ramdisk/lib/modules",
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        struct stat st;
        if (lstat(roots[i], &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        neutralize_vr_in_dir(roots[i]);
        DIR *dir = opendir(roots[i]);
        if (!dir) continue;
        struct dirent *ent;
        while ((ent = readdir(dir)) != NULL) {
            if (ent->d_name[0] == '.') continue;
            char sub[320];
            int n = snprintf(sub, sizeof(sub), "%s/%s", roots[i], ent->d_name);
            if (n <= 0 || (size_t)n >= sizeof(sub)) continue;
            if (lstat(sub, &st) == 0 && S_ISDIR(st.st_mode)) {
                neutralize_vr_in_dir(sub);
            }
        }
        (void)closedir(dir);
    }
}
#endif

int maplesu_ultra_first_stage(char *const argv[], char *const envp[]) {
    if (getpid() != 1) return 64;

    // Keeping both paths in / preserves a relative original-init symlink's parent.
    // Atomic replacement avoids an unlink window; a failed rename leaves its source.
    const char *original = "/init.maplesu.orig";
    const int restored = rename(original, "/init");
    const int restore_error = restored < 0 ? errno : 0;
    const char *target = restored == 0 ? "/init" : original;
    if (restore_error) report_failure("rename", original, restore_error);

    load_bridge_once();
#ifndef MAPLESU_ULTRA_INIT_OS_FIXTURE
    neutralize_first_stage_vr();
#endif
    // Both load outcomes hand off in the same PID with the untouched kernel vectors.
    // On rename failure /init may still be this shim, so only execute the original.
    do {
        execve(target, argv, envp);
    } while (errno == EINTR);
    const int error = errno;
    report_failure("execve", target, error);
    return 126;
}
