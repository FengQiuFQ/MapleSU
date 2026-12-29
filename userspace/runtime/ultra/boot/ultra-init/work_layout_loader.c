// SPDX-License-Identifier: GPL-3.0-only
#define _GNU_SOURCE
#include "work_layout.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static int read_btf(int fd, unsigned char **output, size_t *bytes)
{
    const size_t limit = 64U * 1024U * 1024U;
    size_t used = 0, capacity = 65536;
    unsigned char *data = malloc(capacity);
    if (!data) return -ENOMEM;
    int error = 0;
    for (;;) {
        if (used == capacity) {
            if (capacity == limit) {
                unsigned char extra;
                ssize_t count;
                do { count = read(fd, &extra, 1); } while (count < 0 && errno == EINTR);
                error = count > 0 ? -EFBIG : count < 0 ? -errno : 0;
                break;
            }
            const size_t next = capacity * 2;
            void *grown = realloc(data, next);
            if (!grown) { error = -ENOMEM; break; }
            data = grown; capacity = next;
        }
        const ssize_t count = read(fd, data + used, capacity - used);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { error = -errno; break; }
        if (!count) break;
        used += (size_t)count;
    }
    if (!error && !used) error = -EINVAL;
    if (error) free(data);
    else { *output = data; *bytes = used; }
    return error;
}

int msu_load_bridge_layout(unsigned char *module, size_t *bytes)
{
    if (!bytes) return -EINVAL;
    int error = msu_bridge_variant_present(module, *bytes);
    if (error <= 0) return error;
    int mounted = 0, created = 0;
    int fd = open("/sys/kernel/btf/vmlinux", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 && errno == ENOENT) {
        created = mkdir("/sys", 0755) == 0;
        if (!created && errno != EEXIST) return -errno;
        if (mount("sysfs", "/sys", "sysfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0) {
            error = -errno;
            if (created) (void)rmdir("/sys");
            return error;
        }
        mounted = 1;
        fd = open("/sys/kernel/btf/vmlinux", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    }
    unsigned char *btf = NULL;
    size_t btf_bytes = 0;
    error = fd < 0 ? (errno == ENOENT ? 0 : -errno) : read_btf(fd, &btf, &btf_bytes);
#ifndef MNT_DETACH
#define MNT_DETACH 2
#endif
    if (fd >= 0 && close(fd) < 0 && !error) error = -errno;
    if (mounted && umount2("/sys", MNT_DETACH) < 0 && !error) error = -errno;
    if (created && rmdir("/sys") < 0 && !error) error = -errno;
    if (!error) error = msu_bridge_variant_select(module, bytes, btf, btf_bytes);
    free(btf);
    return error;
}
