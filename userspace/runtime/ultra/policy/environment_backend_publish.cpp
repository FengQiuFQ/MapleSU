// The source Helper carries its exact paired DSO, including offline boot installs.
#include "../upgrade/executable_publish.h"
#include "environment_backend_identity.h"
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef MAPLESU_POLICY_DIRECTORY
#define MAPLESU_POLICY_DIRECTORY "/data"
#endif

extern "C" const unsigned char maplesu_paired_backend_start[];
extern "C" const unsigned char maplesu_paired_backend_end[];

namespace {
struct Fd {
    int value;
    ~Fd() { const int saved = errno; if (value >= 0) close(value); errno = saved; }
    bool close_checked() { const int fd = value; value = -1; return close(fd) == 0; }
};
constexpr char context[] = "u:object_r:system_file:s0";
int failed(KModErr result, int error) {
    errno = error;
    return static_cast<int>(result);
}
bool matches(int directory, const unsigned char* bytes, size_t size) {
    Fd file{openat(directory, MAPLESU_POLICY_BACKEND_FILE,
                   O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
    struct stat st{};
    if (file.value < 0 || fstat(file.value, &st)) return false;
    if (!S_ISREG(st.st_mode) || st.st_uid || st.st_nlink != 1 ||
        (st.st_mode & 07777) != 0700 || st.st_size != static_cast<off_t>(size)) { errno = EIO; return false; }
    char label[64];
    const ssize_t label_size = fgetxattr(file.value, "security.selinux", label, sizeof(label));
    if (label_size < 0) return false;
    if (label_size != sizeof(context) || memcmp(label, context, sizeof(context))) { errno = EIO; return false; }
    unsigned char buffer[16384];
    size_t offset = 0;
    while (offset < size) {
        const ssize_t count = read(file.value, buffer, std::min(size - offset, sizeof(buffer)));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return false;
        if (!count || memcmp(buffer, bytes + offset, static_cast<size_t>(count))) { errno = EIO; return false; }
        offset += static_cast<size_t>(count);
    }
    return file.close_checked();
}
}

extern "C" int maplesu_environment_policy_publish(void) {
    if (getuid() || geteuid()) return failed(KModErr::ERR_MODULE_ROOT_KEY, EPERM);
    const auto* bytes = maplesu_paired_backend_start;
    const size_t size = reinterpret_cast<uintptr_t>(maplesu_paired_backend_end) -
                        reinterpret_cast<uintptr_t>(bytes);
    if (size != MAPLESU_POLICY_BACKEND_SIZE || size < sizeof(maplesu_policy_backend_note) ||
        MAPLESU_POLICY_BACKEND_NOTE_OFFSET > size - sizeof(maplesu_policy_backend_note) ||
        memcmp(bytes + MAPLESU_POLICY_BACKEND_NOTE_OFFSET, maplesu_policy_backend_note,
               sizeof(maplesu_policy_backend_note))) return failed(KModErr::ERR_MODULE_PARAM, EINVAL);
    Fd directory{open(MAPLESU_POLICY_DIRECTORY, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
    if (directory.value < 0) return failed(KModErr::ERR_MODULE_OPEN_DIR, errno);
    const char* parts[] = {"adb", "maplesu", "bin"};
    for (unsigned i = 0; i < 3; ++i) {
        const bool created = mkdirat(directory.value, parts[i], i == 2 ? 0755 : 0700) == 0;
        if (!created && errno != EEXIST) return failed(KModErr::ERR_MODULE_OPEN_DIR, errno);
        Fd next{openat(directory.value, parts[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)};
        struct stat st{};
        if (next.value < 0 || fstat(next.value, &st)) return failed(KModErr::ERR_MODULE_OPEN_DIR, errno);
        if (st.st_uid || (st.st_mode & 0022)) return failed(KModErr::ERR_MODULE_OPEN_DIR, EPERM);
        if (created && (fsync(next.value) || fsync(directory.value)))
            return failed(KModErr::ERR_MODULE_WRITE_FILE, errno);
        if (!directory.close_checked()) return failed(KModErr::ERR_MODULE_OPEN_DIR, errno);
        directory.value = next.value;
        next.value = -1;
    }
    if (matches(directory.value, bytes, size)) return 0;
    const auto published = maplesu_publish_private_backend_at(directory.value,
        MAPLESU_POLICY_BACKEND_FILE, bytes, size, context);
    if (is_failed(published)) return static_cast<int>(published);
    if (!matches(directory.value, bytes, size)) return failed(KModErr::ERR_MODULE_WRITE_FILE, errno);
    return 0;
}
