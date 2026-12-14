// Real first-boot loader, exact embedded DSO and shared atomic publisher.
#include "module_err_def.h"
#include "environment_backend_identity.h"
#include <cassert>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <vector>

extern "C" int maplesu_environment_policy_load(void);
extern "C" int maplesu_environment_policy_publish(void);
extern "C" const unsigned char maplesu_paired_backend_start[];
extern "C" const unsigned char maplesu_paired_backend_end[];
static std::string scenario;
static bool armed = false;
static bool renamed = false;
static unsigned writes = 0;
static unsigned labels = 0;
extern "C" ssize_t __real_write(int, const void*, size_t);
extern "C" ssize_t __wrap_write(int fd, const void* bytes, size_t size) {
    if (armed) {
        ++writes;
        if (scenario == "power_loss") {
            const size_t partial = size > 17 ? 17 : size;
            assert(__real_write(fd, bytes, partial) == static_cast<ssize_t>(partial));
            _exit(77);
        }
        if (scenario == "write_failure") { errno = ENOSPC; return -1; }
        if (scenario == "short_write" && size > 3) size = 3;
    }
    return __real_write(fd, bytes, size);
}
extern "C" int __real_fsync(int);
extern "C" int __wrap_fsync(int fd) {
    struct stat st{};
    assert(fstat(fd, &st) == 0);
    if (armed && ((scenario == "file_sync_failure" && S_ISREG(st.st_mode)) ||
                  (scenario == "directory_sync_failure" && S_ISDIR(st.st_mode)))) {
        errno = EIO; return -1;
    }
    return __real_fsync(fd);
}
extern "C" int __real_fsetxattr(int, const char*, const void*, size_t, int);
extern "C" ssize_t __real_fgetxattr(int, const char*, void*, size_t);
extern "C" int __wrap_fsetxattr(int fd, const char* name, const void* value, size_t size, int flags) {
    assert(!strcmp(name, "security.selinux"));
    if (armed) {
        ++labels;
        if (scenario == "label_failure" || scenario == "idempotent") { errno = EACCES; return -1; }
    }
    return __real_fsetxattr(fd, "user.maplesu.selinux", value, size, flags);
}
extern "C" ssize_t __wrap_fgetxattr(int fd, const char* name, void* value, size_t size) {
    assert(!strcmp(name, "security.selinux"));
    if (armed && renamed && scenario == "readback_access_failure") { errno = EACCES; return -1; }
    return __real_fgetxattr(fd, "user.maplesu.selinux", value, size);
}
extern "C" int __real_renameat(int, const char*, int, const char*);
extern "C" int __wrap_renameat(int from, const char* old_name, int to, const char* new_name) {
    if (armed && scenario == "rename_failure") { errno = EIO; return -1; }
    const int rc = __real_renameat(from, old_name, to, new_name);
    if (rc == 0 && armed) renamed = true;
    if (rc == 0 && armed && scenario == "readback_corruption") {
        int fd = openat(to, new_name, O_WRONLY | O_NOFOLLOW);
        assert(fd >= 0 && ftruncate(fd, 1) == 0 && close(fd) == 0);
    }
    return rc;
}
extern "C" uid_t __real_getuid(void);
extern "C" uid_t __real_geteuid(void);
extern "C" uid_t __wrap_getuid(void) { return scenario == "nonroot" ? 10315 : __real_getuid(); }
extern "C" uid_t __wrap_geteuid(void) { return scenario == "nonroot" ? 10315 : __real_geteuid(); }
static std::vector<unsigned char> contents(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
static void store(const std::filesystem::path& path, const std::vector<unsigned char>& bytes) {
    int fd = open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0700);
    assert(fd >= 0);
    assert(__real_write(fd, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size()));
    constexpr char context[] = "u:object_r:system_file:s0";
    assert(__real_fsetxattr(fd, "user.maplesu.selinux", context, sizeof(context), 0) == 0);
    assert(close(fd) == 0);
}
int main(int argc, char** argv) {
    assert(argc == 2);
    scenario = argv[1];
    const std::filesystem::path root(MAPLESU_POLICY_DIRECTORY);
    const auto directory = root / "adb/maplesu/bin";
    const auto target = directory / MAPLESU_POLICY_BACKEND_FILE;
    const auto marker = root / "constructor";
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    const std::vector<unsigned char> expected(maplesu_paired_backend_start, maplesu_paired_backend_end);
    std::vector<unsigned char> old(37, 'o');
    if (scenario != "fresh" && scenario != "nonroot") std::filesystem::create_directories(directory);
    if (scenario == "idempotent" || scenario == "same_note_changed_bytes") {
        old = expected;
        if (scenario == "same_note_changed_bytes") old.back() ^= 0xff;
    }
    if (scenario != "fresh" && scenario != "nonroot") store(target, old);
    if (scenario == "truncated") assert(truncate(target.c_str(), 1) == 0);
    if (scenario == "symlink_parent") {
        std::filesystem::rename(directory, root / "other");
        assert(symlink((root / "other").c_str(), directory.c_str()) == 0);
    }
    if (scenario == "unsafe_parent") assert(chmod(directory.c_str(), 0777) == 0);
    if (scenario == "hardlink") assert(link(target.c_str(), (directory / "other.so").c_str()) == 0);
    if (scenario == "symlink_file") {
        std::filesystem::rename(target, directory / "other.so");
        assert(symlink("other.so", target.c_str()) == 0);
    }
    struct stat before{};
    if (scenario == "idempotent") assert(stat(target.c_str(), &before) == 0);
    armed = true;
    int result;
    if (scenario == "power_loss") {
        pid_t child = fork();
        assert(child >= 0);
        if (!child) _exit(maplesu_environment_policy_load());
        int status = 0;
        assert(waitpid(child, &status, 0) == child);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 77);
        assert(contents(target) == old && !std::filesystem::exists(marker));
        bool stage = false;
        for (const auto& entry : std::filesystem::directory_iterator(directory)) {
            if (entry.path().filename().string().find(".maplesu-exec-") == 0) {
                assert(entry.file_size() == 17);
                stage = true;
            }
        }
        assert(stage);
        scenario = "recovery";
    }
    errno = 0;
    result = maplesu_environment_policy_load();
    const int system_error = errno;
    const bool success = scenario == "fresh" || scenario == "idempotent" || scenario == "truncated" ||
        scenario == "same_note_changed_bytes" || scenario == "short_write" || scenario == "recovery";
    int expected_result = 0;
    int expected_errno = 0;
    if (scenario == "nonroot") expected_result = 1;
    else if (scenario == "write_failure") { expected_result = static_cast<int>(KModErr::ERR_MODULE_WRITE_FILE); expected_errno = ENOSPC; }
    else if (scenario == "readback_access_failure") { expected_result = static_cast<int>(KModErr::ERR_MODULE_WRITE_FILE); expected_errno = EACCES; }
    else if (scenario == "label_failure") { expected_result = static_cast<int>(KModErr::ERR_SET_FILE_SELINUX); expected_errno = EACCES; }
    else if (scenario == "file_sync_failure" || scenario == "directory_sync_failure" || scenario == "rename_failure" ||
             scenario == "readback_corruption") { expected_result = static_cast<int>(KModErr::ERR_MODULE_WRITE_FILE); expected_errno = EIO; }
    else if (scenario == "symlink_parent" || scenario == "unsafe_parent") expected_result = static_cast<int>(KModErr::ERR_MODULE_OPEN_DIR);
    else if (scenario == "symlink_file" || scenario == "hardlink") expected_result = static_cast<int>(KModErr::ERR_MODULE_OPEN_FILE);
    if (result != expected_result || (expected_errno && system_error != expected_errno) ||
            std::filesystem::exists(marker) != success) {
        fprintf(stderr, "FAIL paired boot %s rc=%d expected=%d errno=%d expectedErrno=%d constructor=%d\n",
            scenario.c_str(), result, expected_result, system_error, expected_errno,
            std::filesystem::exists(marker));
        return 1;
    }
    if (success) {
        assert(contents(target) == expected);
        struct stat st{};
        assert(stat(target.c_str(), &st) == 0 && (st.st_mode & 07777) == 0700 && st.st_uid == 0 && st.st_nlink == 1);
        if (scenario == "idempotent") assert(before.st_ino == st.st_ino && writes == 0 && labels == 0);
    } else if (scenario == "write_failure" || scenario == "label_failure" || scenario == "file_sync_failure" || scenario == "rename_failure") {
        assert(contents(target) == old);
        for (const auto& entry : std::filesystem::directory_iterator(directory))
            assert(entry.path().filename().string().find(".maplesu-exec-") != 0);
    }
    printf("PASS paired boot %s rc=%d errno=%d constructor=%d\n", scenario.c_str(), result, system_error, success);
    return 0;
}
