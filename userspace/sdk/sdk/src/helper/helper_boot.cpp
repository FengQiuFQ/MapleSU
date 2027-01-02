#include "private/bootstrap_runtime.h"
#include "maplesu_storage_private.h"
#include "maplesu_storage_worker_private.h"
#include "maplesu_module_environment_private.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <sys/klog.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;
namespace {
helper_context g_context;
constexpr char builtin_storage_id[] = "GEfQdKmhZSkuWJI2rs21JO39Xmp8XcZg";

KModErr acquire_worker_root(helper_context& context, maplesu::storage::WorkerScope& worker) {
    RETURN_IF_ERROR(worker.root());
    std::string directory;
    RETURN_IF_ERROR(maplesu::storage::current_kernel_directory(directory));
    return directory == std::string(context.env_dir) + "/" ? KModErr::OK : KModErr::ERR_MODULE_ROOT_KEY;
}

int capture_boot_context(helper_context& context, char* out, helper_u32 capacity) {
    const int fd = context.ops.open_path("/proc/thread-self/attr/current", HELPER_OPEN_READ, 0);
    if (fd < 0) return fd;
    helper_u32 used = 0;
    int result = 0;
    while (used < capacity) {
        const auto count = context.ops.read(fd, out + used, capacity - used);
        if (count < 0) { result = static_cast<int>(count); break; }
        if (!count) break;
        if (count > capacity - used) { result = HELPER_E_IO; break; }
        used += static_cast<helper_u32>(count);
    }
    if (!result && used == capacity) {
        char extra;
        const auto count = context.ops.read(fd, &extra, 1);
        if (count < 0) result = static_cast<int>(count);
        else if (count) result = HELPER_E_OVERFLOW;
    }
    const int closed = context.ops.close(fd);
    if (result) return result;
    if (closed) return closed;
    while (used && (out[used - 1] == '\0' || out[used - 1] == '\n')) --used;
    if (used >= capacity) return HELPER_E_OVERFLOW;
    if (!used || std::memchr(out, '\0', used)) return HELPER_E_INVAL;
    out[used] = 0;
    return 0;
}

class LogFile {
public:
    explicit LogFile(const char* self) {
        char path[HELPER_PATH_MAX + 5];
        if (snprintf(path, sizeof(path), "%s.log", self) <= 0) return;
        int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return;
        struct stat st{};
        if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid || st.st_nlink != 1) { close(fd); return; }
        if (st.st_size >= 256 * 1024) {
            (void)ftruncate(fd, 0);
            (void)lseek(fd, 0, SEEK_SET);
        }
        fflush(nullptr);
        out_ = dup(STDOUT_FILENO); err_ = dup(STDERR_FILENO);
        if (out_ >= 0 && err_ >= 0) { dup2(fd, STDOUT_FILENO); dup2(fd, STDERR_FILENO); }
        close(fd);
    }
    void restore() {
        fflush(nullptr);
        if (out_ >= 0) { dup2(out_, STDOUT_FILENO); close(out_); out_ = -1; }
        if (err_ >= 0) { dup2(err_, STDERR_FILENO); close(err_); err_ = -1; }
    }
    ~LogFile() { restore(); }
private:
    int out_ = -1, err_ = -1;
};

int read_self_path(helper_context& context, char* const argv[]) {
    helper_u32 length = 0;
    int result = context.ops.read_self_path(context.self_path, sizeof(context.self_path), &length);
    if (result || !length) {
        length = helper_strlen(argv[0]);
        if (!length || length >= sizeof(context.self_path)) return HELPER_E_INVAL;
        helper_memcopy(context.self_path, argv[0], length + 1);
    }
    return HELPER_OK;
}
helper_i64 locate(helper_context& context) {
    char expected[HELPER_PATH_MAX];
    helper_memcopy(context.module_id, HELPER_MODULE_ID, sizeof(HELPER_MODULE_ID));
    helper_memzero(context.env_dir, sizeof(context.env_dir));
    maplesu_installation_state_v3 installation{};
    const KModErr read = kernel_module::maplesu_request_helper_vendor(MAPLESU_INSTALLATION_READ, 0, installation);
    if (is_failed(read)) return static_cast<helper_i64>(read);
    helper_memcopy(context.env_dir, "/data/", 6);
    static_assert(sizeof(installation.name) == 16);
    helper_memcopy(context.env_dir + 6, installation.name, sizeof(installation.name));
    context.env_dir[6 + sizeof(installation.name)] = 0;
    if (snprintf(expected, sizeof(expected), "%s/init", context.env_dir) <= 0 ||
        !helper_streq(expected, context.self_path)) return HELPER_E_ACCES;
    const KModErr selected = kernel_module::maplesu_request_set_auth_mode(kernel_module::RequestAuthMode::EarlyHelper);
    if (is_failed(selected)) return static_cast<helper_i64>(selected);
    return HELPER_OK;
}
helper_i64 locate_hotload_legacy(helper_context& context, bool& used_legacy) {
    used_legacy = false;
    const char* fd_env = std::getenv("MAPLESU_HOTLOAD_CRED_FD");
    if (!fd_env || !*fd_env) return HELPER_OK;
    char* end = nullptr;
    const long fd_val = std::strtol(fd_env, &end, 10);
    unsetenv("MAPLESU_HOTLOAD_CRED_FD");
    if (!end || *end != '\0' || fd_val < 3 || fd_val > 65535) return HELPER_E_INVAL;
    const int fd = static_cast<int>(fd_val);
    char credential[49]{};
    size_t done = 0;
    while (done < 48) {
        const ssize_t n = ::read(fd, credential + done, 48 - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        done += static_cast<size_t>(n);
    }
    ::close(fd);
    auto scrub = [&]() {
        volatile char* p = credential;
        for (size_t i = 0; i < sizeof(credential); ++i) p[i] = 0;
    };
    if (done != 48) { scrub(); return HELPER_E_INVAL; }
    credential[48] = '\0';
    const KModErr selected = kernel_module::maplesu_request_select_legacy(credential);
    scrub();
    if (is_failed(selected)) return static_cast<helper_i64>(selected);
    std::string dir;
    const KModErr dir_err = maplesu::storage::current_kernel_directory(dir);
    if (is_failed(dir_err) || dir.empty() || dir.size() >= sizeof(context.env_dir)) {
        kernel_module::maplesu_request_clear_legacy();
        return static_cast<helper_i64>(is_failed(dir_err) ? dir_err : KModErr::ERR_MODULE_ROOT_KEY);
    }
    while (dir.size() > 1 && dir.back() == '/') dir.pop_back();
    helper_memcopy(context.module_id, HELPER_MODULE_ID, sizeof(HELPER_MODULE_ID));
    helper_memzero(context.env_dir, sizeof(context.env_dir));
    helper_memcopy(context.env_dir, dir.c_str(), dir.size());
    char expected[HELPER_PATH_MAX];
    if (snprintf(expected, sizeof(expected), "%s/init", context.env_dir) <= 0 ||
        !helper_streq(expected, context.self_path)) {
        kernel_module::maplesu_request_clear_legacy();
        return HELPER_E_ACCES;
    }
    used_legacy = true;
    return HELPER_OK;
}
int take_lock(helper_context& context, bool wait) {
    char path[HELPER_PATH_MAX];
    int result = helper_state_path(&context, HELPER_SUFFIX_LOCK, path, sizeof(path));
    if (result) return result;
    context.lock_fd = context.ops.open_path(path, HELPER_OPEN_READ | HELPER_OPEN_WRITE |
        HELPER_OPEN_CREATE | HELPER_OPEN_NOFOLLOW, 0600);
    if (context.lock_fd < 0) return context.lock_fd;
    return context.ops.flock_dir(context.lock_fd, HELPER_LOCK_EX | (wait ? 0 : HELPER_LOCK_NB));
}
int unlock(helper_context& context) {
    if (context.lock_fd >= 0) {
        const int unlocked = context.ops.flock_dir(context.lock_fd, HELPER_LOCK_UN);
        const int closed = context.ops.close(context.lock_fd);
        context.lock_fd = -1;
        return unlocked ? unlocked : closed;
    }
    return HELPER_OK;
}

constexpr const char* capability_suffix = ".boot_session.capability";
constexpr helper_u32 capability_size = 88;

void store_u64(char* bytes, helper_u64 value) {
    for (helper_u32 i = 0; i < 8; ++i) bytes[i] = static_cast<char>(value >> (i * 8));
}
helper_u64 load_u64(const char* bytes) {
    helper_u64 value = 0;
    for (helper_u32 i = 0; i < 8; ++i)
        value |= static_cast<helper_u64>(static_cast<unsigned char>(bytes[i])) << (i * 8);
    return value;
}
void work_identity(const struct stat& info, helper_u64* identity) {
    identity[0] = info.st_dev; identity[1] = info.st_ino;
    identity[2] = info.st_ctim.tv_sec; identity[3] = info.st_ctim.tv_nsec;
}
int read_work_identity(helper_context& context, helper_u64* identity) {
    char path[HELPER_PATH_MAX], receipt[HELPER_RECEIPT_LEN];
    int result = helper_state_path(&context, HELPER_SUFFIX_WORK, path, sizeof(path));
    if (result) return result;
    const int fd = context.ops.open_path(path, HELPER_OPEN_READ | HELPER_OPEN_NOFOLLOW |
        HELPER_OPEN_NONBLOCK, 0);
    if (fd < 0) return fd;
    struct stat before{}, after{};
    if (fstat(fd, &before)) result = -errno;
    if (!result && (!S_ISREG(before.st_mode) || before.st_uid || before.st_nlink != 1 ||
        before.st_size != HELPER_RECEIPT_LEN)) result = HELPER_E_INVAL;
    if (!result) {
        const long long count = context.ops.read(fd, receipt, sizeof(receipt));
        if (count < 0) result = static_cast<int>(count);
        else if (count != HELPER_RECEIPT_LEN || receipt[HELPER_BOOT_ID_LEN] != '\n' ||
            !helper_memeq(receipt, context.boot_id, HELPER_BOOT_ID_LEN)) result = HELPER_E_INVAL;
    }
    if (!result && fstat(fd, &after)) result = -errno;
    helper_u64 check[4];
    if (!result) {
        work_identity(before, identity); work_identity(after, check);
        if (!helper_memeq(identity, check, sizeof(check)) || after.st_size != before.st_size ||
            after.st_uid || after.st_nlink != 1) result = HELPER_E_INVAL;
    }
    if (context.ops.close(fd) && !result) result = HELPER_E_IO;
    return result;
}
void record_capability(helper_context& context) {
    char bytes[capability_size]{};
    helper_u64 identity[4];
    int result = read_work_identity(context, identity);
    if (!result) {
        helper_memcopy(bytes, "MSCAP01\n", 8);
        helper_memcopy(bytes + 8, context.boot_id, HELPER_BOOT_ID_LEN);
        bytes[44] = context.capability_stage;
        for (helper_u32 i = 0; i < 4; ++i) store_u64(bytes + 48 + i * 8, identity[i]);
        store_u64(bytes + 80, static_cast<helper_u64>(context.capability_error));
        result = helper_session_publish(&context, capability_suffix, bytes, sizeof(bytes));
    }
    context.capability_record_error = result;
}
void read_capability(helper_context& context) {
    helper_u64 identity[4], current[4];
    int result = read_work_identity(context, identity);
    char path[HELPER_PATH_MAX], bytes[capability_size];
    if (!result) result = helper_state_path(&context, capability_suffix, path, sizeof(path));
    if (!result) {
        const int fd = context.ops.open_path(path, HELPER_OPEN_READ | HELPER_OPEN_NOFOLLOW |
            HELPER_OPEN_NONBLOCK, 0);
        if (fd < 0) result = fd;
        else {
            helper_stat_info info;
            result = context.ops.fstat(fd, &info);
            if (!result && (!info.is_reg || info.uid || info.nlink != 1 || info.size != sizeof(bytes)))
                result = HELPER_E_INVAL;
            if (!result) {
                const long long count = context.ops.read(fd, bytes, sizeof(bytes));
                result = count < 0 ? static_cast<int>(count) :
                    (count == sizeof(bytes) ? HELPER_OK : HELPER_E_IO);
            }
            if (context.ops.close(fd) && !result) result = HELPER_E_IO;
        }
    }
    if (!result && (!helper_memeq(bytes, "MSCAP01\n", 8) ||
        !helper_memeq(bytes + 8, context.boot_id, HELPER_BOOT_ID_LEN) || bytes[45] || bytes[46] || bytes[47]))
        result = HELPER_E_INVAL;
    if (!result) for (helper_u32 i = 0; i < 4; ++i)
        if (load_u64(bytes + 48 + i * 8) != identity[i]) result = HELPER_E_INVAL;
    if (!result) result = read_work_identity(context, current);
    if (!result && !helper_memeq(identity, current, sizeof(identity))) result = HELPER_E_INVAL;
    if (!result) {
        const helper_u64 value = load_u64(bytes + 80);
        const helper_i64 error = value <= 0x7fffffffffffffffULL ? static_cast<helper_i64>(value) :
            -1 - static_cast<helper_i64>(~value);
        const char stage = bytes[44];
        if ((stage != 'C' && stage != 'P' && stage != 'U') || (stage == 'C' ? error != 0 : error == 0))
            result = HELPER_E_INVAL;
        else { context.capability_stage = stage; context.capability_error = error; }
    }
    context.capability_record_error = result;
}
int capability_result(helper_context& context, int result) {
    char stage[] = {context.capability_stage, 0};
    helper_log_pair(&context, "module-capability stage=", stage);
    helper_log_error(&context, "module-capability rc=", context.capability_error);
    if (context.capability_record_error)
        helper_log_error(&context, "module-capability record rc=", context.capability_record_error);
    return result;
}

bool os_safemode_requested() {
    char prop[PROP_VALUE_MAX]{};
    if (__system_property_get("persist.sys.safemode", prop) > 0 && helper_streq(prop, "1"))
        return true;
    prop[0] = '\0';
    if (__system_property_get("ro.sys.safemode", prop) > 0 && helper_streq(prop, "1"))
        return true;
    return false;
}

void disable_script_modules_in_dir(const char* root) {
    DIR* dir = opendir(root);
    if (!dir) return;
    const int dfd = dirfd(dir);
    while (struct dirent* entry = readdir(dir)) {
        if (!entry->d_name[0] || entry->d_name[0] == '.') continue;
        struct stat st{};
        if (fstatat(dfd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode))
            continue;
        char marker[HELPER_PATH_MAX];
        const int n = snprintf(marker, sizeof(marker), "%s/%s/disable", root, entry->d_name);
        if (n <= 0 || static_cast<size_t>(n) >= sizeof(marker)) continue;
        const int fd = open(marker, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd >= 0) close(fd);
    }
    closedir(dir);
}

void disable_all_script_modules() {
    disable_script_modules_in_dir("/data/adb/modules");
    disable_script_modules_in_dir("/data/adb/modules_update");
}

bool kernel_safemode_requested(helper_context& context,
                               std::optional<maplesu::storage::WorkerScope>& worker) {
    if (!worker || !worker->owner_mode()) return false;
    try {
        const KModErr rooted = acquire_worker_root(context, *worker);
        if (is_failed(rooted)) return false;
        kernel_module::RequestSuRuntimeStatus status{};
        status.record.schema = MAPLESU_SU_RUNTIME_SAFEMODE_INPUT_MAGIC;
        if (is_ok(kernel_module::maplesu_request_owner_su_runtime(status)))
            return (status.record.flags & MAPLESU_SU_RUNTIME_BOOT_SAFEMODE) != 0;
    } catch (...) {
    }
    return false;
}

bool directory_has_enabled_script_modules(const char* root) {
    DIR* dir = opendir(root);
    if (!dir) return false;
    const int dfd = dirfd(dir);
    bool found = false;
    while (struct dirent* entry = readdir(dir)) {
        if (!entry->d_name[0] || entry->d_name[0] == '.') continue;
        struct stat st{};
        if (fstatat(dfd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode))
            continue;
        char marker[HELPER_PATH_MAX];
        if (snprintf(marker, sizeof(marker), "%s/%s/disable", root, entry->d_name) > 0 &&
            faccessat(AT_FDCWD, marker, F_OK, AT_SYMLINK_NOFOLLOW) == 0)
            continue;
        if (snprintf(marker, sizeof(marker), "%s/%s/remove", root, entry->d_name) > 0 &&
            faccessat(AT_FDCWD, marker, F_OK, AT_SYMLINK_NOFOLLOW) == 0)
            continue;
        found = true;
        break;
    }
    closedir(dir);
    return found;
}

bool directory_has_native_modules() {
    std::string system_directory;
    if (is_failed(maplesu::storage::current_system_directory(system_directory)) ||
        system_directory.empty())
        return false;
    const std::string modules_root = system_directory + "modules";
    DIR* dir = opendir(modules_root.c_str());
    if (!dir) return false;
    const int dfd = dirfd(dir);
    bool found = false;
    while (struct dirent* entry = readdir(dir)) {
        if (!entry->d_name[0] || entry->d_name[0] == '.') continue;
        struct stat st{};
        if (fstatat(dfd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode))
            continue;
        const std::string binary = modules_root + "/" + entry->d_name + "/" + entry->d_name;
        if (faccessat(AT_FDCWD, binary.c_str(), F_OK, AT_SYMLINK_NOFOLLOW) == 0) {
            found = true;
            break;
        }
    }
    closedir(dir);
    return found;
}

bool has_enabled_user_modules() {
    return directory_has_enabled_script_modules("/data/adb/modules") ||
        directory_has_enabled_script_modules("/data/adb/modules_update") ||
        directory_has_native_modules();
}
int dispatch_boot_event(helper_context& context, const char* event, char* const envp[], const char* boot_context);

bool kernel_contains(std::string_view text, std::string_view needle) {
    const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; };
    for (size_t i = 0; i + needle.size() <= text.size(); ++i) {
        size_t n = 0;
        while (n < needle.size() && lower(text[i + n]) == needle[n]) ++n;
        if (n == needle.size()) return true;
    }
    return false;
}
size_t kernel_line(std::string_view text, char* out, size_t capacity, bool& truncated) {
    size_t used = 0;
    bool redact_next = false, path_continuation = false;
    const auto append = [&](std::string_view value) {
        for (const char c : value) {
            if (used + 1 >= capacity) { truncated = true; return; }
            out[used++] = c >= ' ' && static_cast<unsigned char>(c) < 127 ? c : '?';
        }
    };
    for (size_t start = 0; start < text.size();) {
        if (text[start] <= ' ') { append(" "); ++start; continue; }
        size_t end = start;
        char quote = 0;
        while (end < text.size()) {
            const char c = text[end];
            if (!quote && c <= ' ') break;
            if (c == '\'' || c == '"') {
                if (!quote) quote = c;
                else if (quote == c) quote = 0;
            }
            ++end;
        }
        const auto token = text.substr(start, end - start);
        const auto separator = token.find_first_of("=:");
        const auto label = token.substr(0, separator);
        bool tag = separator != std::string_view::npos && !label.empty();
        for (const char c : label)
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-')) tag = false;
        const bool sensitive = kernel_contains(label, "key") || kernel_contains(label, "token") ||
            kernel_contains(label, "handle") || kernel_contains(label, "credential") ||
            kernel_contains(label, "secret") || kernel_contains(label, "session");
        // A new tag after an empty sensitive value is a separate field.
        if (tag) { redact_next = false; path_continuation = false; }
        if (redact_next && (token == "=" || token == ":")) append(token);
        else if (redact_next) { append("<redacted>"); redact_next = false; }
        else if (path_continuation) append("<path-part>");
        else if (sensitive) {
            append(label);
            if (separator != std::string_view::npos) {
                append(token.substr(separator, 1));
                if (separator + 1 < token.size()) append("<redacted>");
                else redact_next = true;
            } else redact_next = true;
        } else {
            const auto path = token.find('/');
            if (path != std::string_view::npos) {
                append(token.substr(0, path)); append("<path>");
                path_continuation = token.find_first_of("\"'") == std::string_view::npos || quote;
            } else {
                size_t atom = 0;
                bool opaque = false;
                for (const char c : token) {
                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                        if (++atom >= 32) opaque = true;
                    } else atom = 0;
                }
                append(opaque ? std::string_view("<redacted>") : token);
            }
        }
        start = end;
    }
    out[used++] = '\n';
    return used;
}
void capture_boot_kernel(helper_context& context, helper_i64 error) noexcept {
    kernel_module::CleanupReceiptScope preserve;
    const int failure_errno = errno;
    constexpr size_t read_capacity = 256 * 1024, output_capacity = 64 * 1024, header_capacity = 512;
    std::unique_ptr<char[]> storage(new (std::nothrow) char[read_capacity + output_capacity]);
    int source_rc = -1, source_errno = ENOMEM;
    size_t used = 0, kept = 0;
    bool truncated = false;
    if (storage) {
        errno = 0;
        source_rc = klogctl(3 /* READ_ALL: no consume or clear */, storage.get(), read_capacity);
        source_errno = source_rc < 0 ? errno : 0;
        if (source_rc > 0 && source_rc <= static_cast<int>(read_capacity)) {
            char* const output = storage.get() + read_capacity;
            size_t end = source_rc;
            while (end) {
                if (storage[end - 1] == '\n') --end;
                size_t start = end;
                while (start && storage[start - 1] != '\n') --start;
                const std::string_view line(storage.get() + start, end - start);
                if (kernel_contains(line, "maplesu") || kernel_contains(line, "earlyinit") ||
                    kernel_contains(line, "secureguard") || kernel_contains(line, "secure_guard") ||
                    kernel_contains(line, "oplus")) {
                    char sanitized[2048];
                    const size_t length = kernel_line(line, sanitized, sizeof(sanitized), truncated);
                    if (used + length > output_capacity - header_capacity) { truncated = true; break; }
                    used += length;
                    std::memcpy(output + output_capacity - used, sanitized, length);
                    ++kept;
                }
                end = start;
            }
        }
    }
    char header[header_capacity];
    const int length = std::snprintf(header, sizeof(header),
        "MSUKERNEL3 boot=%s pid=%d code=%lld errno=%d source_attempted=%u source_rc=%d source_errno=%d "
        "read_cap=%zu source_capped=%u output_truncated=%u kept_lines=%zu\n",
        context.boot_id, static_cast<int>(getpid()), static_cast<long long>(error), failure_errno,
        storage ? 1U : 0U, source_rc, source_errno, read_capacity,
        source_rc == static_cast<int>(read_capacity), truncated, kept);
    if (length <= 0 || length >= static_cast<int>(sizeof(header))) return;
    const char* bytes = header;
    if (storage) {
        char* const output = storage.get() + read_capacity;
        std::memmove(output + length, output + output_capacity - used, used);
        std::memcpy(output, header, length);
        bytes = output;
    }
    helper_log(&context, header);
    const int written = helper_session_publish(&context, HELPER_SUFFIX_BOOT_KERNEL, bytes,
        static_cast<helper_u32>(length + used));
    if (written) helper_log_error(&context, "bootstrap-kernel-write rc=", written);
}
int fail_initialization(helper_context& context, helper_i64 error) {
    capture_boot_kernel(context, error);
    helper_log_error(&context, "bootstrap-initialize rc=", error);
    return HELPER_EXIT_ENVIRONMENT;
}

int boot_child(helper_context& context, std::optional<maplesu::storage::WorkerScope>& worker,
               const char* before_modules = nullptr, char* const envp[] = nullptr,
               const char* boot_context = nullptr, int* out_safemode = nullptr) {
    if (out_safemode) *out_safemode = 0;
    helper_u32 length = 0;
    int result = context.ops.read_boot_id(context.boot_id, sizeof(context.boot_id), &length);
    if (result || !helper_boot_id_valid(context.boot_id, length)) return HELPER_EXIT_ENVIRONMENT;
    helper_log_pair(&context, "boot-session attempt: ", context.boot_id);
    bool has_modules = has_enabled_user_modules();
    const bool os_safemode = os_safemode_requested();
    int action = HELPER_SESSION_NORMAL;
    result = helper_session_begin_ex(&context, has_modules ? 1 : 0, os_safemode ? 1 : 0, &action);
    if (result) {
        helper_log_error(&context, "boot-session rc=", result);
        return HELPER_EXIT_ENVIRONMENT;
    }
    if (action == HELPER_SESSION_COMPLETED) {
        read_capability(context);
        return before_modules ? dispatch_boot_event(context, before_modules, envp, boot_context) : HELPER_EXIT_OK;
    }
    if (action == HELPER_SESSION_PROTECTED_READY) {
        if (out_safemode) *out_safemode = 1;
        read_capability(context);
        return HELPER_EXIT_OK;
    }

    // Core SU & Manager Root runtime ALWAYS initializes, including in SafeMode,
    // so Manager retains full Root/SU/module-disable/uninstall authority.
    try {
        const KModErr core = maplesu::bootstrap::initialize_core(context, worker);
        if (is_failed(core)) return fail_initialization(context, static_cast<int64_t>(core));
    } catch (...) {
        return fail_initialization(context, HELPER_E_UNKNOWN);
    }

    // Native .msumod modules live under the authenticated SDK system directory,
    // which is only bound and readable after initialize_core(). Re-check here so
    // native-only installations arm and honor module crash protection too.
    if (!has_modules) {
        if (worker && worker->owner_mode()) {
            try {
                (void)acquire_worker_root(context, *worker);
            } catch (...) {
            }
        }
        has_modules = has_enabled_user_modules();
        if (has_modules && action != HELPER_SESSION_PROTECTED) {
            int native_action = HELPER_SESSION_NORMAL;
            if (helper_session_begin_ex(&context, 1, os_safemode ? 1 : 0, &native_action) == HELPER_OK &&
                native_action == HELPER_SESSION_PROTECTED) {
                action = HELPER_SESSION_PROTECTED;
            }
        }
    }

    // Always consume and disarm the early boot volume-down kprobe once core is up,
    // matching KernelSU's first-screen 3x Volume-Down Safe Mode contract.
    if (kernel_safemode_requested(context, worker) && action != HELPER_SESSION_PROTECTED) {
        helper_log(&context, "kernel volume-key safemode detected; skipping user modules");
        action = HELPER_SESSION_PROTECTED;
    }

    if (action == HELPER_SESSION_PROTECTED) {
        if (out_safemode) *out_safemode = 1;
        helper_log(&context, "boot-session safemode: core initialized, disabling and skipping user modules");
        if (worker) {
            try {
                const KModErr rooted = acquire_worker_root(context, *worker);
                if (is_failed(rooted)) {
                    helper_log_error(&context, "boot-worker-commit-root rc=", static_cast<int64_t>(rooted));
                    return HELPER_EXIT_ENVIRONMENT;
                }
            } catch (...) {
                helper_log_error(&context, "boot-worker-commit-root rc=", HELPER_E_UNKNOWN);
                return HELPER_EXIT_ENVIRONMENT;
            }
        }
        disable_all_script_modules();
        context.capability_stage = 'C';
        context.capability_error = 0;
        result = helper_session_finish_protected(&context);
        if (result) {
            helper_log_error(&context, "boot-session-protected-finish rc=", result);
            return HELPER_EXIT_ENVIRONMENT;
        }
        record_capability(context);
        return HELPER_EXIT_OK;
    }

    if (has_modules) {
        if (worker) {
            try {
                const KModErr rooted = acquire_worker_root(context, *worker);
                if (is_failed(rooted)) {
                    helper_log_error(&context, "boot-worker-arm-root rc=", static_cast<int64_t>(rooted));
                    return HELPER_EXIT_ENVIRONMENT;
                }
            } catch (...) {
                helper_log_error(&context, "boot-worker-arm-root rc=", HELPER_E_UNKNOWN);
                return HELPER_EXIT_ENVIRONMENT;
            }
        }
        const int armed = helper_session_arm_modules(&context);
        if (armed) {
            helper_log_error(&context, "boot-session-arm rc=", armed);
            return HELPER_EXIT_ENVIRONMENT;
        }
    }

    int event_result = HELPER_EXIT_OK;
    try {
        if (before_modules) {
            // The actual post-fs-data consumer finishes common scripts, module
            // policy, properties and mounts before a native Zygisk host loads.
            event_result = dispatch_boot_event(context, before_modules, envp, boot_context);
            if (event_result) helper_log_error(&context, "boot-event rc=", event_result);
        }
        const KModErr modules = maplesu::bootstrap::initialize_modules(context);
        if (is_failed(modules)) return fail_initialization(context, static_cast<int64_t>(modules));
    } catch (...) { return fail_initialization(context, HELPER_E_UNKNOWN); }

    if (worker) {
        try {
            const KModErr rooted = acquire_worker_root(context, *worker);
            if (is_failed(rooted)) {
                helper_log_error(&context, "boot-worker-commit-root rc=", static_cast<int64_t>(rooted));
                return event_result ? event_result : HELPER_EXIT_ENVIRONMENT;
            }
        } catch (...) {
            helper_log_error(&context, "boot-worker-commit-root rc=", HELPER_E_UNKNOWN);
            return event_result ? event_result : HELPER_EXIT_ENVIRONMENT;
        }
    }
    result = helper_session_finish(&context);
    if (result) {
        helper_log_error(&context, "boot-session-finish rc=", result);
        return HELPER_EXIT_ENVIRONMENT;
    }
    record_capability(context);
    helper_log_pair(&context, "boot session:", context.boot_id);
    return event_result;
}

int exec_boot_event_child(helper_context& context, const char* dispatcher,
                          const char* event, char* const envp[], const char* boot_context) {
    if (context.lock_fd >= 0) {
        const int closed = context.ops.close(context.lock_fd);
        context.lock_fd = -1;
        if (closed) {
            helper_log_error(&context, "boot-event-child-lock-close rc=", closed);
            return HELPER_EXIT_ENVIRONMENT;
        }
    }
    maplesu::storage::WorkerScope worker;
    maplesu::module_environment::Environment environment;
    if (worker.owner_mode()) {
        const KModErr rooted = acquire_worker_root(context, worker);
        if (is_failed(rooted)) {
            helper_log_error(&context, "boot-event-child-root rc=", static_cast<int64_t>(rooted));
            return HELPER_EXIT_ENVIRONMENT;
        }
    }
    const auto version = maplesu::bootstrap::sdk_version();
    const KModErr captured = maplesu::module_environment::capture(
        version.major, version.minor, version.patch, envp ? envp : environ, environment);
    if (is_failed(captured)) {
        helper_log_error(&context, "boot-event-environment rc=", static_cast<int64_t>(captured));
        return HELPER_EXIT_ENVIRONMENT;
    }
    if (worker.owner_mode()) {
        // ROOT selects the worker's shell domain. Only this actual boot-event
        // child resumes the domain established by its caller, also carrying it
        // across exec; ordinary Root workers and SU Profiles keep their contract.
        if (!boot_context || !*boot_context) return HELPER_EXIT_ENVIRONMENT;
        for (const auto attribute : {MAPLESU_PROCATTR_CURRENT, MAPLESU_PROCATTR_EXEC}) {
            const KModErr restored = kernel_module::maplesu_request_owner_procattr(
                attribute, boot_context, static_cast<uint32_t>(std::strlen(boot_context) + 1));
            if (is_failed(restored)) {
                const int saved_errno = errno;
                helper_log_error(&context, attribute == MAPLESU_PROCATTR_CURRENT ?
                    "boot-event-context-current rc=" : "boot-event-context-exec rc=", static_cast<int64_t>(restored));
                helper_log_error(&context, "boot-event-context errno=", saved_errno);
                return HELPER_EXIT_ENVIRONMENT;
            }
        }
        // Exec keeps Root credentials after this worker's own session is closed.
        const KModErr closed = worker.close_checked();
        if (is_failed(closed)) {
            helper_log_error(&context, "boot-event-child-close rc=", static_cast<int64_t>(closed));
            return HELPER_EXIT_ENVIRONMENT;
        }
    }
    char* args[] = {const_cast<char*>("/system/bin/sh"), const_cast<char*>(dispatcher),
                    const_cast<char*>(event), nullptr};
    const int result = context.ops.execve(args[0], args, environment.data());
    helper_log_error(&context, "boot-event-exec rc=", result);
    return HELPER_EXIT_ENVIRONMENT;
}

int dispatch_boot_event(helper_context& context, const char* event, char* const envp[], const char* boot_context) {
    maplesu::storage::WorkerScope worker;
    const KModErr rooted = acquire_worker_root(context, worker);
    if (is_failed(rooted)) {
        helper_log_error(&context, "boot-event-root rc=", static_cast<int64_t>(rooted));
        return HELPER_EXIT_ENVIRONMENT;
    }
    // The executable scripts are persisted while installing/upgrading module
    // tools. Event execution reads no APK or Manager-private files.
    for (const char* parent : {"/data/adb", "/data/adb/maplesu", "/data/adb/maplesu/bin"}) {
        struct stat st{};
        if (lstat(parent, &st) || !S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0022)) {
            helper_log_pair(&context, "boot-event invalid parent: ", parent);
            return HELPER_EXIT_ENVIRONMENT;
        }
    }
    const char* dispatcher = "/data/adb/maplesu/bin/module-boot.sh";
    struct stat st{};
    if (lstat(dispatcher, &st) || !S_ISREG(st.st_mode) || st.st_uid || st.st_nlink != 1 ||
        (st.st_mode & 0022)) {
        helper_log(&context, "boot-event dispatcher is absent or invalid");
        return HELPER_EXIT_ENVIRONMENT;
    }
    helper_log_pair(&context, "boot-event: ", event);
    // Keep the initialized process alive to load native modules afterwards.
    // Detached scripts must inherit neither the helper lock nor its descriptor.
    fflush(nullptr);
    const pid_t child = fork();
    if (child == 0) {
        int result = HELPER_EXIT_ENVIRONMENT;
        try { result = exec_boot_event_child(context, dispatcher, event, envp, boot_context); }
        catch (...) { helper_log_error(&context, "boot-event-child rc=", HELPER_E_UNKNOWN); }
        _exit(result);
    }
    int status = 0;
    pid_t waited = -1;
    if (child > 0) do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (child < 0 || waited != child || !WIFEXITED(status)) {
        const int error = child < 0 || waited < 0 ? errno : HELPER_E_UNKNOWN;
        helper_log_error(&context, "boot-event-worker rc=", error);
        return HELPER_EXIT_ENVIRONMENT;
    }
    return WEXITSTATUS(status);
}

int boot_event_child(helper_context& context, std::optional<maplesu::storage::WorkerScope>& worker,
                     const char* event, char* const envp[], const char* boot_context) {
    int safemode_active = 0;
    if (helper_streq(event, "post-fs-data"))
        return boot_child(context, worker, event, envp, boot_context, &safemode_active);
    const int initialized = boot_child(context, worker, nullptr, nullptr, nullptr, &safemode_active);
    if (initialized || safemode_active) return initialized;
    return dispatch_boot_event(context, event, envp, boot_context);
}
int passthrough(helper_context& context, char* const argv[], char* const envp[]) {
    // Preserve the original init-only interception handoff and exact argv/env.
    if (prctl(PR_SET_NAME, "zygote64", 0, 0, 0)) return errno;
    const int executed = context.ops.execve(argv[0], argv, envp ? envp : environ);
    return executed < 0 ? -executed : executed;
}
}

int helper_run_boot(const helper_ops* ops, int argc, char* const argv[], char* const envp[]) {
    if (!ops || argc < 1 || !argv || !argv[0]) return HELPER_EXIT_USAGE;
    helper_memzero(&g_context, sizeof(g_context));
    g_context.ops = *ops;
    g_context.lock_fd = -1;
    g_context.capability_stage = 'U';
    g_context.capability_error = HELPER_E_UNKNOWN;
    if (read_self_path(g_context, argv)) return HELPER_EXIT_ENVIRONMENT;
    // Exec interception preserves the system target's absolute argv[0]. The
    // tombstone helper uses a random basename, which remains a helper command.
    const bool original_target = argv[0][0] == '/' && !helper_streq(argv[0], g_context.self_path);
    if (!original_target && argc == 2 && helper_streq(argv[1], "--suicide")) {
        g_context.ops.abort_process();
        return HELPER_EXIT_PROTECTED;
    }
    const bool single = !original_target && argc == 3 && helper_streq(argv[1], "--load-single-module");
    const bool hotload_batch = !original_target && argc == 2 && helper_streq(argv[1], "--hotload-modules");
    const bool event = !original_target && argc == 3 && helper_streq(argv[1], "--boot-event") &&
        (helper_streq(argv[2], "post-fs-data") || helper_streq(argv[2], "post-mount") ||
         helper_streq(argv[2], "service") || helper_streq(argv[2], "boot-completed"));
    if (!original_target && argc > 1 && argv[1][0] == '-' && !single && !hotload_batch && !event) return HELPER_EXIT_USAGE;
    bool legacy_hotload = false;
    helper_i64 located = HELPER_OK;
    if (single || hotload_batch) {
        located = locate_hotload_legacy(g_context, legacy_hotload);
        if (located) {
            helper_log_error(&g_context, "bootstrap-hotload-location rc=", located);
            return HELPER_EXIT_ENVIRONMENT;
        }
    }
    if (!legacy_hotload) {
        located = locate(g_context);
        if (located) {
            helper_log_error(&g_context, "bootstrap-location rc=", located);
            return original_target ? passthrough(g_context, argv, envp) : HELPER_EXIT_ENVIRONMENT;
        }
    }
    LogFile log(g_context.self_path);
    char boot_context[MAPLESU_PROCATTR_MAX_BYTES]{};
    if (event) {
        const int captured = capture_boot_context(g_context, boot_context, sizeof(boot_context));
        if (captured) {
            helper_log_error(&g_context, "boot-event-context-read rc=", captured);
            return HELPER_EXIT_ENVIRONMENT;
        }
    }
    const auto version = maplesu::bootstrap::sdk_version();
    fprintf(stderr, "[helper] MapleSU: %u.%u.%u source bootstrap\n", version.major, version.minor, version.patch);
    if (single) {
        const int rc = maplesu::bootstrap::load_single(g_context, argv[2]);
        if (legacy_hotload) kernel_module::maplesu_request_clear_legacy();
        return rc;
    }
    if (hotload_batch) {
        const int rc = maplesu::bootstrap::load_hotload_batch(g_context);
        if (legacy_hotload) kernel_module::maplesu_request_clear_legacy();
        return rc;
    }
    fflush(nullptr);
    const pid_t child = fork();
    if (child == 0) {
        int base_result = HELPER_EXIT_ENVIRONMENT;
        std::optional<maplesu::storage::WorkerScope> worker;
        try {
            KModErr rooted = KModErr::OK;
            if (kernel_module::maplesu_request_owner_mode()) {
                worker.emplace(builtin_storage_id);
                rooted = acquire_worker_root(g_context, *worker);
            }
            if (is_failed(rooted))
                helper_log_error(&g_context, "boot-worker-root rc=", static_cast<int64_t>(rooted));
            else {
                const int locked = take_lock(g_context, event);
                if (locked) helper_log_error(&g_context, "bootstrap-lock rc=", locked);
                else base_result = event ? boot_event_child(g_context, worker, argv[2], envp, boot_context) :
                    boot_child(g_context, worker);
            }
        } catch (...) { helper_log_error(&g_context, "boot-worker rc=", HELPER_E_UNKNOWN); }
        int result = capability_result(g_context, base_result);
        const int unlocked = unlock(g_context);
        if (unlocked) {
            helper_log_error(&g_context, "boot-worker-unlock rc=", unlocked);
            if (result == HELPER_EXIT_OK) result = HELPER_EXIT_ENVIRONMENT;
        }
        if (worker) {
            const KModErr closed = worker->close_checked();
            if (is_failed(closed)) {
                helper_log_error(&g_context, "boot-worker-close rc=", static_cast<int64_t>(closed));
                if (result == HELPER_EXIT_OK) result = HELPER_EXIT_ENVIRONMENT;
            }
        }
        fflush(nullptr);
        _exit(result);
    }
    int status = 0;
    pid_t waited = -1;
    if (child > 0) do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (child < 0 || waited != child || !WIFEXITED(status))
        fprintf(stderr, "[helper] boot worker pid=%d waited=%d status=%d signal=%d errno=%d\n",
                child, waited, status, WIFSIGNALED(status) ? WTERMSIG(status) : 0, errno);
    log.restore();
    if (child < 0 || waited != child || !WIFEXITED(status))
        return original_target ? passthrough(g_context, argv, envp) : HELPER_EXIT_ENVIRONMENT;
    const int result = WEXITSTATUS(status);
    if ((!original_target && argc < 2) || event) return result;
    // Kernel exec interception supplies the target as argv[0]. Preserve that
    // vector and environment after releasing all helper resources.
    if (helper_streq(argv[0], g_context.self_path)) return HELPER_EXIT_USAGE;
    return passthrough(g_context, argv, envp);
}
