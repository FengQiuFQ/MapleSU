#include "private/bootstrap_runtime.h"
#include "worker_boundary.h"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/klog.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
static const char* self = "/data/fedcba9876543210/init";
static int checks;
static KModErr core_failure = KModErr::OK, module_failure = KModErr::OK;
static int kernel_mode;
static bool fail_kernel_publish;
static int context_fd = -1;
static unsigned context_reads;
extern "C" int klogctl(int action, char* out, int capacity) noexcept {
    std::ofstream("/tmp/kernel-reads", std::ios::app) << action << '\n';
    if (action != 3 || capacity != 256 * 1024) std::abort();
    if (kernel_mode == 1) { errno = EPERM; return -1; }
    if (kernel_mode == 3) {
        std::string text =
            "MapleSU native UID SESSION=RAW_SESSION session : RAW_SESSION_2 key = RAW_KEY_2 token= RAW_TOKEN_2\n"
            "MapleSU OEM key= phase=40 token= errno=116 handle= effects=0\n"
            "earlyinit path=\"/data/private directory/native\" status=-1\n"
            "secureguard path=/data/private directory/native errno=13 phase=40\n"
            "MapleSU native UID nonascii=\xe4\xb8\xad\xe6\x96\x87\x80 errno=116\n"
            "MapleSU OEM opaque ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 phase=40\n"
            "MapleSU native UID key=RAW_LONG_KEY ";
        for (int i = 0; i < 1000; ++i) text += "word ";
        text += " errno=116\n";
        std::memcpy(out, text.data(), text.size());
        return text.size();
    }
    const std::string text =
        "[1.0] unrelated secret=UNRELATED_PRIVATE_BYTES\n"
        "[1.1] MapleSU OEM earlyinit guard code=-19971 errno=2\n"
        "[1.2] oplus secureguard task=init path=/data/private/kernel key=RAW_ROOT_KEY token: RAW_TOKEN handle = RAW_HANDLE\n"
        "[1.3] MapleSU native UID readback phase=40 errno=116 status=-116 effects=0\n";
    if (kernel_mode == 2) {
        const std::string repeated = "[1.1] MapleSU OEM earlyinit guard code=-19971 errno=2\n";
        for (int i = 0; i < capacity; ++i) out[i] = repeated[i % repeated.size()];
        std::memcpy(out + capacity - text.size(), text.data(), text.size());
        return capacity;
    }
    std::memcpy(out, text.data(), text.size());
    return text.size();
}
static void check(bool ok, const char* name) {
    ++checks;
    if (!ok) {
        std::cerr << "FAIL boot " << name << '\n';
        std::ifstream log(std::string(self) + ".log");
        std::cerr << log.rdbuf() << boot_fixture::events();
        std::exit(1);
    }
}
static int open_path(const char* path, helper_u32 flags, helper_u32 mode) {
    if (strcmp(path, "/proc/thread-self/attr/current") == 0) {
        if (boot_fixture::fails("context-open")) return HELPER_E_ACCES;
        std::ofstream("/tmp/helper-context-current") << boot_fixture::current_context() << '\0';
        context_reads = 0;
        return context_fd = open("/tmp/helper-context-current", O_RDONLY | O_CLOEXEC);
    }
    if (!boot_fixture::root_held()) return HELPER_E_ACCES;
    if (fail_kernel_publish && strstr(path, HELPER_SUFFIX_BOOT_KERNEL)) return HELPER_E_NOSPC;
    if (strstr(path, HELPER_SUFFIX_LOCK)) boot_fixture::event("lock-open");
    int native = (flags & HELPER_OPEN_WRITE) ? ((flags & HELPER_OPEN_READ) ? O_RDWR : O_WRONLY) : O_RDONLY;
    if (flags & HELPER_OPEN_CREATE) native |= O_CREAT;
    if (flags & HELPER_OPEN_NOFOLLOW) native |= O_NOFOLLOW;
    if (flags & HELPER_OPEN_NONBLOCK) native |= O_NONBLOCK;
    if (flags & HELPER_OPEN_DIRECTORY) native |= O_DIRECTORY;
    if (flags & HELPER_OPEN_EXCL) native |= O_EXCL;
    const int fd = open(path, native | O_CLOEXEC, mode);
    return fd < 0 ? -errno : fd;
}
static int stat_fd(int fd, helper_stat_info* out) {
    struct stat st{};
    if (fstat(fd, &st)) return -errno;
    *out = {};
    out->size = st.st_size; out->uid = st.st_uid; out->nlink = st.st_nlink;
    out->is_reg = S_ISREG(st.st_mode); out->is_dir = S_ISDIR(st.st_mode);
    return 0;
}
static long long read_fd(int fd, void* out, helper_u32 n) {
    if (fd == context_fd) {
        if (boot_fixture::fails("context-read")) return HELPER_E_IO;
        if (boot_fixture::fails("context-interrupt") && context_reads++) return HELPER_E_INTR;
        if (boot_fixture::fails("context-short") || boot_fixture::fails("context-interrupt"))
            n = std::min(n, 2U);
    }
    const auto r = read(fd, out, n); return r < 0 ? -errno : r;
}
static long long write_fd(int fd, const void* in, helper_u32 n) { const auto r = write(fd, in, n); return r < 0 ? -errno : r; }
static int close_fd(int fd) {
    char name[64], target[HELPER_PATH_MAX]{};
    snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
    const auto size = readlink(name, target, sizeof(target) - 1);
    const bool injected = size > 0 && strstr(target, HELPER_SUFFIX_LOCK) && boot_fixture::fail_lock_close();
    const bool context_close = fd == context_fd && boot_fixture::fails("context-close");
    if (fd == context_fd) context_fd = -1;
    const int result = close(fd) ? -errno : 0;
    return injected || context_close ? HELPER_E_IO : result;
}
static int sync_fd(int fd) { return fsync(fd) ? -errno : 0; }
static int lock_fd(int fd, helper_u32 flags) {
    boot_fixture::event(flags & HELPER_LOCK_UN ? "unlock" : "lock");
    int native = flags & HELPER_LOCK_UN ? LOCK_UN : LOCK_EX;
    if (flags & HELPER_LOCK_NB) native |= LOCK_NB;
    return flock(fd, native) ? -errno : 0;
}
static int self_path(char* out, helper_u32 cap, helper_u32* length) {
    *length = strlen(self); if (*length >= cap) return HELPER_E_OVERFLOW;
    strcpy(out, self); return 0;
}
static int boot_id(char* out, helper_u32, helper_u32* length) {
    std::ifstream file("/proc/sys/kernel/random/boot_id"); std::string id; std::getline(file, id);
    strcpy(out, id.c_str()); *length = id.size(); return 0;
}
static int execute(const char* path, char* const args[], char* const env[]) {
    boot_fixture::event("exec");
    if (strcmp(path, "/system/bin/sh") == 0 && !boot_fixture::root_held()) return HELPER_E_ACCES;
    if (strcmp(path, "/system/bin/sh") == 0)
        std::ofstream("/tmp/helper-event-context") << boot_fixture::current_context() << '|'
            << boot_fixture::exec_context() << '|' << boot_fixture::session_active();
    for (int fd = 3; fd < 128; ++fd) {
        char name[64], target[HELPER_PATH_MAX]{};
        snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
        const auto size = readlink(name, target, sizeof(target) - 1);
        if (size > 0 && strstr(target, HELPER_SUFFIX_LOCK)) return -EBUSY;
    }
    execve(path, args, env);
    return -errno;
}
static int rename_at(int old_fd, const char* old_name, int new_fd, const char* new_name) {
    return renameat(old_fd, old_name, new_fd, new_name) ? -errno : 0;
}
static int unlink_at(int fd, const char* name, helper_u32 flags) {
    return unlinkat(fd, name, flags) ? -errno : 0;
}
static void log_line(const char* text) { std::cerr << text << '\n'; }
static void put(const std::string& path, const std::string& data) { std::ofstream(path) << data; }
static std::string get(const std::string& path) { std::ifstream f(path); return {std::istreambuf_iterator<char>(f), {}}; }
namespace maplesu::bootstrap {
module::SdkVersion sdk_version() { return {5, 2, 1}; }
KModErr initialize_core(helper_context&, std::optional<storage::WorkerScope>&) {
    boot_fixture::event("core");
    std::ofstream("/tmp/native-init", std::ios::app) << "core\n";
    if (core_failure == KModErr::ERR_NO_MEM) throw std::bad_alloc();
    if (is_failed(core_failure)) errno = ESTALE;
    if (is_failed(core_failure)) return core_failure;
    return KModErr::OK;
}
KModErr initialize_modules(helper_context& context) {
    boot_fixture::event("modules");
    context.capability_stage = 'C'; context.capability_error = 0;
    std::ofstream("/tmp/native-init", std::ios::app) << "modules\n";
    if (is_failed(module_failure)) errno = EACCES;
    if (is_failed(module_failure)) return module_failure;
    return KModErr::OK;
}
KModErr initialize(helper_context& context, std::optional<storage::WorkerScope>& worker) {
    const auto error = initialize_core(context, worker);
    return is_failed(error) ? error : initialize_modules(context);
}
int load_single(helper_context&, const char*) { return 0; }
}
int main() {
    helper_ops ops{};
    ops.open_path = open_path; ops.fstat = stat_fd; ops.read = read_fd; ops.write = write_fd;
    ops.close = close_fd; ops.fsync = sync_fd; ops.flock_dir = lock_fd;
    ops.renameat = rename_at; ops.unlinkat = unlink_at;
    ops.read_self_path = self_path; ops.read_boot_id = boot_id; ops.execve = execute; ops.log_line = log_line;
    fs::create_directories(fs::path(self).parent_path());
    put(std::string(fs::path(self).parent_path()) + "/install.mode", "boot");
    fs::create_directories("/data/adb/maplesu/bin");
    fs::create_directories("/system/bin");
    fs::create_symlink("/bin/sh", "/system/bin/sh");
    const std::string dispatcher = "/data/adb/maplesu/bin/module-boot.sh";
    put(dispatcher, "#!/bin/sh\nprintf '%s\\n' \"$1\" >> /tmp/helper-events\nprintf 'post-fs-data\\n' >> /tmp/native-init\nprintf '%s|%s|%s|%s' \"$KSU\" \"$KSU_VER_CODE\" \"$KSU_RUNTIME_MODE\" \"$MAPLESU_RUNTIME_MODE\" > /tmp/helper-mode\nexit 17\n");
    chmod(dispatcher.c_str(), 0755);
    char* args[] = {const_cast<char*>(self), const_cast<char*>("--boot-event"), const_cast<char*>("post-fs-data"), nullptr};
    check(helper_run_boot(&ops, 3, args, nullptr) == 17, "event preserves dispatcher exit code");
    check(get("/tmp/helper-event-context") == "u:r:init:s0|u:r:init:s0|0",
          "boot event retains the established caller domain after ROOT and checked CLOSE");
    check(get(std::string(self) + HELPER_SUFFIX_SAFE_FLAG) == "2", "script nonzero does not turn SDK bootstrap into protection");
    check(get("/tmp/native-init") == "core\npost-fs-data\nmodules\n", "actual early dispatcher completes before native modules");
    check(get("/tmp/helper-mode") == "true|50201|lkm|boot", "early dispatcher receives actual persisted boot mode and SDK facts");
    put(dispatcher, "#!/bin/sh\nprintf '%s\\n' \"$1\" >> /tmp/helper-events\nexit 0\n");
    args[2] = const_cast<char*>("service");
    check(helper_run_boot(&ops, 3, args, nullptr) == 0, "late event reaches persistent dispatcher");
    check(get("/tmp/native-init") == "core\npost-fs-data\nmodules\n", "late event coalesces completed native initialization");
    check(get("/tmp/helper-events") == "post-fs-data\nservice\n", "event argument survives real fork exec wait");
    args[2] = const_cast<char*>("post-fs-data");
    check(helper_run_boot(&ops, 3, args, nullptr) == 0, "completed native session still dispatches actual repeated early event");
    check(get("/tmp/native-init") == "core\npost-fs-data\nmodules\n", "repeated event does not load native modules twice");
    put(dispatcher, "#!/bin/sh\nkill -TERM $$\n");
    args[2] = const_cast<char*>("service");
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT, "nested dispatcher signal remains a real failure");
    check(get(std::string(self) + HELPER_SUFFIX_SAFE_FLAG) == "2", "script signal preserves successful native initialization");
    args[2] = const_cast<char*>("not-an-event");
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_USAGE, "unknown event is rejected before initialization");
    args[2] = const_cast<char*>("boot-completed");
    fs::remove(dispatcher); fs::create_symlink("/bin/true", dispatcher);
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT, "symlink dispatcher is not executed");
    check(get(std::string(self) + HELPER_SUFFIX_SAFE_FLAG) == "2", "publication failure preserves successful SDK session");
    check(!fs::exists("/tmp/kernel-reads"), "successful initialization never reads kernel ring");

    // Exercise production WorkerScope on the forked helper and shell processes.
    // The held-executable READ seam supplies the installed namespace and
    // admits the explicit EarlyHelper mode before either child is created.
    self = "/data/fedcba9876543210/init";
    fs::create_directories(fs::path(self).parent_path());
    put(std::string(fs::path(self).parent_path()) + "/install.mode", "boot");
    fs::remove(dispatcher);
    put(dispatcher, "#!/bin/sh\nprintf '%s\\n' \"$1\" >> /tmp/helper-events\nexit 0\n");
    args[0] = const_cast<char*>(self);
    args[2] = const_cast<char*>("post-fs-data");
    boot_fixture::reset();
    check(helper_run_boot(&ops, 3, args, nullptr) == 0, "EarlyHelper real boot worker succeeds without a baked credential");
    auto flow = boot_fixture::events();
    check(flow.find("vendor-read:") < flow.find("select-helper:"), "installation READ precedes explicit helper mode");
    check(flow.find("helper-open:") < flow.find("root:") && flow.find("root:") < flow.find("lock-open:"),
          "forked worker opens and roots before the boot lock");
    const auto exec = flow.find("exec:");
    const auto shell_pid = flow.substr(exec + 5, flow.find('\n', exec) - exec - 5);
    check(exec != std::string::npos && flow.find("helper-open:" + shell_pid) < exec &&
          flow.find("close:" + shell_pid) < exec, "shell opens its own session and checked-closes before exec");
    const auto boot_open = flow.find("helper-open:");
    const auto boot_pid = flow.substr(boot_open + 12, flow.find('\n', boot_open) - boot_open - 12);
    check(flow.find("unlock:" + boot_pid) < flow.rfind("close:" + boot_pid),
          "boot worker releases lock before its checked session close");
    check(get(std::string(self) + HELPER_SUFFIX_SAFE_FLAG) == "2", "helper worker commits real completion receipt");

    boot_fixture::reset();
    boot_fixture::context("u:r:shell:s0");
    args[2] = const_cast<char*>("service");
    check(helper_run_boot(&ops, 3, args, nullptr) == 0 &&
          get("/tmp/helper-event-context") == "u:r:shell:s0|u:r:shell:s0|0",
          "boot event preserves a non-init caller instead of inventing an init transition");
    boot_fixture::reset("context-short");
    check(helper_run_boot(&ops, 3, args, nullptr) == 0 &&
          get("/tmp/helper-event-context") == "u:r:init:s0|u:r:init:s0|0",
          "short context reads preserve all original bytes across real worker dispatch");
    for (const char* failed : {"context-open", "context-read", "context-interrupt", "context-close",
                             "context-current", "context-exec"}) {
        boot_fixture::reset(failed);
        const auto log_start = get(std::string(self) + ".log").size();
        check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT,
              "context capture or restoration failure reaches the original helper caller");
        check(boot_fixture::events().find("exec:") == std::string::npos,
              "context failure never executes the dispatcher");
        if (strcmp(failed, "context-current") == 0 || strcmp(failed, "context-exec") == 0) {
            const auto failed_flow = boot_fixture::events();
            const auto attr = failed_flow.find(std::string(failed) + "-request:");
            check(attr != std::string::npos && failed_flow.find("close:", attr) != std::string::npos,
                  "restoration failure still checked-closes its own worker session");
            const auto own_log = get(std::string(self) + ".log").substr(log_start);
            check(own_log.find(std::string("boot-event-") + failed + " rc=-19997") != std::string::npos &&
                  own_log.find("boot-event-context errno=116") != std::string::npos,
                  "restoration keeps the actual native code and errno in this operation's log");
        } else {
            check(boot_fixture::events().find("helper-open:") == std::string::npos,
                  "context capture failure does not start Root or an installation session");
        }
    }
    for (const auto& invalid : {std::string(), std::string("u:r:init:s0\0extra", 17), std::string(4096, 'x')}) {
        boot_fixture::reset();
        boot_fixture::context(invalid);
        check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT &&
              boot_fixture::events().find("exec:") == std::string::npos,
              "empty, embedded-NUL and overflowing context inputs are not truncated or dispatched");
    }
    for (const char* failed : {"context-cancel", "context-unknown"}) {
        boot_fixture::reset(failed);
        const auto log_start = get(std::string(self) + ".log").size();
        check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT,
              "cancelled or unknown native restoration does not become dispatch success");
        const auto failed_flow = boot_fixture::events();
        const auto first = failed_flow.find("context-current-request:");
        check(first != std::string::npos && failed_flow.find("context-current-request:", first + 1) == std::string::npos &&
              failed_flow.find("context-exec-request:") == std::string::npos && failed_flow.find("exec:") == std::string::npos,
              "cancelled or unknown current-context request is never replayed or followed by exec-context/dispatch");
        check(failed_flow.find("close:", first) != std::string::npos,
              "cancelled or unknown native result still retires its own child worker");
        const auto own_log = get(std::string(self) + ".log").substr(log_start);
        const auto expected_errno = strcmp(failed, "context-cancel") == 0 ? ECANCELED : EIO;
        check(own_log.find("boot-event-context-current rc=-19999") != std::string::npos &&
              own_log.find("boot-event-context errno=" + std::to_string(expected_errno)) != std::string::npos,
              "native cancellation and unknown result keep their distinct original errno/code");
    }
    boot_fixture::reset();
    check(is_ok(kernel_module::maplesu_request_set_auth_mode(kernel_module::RequestAuthMode::EarlyHelper)),
          "plain worker selects its real helper generation");
    {
        maplesu::storage::WorkerScope plain;
        check(is_ok(plain.root()) && boot_fixture::current_context() == "u:r:shell:s0" &&
              boot_fixture::exec_context() == "u:r:shell:s0",
              "ordinary worker ROOT still uses its existing shell contract");
        check(is_ok(plain.close_checked()), "plain worker retains checked CLOSE");
    }

    boot_fixture::reset("shell-root");
    args[2] = const_cast<char*>("service");
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT,
          "shell ROOT failure blocks exec and reaches the helper caller");
    check(boot_fixture::events().find("exec:") == std::string::npos, "failed shell ROOT never executes dispatcher");
    boot_fixture::reset("shell-close");
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT,
          "uncertain shell CLOSE blocks exec and reaches the helper caller");
    check(boot_fixture::events().find("exec:") == std::string::npos, "failed shell CLOSE never executes dispatcher");
    boot_fixture::reset("lock-close");
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT,
          "inherited lock CLOSE error reaches the helper caller");
    check(boot_fixture::events().find("exec:") == std::string::npos,
          "inherited lock CLOSE error prevents dispatcher exec");
    boot_fixture::reset("boot-close");
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT,
          "boot worker CLOSE failure is not replaced by stage success");
    boot_fixture::reset("boot-root");
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT,
          "boot worker ROOT failure remains a real failure");
    flow = boot_fixture::events();
    check(flow.find("lock-open:") == std::string::npos && flow.find("core:") == std::string::npos,
          "boot worker ROOT failure prevents lock and initialization");

    // Real original-target exec keeps option-like argv and the exact env vector.
    self = "/data/fedcba9876543210/init";
    boot_fixture::reset("context-open");
    const char* original = "/system/bin/original-fixture";
    put(original, "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$#\" \"$1\" \"$2\" \"$P6_SENTINEL\" > /tmp/original-vector\nexit 23\n");
    chmod(original, 0755);
    char* original_args[] = {const_cast<char*>(original), const_cast<char*>("--boot-event"),
                             const_cast<char*>("post-fs-data"), nullptr};
    char* original_env[] = {const_cast<char*>("P6_SENTINEL=kept"), nullptr};
    const pid_t child = fork();
    if (!child) _exit(helper_run_boot(&ops, 3, original_args, original_env));
    int status = 0;
    check(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 23,
          "original target runs after helper resources are retired");
    check(get("/tmp/original-vector") == std::string(original) + "\n2\n--boot-event\npost-fs-data\nkept\n",
          "original argv and env survive actual fork exec wait");

    const auto reset_boot = [&] {
        boot_fixture::reset();
        for (const char* suffix : {HELPER_SUFFIX_SAFE_FLAG, HELPER_SUFFIX_DUPLICATE,
             HELPER_SUFFIX_COMPLETED, HELPER_SUFFIX_WORK, HELPER_SUFFIX_FAIL_PROTECT,
             HELPER_SUFFIX_BOOT_KERNEL}) fs::remove(std::string(self) + suffix);
        fs::remove("/tmp/kernel-reads");
    };
    args[0] = const_cast<char*>(self);
    args[2] = const_cast<char*>("post-fs-data");
    reset_boot();
    core_failure = KModErr::ERR_MODULE_ROOT_KEY;
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_PROTECTED,
          "real failed initialization retains protection result");
    auto snapshot = get(std::string(self) + HELPER_SUFFIX_BOOT_KERNEL);
    check(get("/tmp/kernel-reads") == "3\n", "failed core reads kernel ring once with READ_ALL");
    check(snapshot.find("MSUKERNEL3 boot=") == 0 && snapshot.find("code=-19997 errno=") != std::string::npos &&
          snapshot.find("source_attempted=1 source_rc=") != std::string::npos &&
          snapshot.find("source_errno=0") != std::string::npos, "snapshot attributes exact failure and raw source receipt");
    check(snapshot.find("MapleSU native UID readback phase=40 errno=116 status=-116 effects=0") != std::string::npos &&
          snapshot.find("MapleSU OEM") != std::string::npos && snapshot.find("oplus secureguard") != std::string::npos,
          "native and OEM evidence retains errno phase and effects");
    check(snapshot.find("RAW_ROOT_KEY") == std::string::npos && snapshot.find("RAW_TOKEN") == std::string::npos &&
          snapshot.find("RAW_HANDLE") == std::string::npos && snapshot.find("/data/private") == std::string::npos &&
          snapshot.find("UNRELATED_PRIVATE_BYTES") == std::string::npos,
          "kernel snapshot filters unrelated lines and redacts paths and credentials");
    struct stat snapshot_info{};
    check(stat((std::string(self) + HELPER_SUFFIX_BOOT_KERNEL).c_str(), &snapshot_info) == 0 &&
          snapshot_info.st_uid == 0 && (snapshot_info.st_mode & 0777) == 0600,
          "failure snapshot uses actual private atomic publisher");
    put("kernel-snapshot-sample.txt", snapshot);
    put(std::string(self) + HELPER_SUFFIX_FAIL_PROTECT, "");
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_PROTECTED && get("/tmp/kernel-reads") == "3\n",
          "protected repeated boot event never reinitializes or rereads the ring");
    reset_boot();
    kernel_mode = 1;
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_PROTECTED,
          "kernel denial preserves original bootstrap failure");
    snapshot = get(std::string(self) + HELPER_SUFFIX_BOOT_KERNEL);
    put("kernel-denied-sample.txt", snapshot);
    check(snapshot.find("source_rc=-1 source_errno=1") != std::string::npos &&
          snapshot.find("kept_lines=0") != std::string::npos && get("/tmp/kernel-reads") == "3\n",
          "kernel denial is persisted with its original errno and no read retry");
    reset_boot();
    kernel_mode = 2;
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_PROTECTED,
          "full kernel source preserves bootstrap failure");
    snapshot = get(std::string(self) + HELPER_SUFFIX_BOOT_KERNEL);
    put("kernel-capped-sample.txt", snapshot);
    check(snapshot.size() <= 64 * 1024 && snapshot.find("source_rc=262144") != std::string::npos &&
          snapshot.find("source_capped=1 output_truncated=1") != std::string::npos &&
          snapshot.find("MapleSU native UID readback phase=40") != std::string::npos,
          "bounded snapshot keeps latest native evidence and explicitly marks both limits");
    reset_boot();
    kernel_mode = 0;
    fail_kernel_publish = true;
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_PROTECTED &&
          get(std::string(self) + HELPER_SUFFIX_SAFE_FLAG) == "3" && get("/tmp/kernel-reads") == "3\n",
          "snapshot write ENOSPC never changes failure protection or retries initialization");
    check(get(std::string(self) + ".log").find("bootstrap-kernel-write rc=-28") != std::string::npos,
          "failed snapshot publication keeps its real error in helper log");
    fail_kernel_publish = false;
    reset_boot();
    kernel_mode = 3;
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_PROTECTED && get("/tmp/kernel-reads") == "3\n",
          "malformed and long log lines preserve one-read failure behavior");
    snapshot = get(std::string(self) + HELPER_SUFFIX_BOOT_KERNEL);
    put("kernel-redaction-sample.txt", snapshot);
    for (const char* secret : {"RAW_SESSION", "RAW_KEY_2", "RAW_TOKEN_2", "RAW_LONG_KEY", "/data/private",
         "directory/native", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"})
        check(snapshot.find(secret) == std::string::npos, "sensitive token and spaced path are redacted");
    check(snapshot.find("key= phase=40 token= errno=116 handle= effects=0") != std::string::npos &&
          snapshot.find("errno=13 phase=40") != std::string::npos && snapshot.find("status=-1") != std::string::npos,
          "empty sensitive values do not consume following numeric diagnostic fields");
    check(snapshot.find("output_truncated=1") != std::string::npos && snapshot.size() <= 64 * 1024,
          "long and non-ASCII lines remain bounded with explicit truncation");
    reset_boot();
    kernel_mode = 0;
    core_failure = KModErr::ERR_NO_MEM;
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_PROTECTED && get("/tmp/kernel-reads") == "3\n",
          "exception exit captures kernel once before original unknown failure protection");
    check(get(std::string(self) + HELPER_SUFFIX_BOOT_KERNEL).find("code=-999 ") != std::string::npos,
          "exception snapshot retains original helper error code");
    reset_boot();
    core_failure = KModErr::OK;
    module_failure = KModErr::ERR_MODULE_ROOT_KEY;
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_PROTECTED && get("/tmp/kernel-reads") == "3\n",
          "module bootstrap failure captures once after actual event and before protection");
    module_failure = KModErr::OK;
    reset_boot();

    self = "/data/fedcba9876543210/init";
    boot_fixture::reset();
    const auto safe = std::string(self) + HELPER_SUFFIX_SAFE_FLAG;
    fs::remove(safe);
    check(mkfifo(safe.c_str(), 0600) == 0, "real FIFO receipt created");
    args[0] = const_cast<char*>(self);
    check(helper_run_boot(&ops, 3, args, nullptr) == HELPER_EXIT_ENVIRONMENT,
          "real FIFO state read is nonblocking and rejected");
    check(fs::is_fifo(safe), "malformed state remains unchanged for repair");
    std::cout << "PASS boot " << checks << " assertions\n";
}
