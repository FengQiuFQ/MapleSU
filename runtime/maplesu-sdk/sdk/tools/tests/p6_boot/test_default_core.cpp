#include "private/bootstrap_runtime.h"
#include "../../../src/maplesu/module/runtime.h"
#include "../../../src/module/su_redirect_tu/su_auth_result_private.h"
#include "worker_boundary.h"
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {
unsigned checks, selinux_calls, policy_calls, batch_calls, authority_calls;
unsigned readback_resets;
int policy_result;
bool fail_stage_write;
std::string failure, allocation_boot;
std::vector<std::string> stages, logs;
std::vector<std::pair<std::string, helper_i64>> values;
kernel_module::RequestUidReadbackDiagnostic readback;
KModErr selinux_result = KModErr::ERR_MODULE_TEST_CHANNEL;
maplesu::sdk::InstallMode mode_seen;
maplesu::sdk::ExploitMethod exploit_seen;
void check(bool result, const char* name) {
    ++checks;
    if (!result) { std::cerr << "FAIL " << name << '\n'; std::exit(1); }
}
KModErr step(const char* name) {
    stages.emplace_back(name);
    if (failure == name) { errno = EIO; return KModErr::ERR_MODULE_STORAGE_READ; }
    return KModErr::OK;
}
bool called(const char* name) {
    return std::find(stages.begin(), stages.end(), name) != stages.end();
}
bool logged(const char* name, helper_i64 value) {
    return std::find(values.begin(), values.end(), std::make_pair(std::string(name), value)) != values.end();
}
std::string file_text(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), {}};
}
int stage_open(const char* path, helper_u32 flags, helper_u32 mode) {
    if (fail_stage_write && (flags & HELPER_OPEN_WRITE)) { errno = ENOSPC; return HELPER_E_NOSPC; }
    int native = (flags & HELPER_OPEN_WRITE) ? O_WRONLY : O_RDONLY;
    if (flags & HELPER_OPEN_CREATE) native |= O_CREAT;
    if (flags & HELPER_OPEN_DIRECTORY) native |= O_DIRECTORY;
    if (flags & HELPER_OPEN_EXCL) native |= O_EXCL;
    if (flags & HELPER_OPEN_NOFOLLOW) native |= O_NOFOLLOW;
    if (flags & HELPER_OPEN_NONBLOCK) native |= O_NONBLOCK;
    const int fd = open(path, native | O_CLOEXEC, mode);
    return fd < 0 ? -errno : fd;
}
int stage_stat(int fd, helper_stat_info* out) {
    struct stat st{};
    if (fstat(fd, &st)) return -errno;
    *out = {}; out->size = st.st_size; out->uid = st.st_uid; out->nlink = st.st_nlink;
    out->is_reg = S_ISREG(st.st_mode); out->is_dir = S_ISDIR(st.st_mode);
    return HELPER_OK;
}
long long stage_write(int fd, const void* data, helper_u32 size) {
    const auto written = write(fd, data, size); return written < 0 ? -errno : written;
}
int stage_close(int fd) { return close(fd) ? -errno : HELPER_OK; }
int stage_sync(int fd) { return fsync(fd) ? -errno : HELPER_OK; }
int stage_rename(int olddir, const char* oldname, int newdir, const char* newname) {
    return renameat(olddir, oldname, newdir, newname) ? -errno : HELPER_OK;
}
int stage_unlink(int fd, const char* name, helper_u32) { return unlinkat(fd, name, 0) ? -errno : HELPER_OK; }
}
extern "C" void __set_current_module_id32_1b0494ae8a788541db46b82cc1f0577c(const char*) {}
extern "C" int maplesu_environment_identity_start() { return static_cast<int>(step("identity")); }
extern "C" KModErr maplesu_prepare_su_exec_directory(const char*) { return step("executable"); }
extern "C" int maplesu_environment_policy_load() {
    ++policy_calls;
    stages.emplace_back("policy");
    if (kernel_module::maplesu_request_helper_mode())
        check(!boot_fixture::session_active(), "restricted helper session retires before independent policy SDK entry");
    return policy_result;
}
void helper_log(helper_context*, const char* message) { logs.emplace_back(message); errno = ENOSPC; }
void helper_log_error(helper_context*, const char* message, helper_i64 value) {
    logs.emplace_back(message);
    values.emplace_back(message, value);
    if (std::string(message).find("su-authority") == 0) errno = ENOSPC;
}
void helper_log_pair(helper_context*, const char* message, const char*) { logs.emplace_back(message); }
namespace kernel_module {
RequestUidReadbackDiagnostic maplesu_request_uid_readback_diagnostic() { return readback; }
void maplesu_request_uid_readback_diagnostic_reset() noexcept { readback = {}; ++readback_resets; }
RequestOwnerFailureDiagnostic maplesu_request_owner_failure_diagnostic() noexcept { return {}; }
void maplesu_request_owner_failure_reset() noexcept {}
RequestManagementReply maplesu_request_management_reply() {
    RequestManagementReply reply{};
    reply.command = MAPLESU_REQUEST_UID_COMMIT;
    reply.effects = MAPLESU_EFFECT_COMMITTED;
    reply.completed = true;
    return reply;
}
KModErr read_string_disk_storage(const char*, std::string& out) {
    out = allocation_boot;
    return out.empty() ? KModErr::ERR_MODULE_STORAGE_NOT_FOUND : KModErr::OK;
}
KModErr write_string_disk_storage(const char*, const char* boot) { allocation_boot = boot; return KModErr::OK; }
}
namespace maplesu::su_auth::detail {
KModErr transact_add(const char* package, ResultV1& result) {
    ++authority_calls;
    stages.emplace_back("su-authority");
    check(!package && kernel_module::maplesu_request_manager_mode(),
          "boot refresh keeps null input and the selected ManagerOwner worker");
    result.commitState = static_cast<uint32_t>(Commit::Unknown);
    if (failure == "su-authority-kill") { kill(getpid(), SIGKILL); std::abort(); }
    if (failure == "su-authority") {
        errno = ESTALE;
        return fail(result, KModErr::ERR_MODULE_ROOT_KEY, Phase::WriterCopySync);
    }
    set_delivery(result, Delivery::Open);
    return finish(result, KModErr::OK);
}
}
namespace maplesu::allocation_history {
KModErr reset_idle_memory() { return step("reset-idle"); }
KModErr reset_hook_flags() { return step("reset-hook"); }
}
namespace maplesu::storage {
KModErr current_system_directory(std::string& out) {
    StorageContext context;
    RETURN_IF_ERROR(current_context(context));
    out = std::string("/data/") + context.locator.system_component + "/";
    return KModErr::OK;
}
}
namespace default_modules {
class module_bypass_mtk_mkp { public: static KModErr init(); };
class module_bypass_oplus_secure_guard { public: static KModErr init(); };
class module_bypass_oplus_inte { public: static KModErr init(); };
KModErr module_bypass_mtk_mkp::init() { return step("mtk"); }
KModErr module_bypass_oplus_secure_guard::init() { return step("oplus-guard"); }
KModErr module_bypass_oplus_inte::init() { return step("oplus-inte"); }
namespace module_root {
KModErr init_anti_detect_root_env(const std::vector<std::string>&, bool) { return step("root-environment"); }
}
namespace module_su_redirect {
KModErr init(const char*, bool) { return step("su"); }
KModErr add_su_allowlist(const char* package) {
    maplesu::su_auth::ResultV1 result(maplesu::su_auth::Operation::Refresh);
    return maplesu::su_auth::detail::transact_add(package, result);
}
}
namespace module_proc_bootconfig { KModErr init() { return step("bootconfig"); } }
namespace module_proc_cmdline { KModErr init() { return step("cmdline"); } }
namespace module_selinux {
KModErr init(maplesu::sdk::InstallMode mode, maplesu::sdk::ExploitMethod exploit) {
    ++selinux_calls;
    mode_seen = mode;
    exploit_seen = exploit;
    errno = ENOENT;
    return selinux_result;
}
}
namespace module_tombstone_purge { KModErr init(bool, bool) { return step("tombstone"); } }
}
namespace maplesu::module_runtime {
BatchResult run_boot_batch(const module::SdkVersion&, std::vector<Record>&) { ++batch_calls; return {}; }
}
int main() {
    using kernel_module::RequestAuthMode;
    helper_context context{};
    std::strcpy(context.env_dir, "/data/fedcba9876543210");
    std::strcpy(context.self_path, "/data/fedcba9876543210/init");
    std::strcpy(context.boot_id, "12345678-1234-1234-1234-123456789abc");
    std::filesystem::create_directories(context.env_dir);
    context.ops.open_path = stage_open; context.ops.fstat = stage_stat;
    context.ops.write = stage_write; context.ops.close = stage_close; context.ops.fsync = stage_sync;
    context.ops.renameat = stage_rename; context.ops.unlinkat = stage_unlink;
    std::ofstream(std::string(context.env_dir) + "/install.mode") << "hotload";
    std::ofstream(std::string(context.env_dir) + "/install_config.exploit") << "cve2026_43499";
    auto run = [&](RequestAuthMode mode) {
        boot_fixture::reset();
        stages.clear(); logs.clear(); values.clear(); allocation_boot.clear();
        selinux_calls = policy_calls = batch_calls = authority_calls = 0;
        readback_resets = 0; readback = {};
        readback.phase = kernel_module::RequestUidReadbackPhase::Exchange;
        readback.errorCode = -123456; readback.systemErrno = EACCES;
        context.policy_ready = 0; context.policy_error = 0;
        std::optional<maplesu::storage::WorkerScope> worker;
        check(is_ok(maplesu::bootstrap::select_worker(context, worker, mode)), "worker opens in selected identity");
        const auto result = maplesu::bootstrap::initialize(context, worker);
        const int operation_errno = errno;
        check(worker && is_ok(worker->close_checked()), "last worker closes after real bootstrap");
        worker.reset();
        errno = operation_errno;
        return result;
    };
    const auto native_result = run(RequestAuthMode::EarlyHelper);
    std::cout << "default helper result=" << static_cast<int64_t>(native_result) << " errno=" << errno
              << " selinuxCalls=" << selinux_calls << " policyCalls=" << policy_calls
              << " batchCalls=" << batch_calls << std::endl;
    check(is_ok(native_result), "default native SU completes without legacy SELinux compatibility");
    check(selinux_calls == 0 && policy_calls == 1 && batch_calls == 1,
          "default entry runs real policy flow and module batch without legacy compatibility");
    check(called("su") && called("root-environment") && called("identity"), "native core effects still execute");
    check(authority_calls == 1, "zero user modules still refresh the core SU authority exactly once");
    check(readback_resets == 1 && logged("su-authority read-phase=", 0) &&
          logged("su-authority read-code=", 0), "new refresh never reports an earlier typed read as its own");
    const auto completed_stage = file_text(std::string(context.self_path) + ".boot_stage");
    check(completed_stage.find("MSUBOOT3 boot=") == 0 && completed_stage.find("event=end") != std::string::npos,
          "completed bootstrap leaves a bounded final stage receipt");
    struct stat stage_info{};
    check(stat((std::string(context.self_path) + ".boot_stage").c_str(), &stage_info) == 0 &&
          stage_info.st_uid == 0 && (stage_info.st_mode & 0777) == 0600 && completed_stage.size() < 512,
          "stage receipt is private and bounded");
    check(std::find(logs.begin(), logs.end(), "selinux-native rc=") == logs.end(), "skipped compatibility has no fabricated success receipt");
    policy_result = 7;
    check(is_ok(run(RequestAuthMode::EarlyHelper)) && selinux_calls == 0 && policy_calls == 1 && batch_calls == 0,
          "actual policy failure gates modules while retaining native SU core");
    check(context.capability_stage == 'P' && context.capability_error == 7 && context.policy_error == 7,
          "original policy error remains in capability readback");
    policy_result = 0;
    failure = "su";
    check(run(RequestAuthMode::EarlyHelper) == KModErr::ERR_MODULE_STORAGE_READ && errno == EIO,
          "native SU failure and errno still propagate");
    check(policy_calls == 0 && batch_calls == 0 && selinux_calls == 0, "native failure stops later stages");
    failure = "su-authority";
    check(run(RequestAuthMode::EarlyHelper) == KModErr::ERR_MODULE_ROOT_KEY && errno == ESTALE,
          "core authority failure retains the original native error and errno");
    check(authority_calls == 1 && policy_calls == 0 && batch_calls == 0 && !called("bootconfig"),
          "failed authority refresh is not retried or followed by modules");
    check(logged("su-authority rc=", -19997) && logged("su-authority errno=", ESTALE) &&
          logged("su-authority phase=", static_cast<helper_i64>(maplesu::su_auth::Phase::WriterCopySync)),
          "fatal refresh logs its own original error, errno and transaction phase");
    check(logged("su-authority command=", MAPLESU_REQUEST_UID_COMMIT) &&
          logged("su-authority status=", 0) && logged("su-authority effects=", MAPLESU_EFFECT_COMMITTED) &&
          logged("su-authority completed=", 1),
          "copy failure preserves the preceding native sync receipt");
    check(logged("su-authority read-phase=", 0) && logged("su-authority read-completed=", 0),
          "failed sync with no typed read has no stale readback receipt");
    const auto failed_stage = file_text(std::string(context.self_path) + ".boot_stage");
    check(failed_stage.find("stage=su-authority event=end") != std::string::npos &&
          failed_stage.find("code=-19997") != std::string::npos && failed_stage.find("errno=116") != std::string::npos,
          "fatal refresh stage retains the same error and errno after failing diagnostic writes");
    fail_stage_write = true;
    check(run(RequestAuthMode::EarlyHelper) == KModErr::ERR_MODULE_ROOT_KEY && errno == ESTALE && authority_calls == 1,
          "diagnostic publication failure neither changes the original error nor retries the transaction");
    fail_stage_write = false;
    failure = "su-authority-kill";
    const pid_t child = fork();
    check(child >= 0, "kill-stage child starts");
    if (!child) { run(RequestAuthMode::EarlyHelper); _exit(99); }
    int killed_status = 0;
    check(waitpid(child, &killed_status, 0) == child && WIFSIGNALED(killed_status) && WTERMSIG(killed_status) == SIGKILL,
          "actual boot caller is killed inside its refresh");
    const auto interrupted_stage = file_text(std::string(context.self_path) + ".boot_stage");
    check(interrupted_stage.find("stage=su-authority event=begin") != std::string::npos,
          "last successfully published stage survives process kill without a fabricated end");
    failure.clear();
    check(run(RequestAuthMode::ManagerOwner) == KModErr::ERR_MODULE_TEST_CHANNEL && errno == ENOENT,
          "non-helper compatibility retains the actual missing-symbol failure");
    check(selinux_calls == 1 && policy_calls == 1 && batch_calls == 0,
          "non-helper path still calls compatibility and stops modules on its failure");
    check(mode_seen == maplesu::sdk::InstallMode::HotLoad && exploit_seen == maplesu::sdk::ExploitMethod::CVE2026_43499,
          "explicit compatibility receives real installation arguments");
    selinux_result = KModErr::OK;
    check(is_ok(run(RequestAuthMode::ManagerOwner)) && selinux_calls == 1 && batch_calls == 1,
          "successful non-helper compatibility continues modules");
    boot_fixture::reset("policy-close");
    stages.clear(); logs.clear(); allocation_boot.clear();
    selinux_calls = policy_calls = batch_calls = 0;
    context.policy_ready = 0; context.policy_error = 0;
    std::optional<maplesu::storage::WorkerScope> failed_worker;
    check(is_ok(maplesu::bootstrap::select_worker(context, failed_worker, RequestAuthMode::EarlyHelper)),
          "close-failure setup selects original helper");
    const auto closed_result = maplesu::bootstrap::initialize(context, failed_worker);
    check(closed_result == KModErr::ERR_MODULE_STORAGE_WRITE && errno == EIO,
          "policy boundary close error and errno propagate intact");
    check(!failed_worker && policy_calls == 0 && batch_calls == 0 && !called("identity"),
          "uncertain policy-boundary retirement stops without reopening or policy replay");
    std::cout << "PASS default native core " << checks << " assertions; real policy and WorkerScope, explicit native boundaries\n";
}
