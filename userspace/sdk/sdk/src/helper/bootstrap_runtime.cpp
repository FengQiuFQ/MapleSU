#include "private/bootstrap_runtime.h"
#include "helper_sdk_version.h"
#include "allocation_history_private.h"
#include "../maplesu/module/runtime.h"
#include "../module/su_redirect_tu/su_auth_result_private.h"
#include "../module/su_redirect_tu/su_uid_write_result_private.h"
#include "module_base_disk_storage.h"
#include "maplesu_storage_worker_private.h"
#include "../maplesu/install/installation_state.h"

#include <fstream>
#include <cstdio>
#include <exception>
#include <iterator>
#include <string>
#include <vector>
#include <unistd.h>

extern "C" void __set_current_module_id32_1b0494ae8a788541db46b82cc1f0577c(const char*);
extern "C" int maplesu_environment_identity_start();
extern "C" KModErr maplesu_prepare_su_exec_directory(const char*);

namespace default_modules {
class module_bypass_mtk_mkp { public: static KModErr init(); };
class module_bypass_oplus_secure_guard { public: static KModErr init(); };
class module_bypass_oplus_inte { public: static KModErr init(); };
namespace module_root {
KModErr set_current_root(bool);
KModErr init_anti_detect_root_env(const std::vector<std::string>&, bool);
}
namespace module_su_redirect { KModErr init(const char*, bool); }
namespace module_proc_bootconfig { KModErr init(); }
namespace module_proc_cmdline { KModErr init(); }
namespace module_selinux { KModErr init(maplesu::sdk::InstallMode, maplesu::sdk::ExploitMethod); }
namespace module_tombstone_purge { KModErr init(bool, bool); }

KModErr reset_boot_allocation_state(const helper_context& context) {
    if (!helper_boot_id_valid(context.boot_id, helper_strlen(context.boot_id)))
        return KModErr::ERR_MODULE_BOOT_SESSION;
    constexpr const char* key = "maplesu_boot_allocation_session_v1";
    std::string previous;
    const auto read = kernel_module::read_string_disk_storage(key, previous);
    if (read != KModErr::OK && read != KModErr::ERR_MODULE_STORAGE_NOT_FOUND) return read;
    if (read == KModErr::OK && previous == context.boot_id) return KModErr::OK;
    // The helper holds its boot lock. Same-boot retries must retain allocation
    // cursors: resetting them can overwrite code/data still resident in kernel.
    RETURN_IF_ERROR(maplesu::allocation_history::reset_idle_memory());
    RETURN_IF_ERROR(maplesu::allocation_history::reset_hook_flags());
    return kernel_module::write_string_disk_storage(key, context.boot_id);
}
}

namespace maplesu::bootstrap {
namespace {
KModErr read_config(const helper_context& context, const char* name, std::string& text) {
    const std::string path = std::string(context.env_dir) + "/" + name;
    if (access(path.c_str(), F_OK) != 0) return KModErr::ERR_MODULE_FILE_NOT_EXIST;
    std::ifstream input(path, std::ios::binary);
    if (!input) return KModErr::ERR_MODULE_READ_FILE;
    text.assign(std::istreambuf_iterator<char>(input), {});
    return input.bad() ? KModErr::ERR_MODULE_READ_FILE : KModErr::OK;
}
KModErr stage(helper_context& context, const char* name, KModErr result) {
    install::state::ErrnoGuard restore;
    helper_log_error(&context, name, static_cast<int64_t>(result));
    return result;
}
thread_local uint64_t stage_sequence = 0;
struct BootStage {
    helper_context& context;
    const char* name;
    uint64_t sequence = ++stage_sequence;
    uint32_t uid_stage = 0;
    int exceptions = std::uncaught_exceptions();
    bool completed = false;
    void record(const char* event, int64_t code, int system_error, bool persist,
                uint32_t phase = 0) const {
        install::state::ErrnoGuard restore;
        char line[HELPER_PATH_MAX];
        const int length = std::snprintf(line, sizeof(line),
            "MSUBOOT3 boot=%s pid=%d seq=%llu stage=%.*s event=%s uid-stage=%u phase=%u code=%lld errno=%d",
            context.boot_id, static_cast<int>(getpid()), static_cast<unsigned long long>(sequence),
            static_cast<int>(std::strcspn(name, " ")), name, event, uid_stage, phase,
            static_cast<long long>(code), system_error);
        if (length <= 0 || length >= static_cast<int>(sizeof(line))) return;
        helper_log(&context, line);
        if (persist) {
            const int written = helper_session_publish(&context, HELPER_SUFFIX_BOOT_STAGE,
                line, static_cast<helper_u32>(length));
            if (written) helper_log_error(&context, "bootstrap-stage-write rc=", written);
        }
    }
    BootStage(helper_context& value, const char* label) : context(value), name(label) {
        record("begin", 0, errno, true);
    }
    void finish(KModErr error, int system_error, bool persist = false, uint32_t phase = 0) {
        record("end", to_num(error), system_error, persist || is_failed(error), phase);
        completed = true;
    }
    ~BootStage() {
        if (!completed && std::uncaught_exceptions() > exceptions)
            record("unwind", 0, errno, true);
    }
};
template<class Action> KModErr stage(helper_context& context, const char* name, Action action) {
    BootStage trace(context, name);
    const auto error = action();
    trace.finish(error, errno);
    return stage(context, name, error);
}
void observe_su_refresh(void* opaque, su_auth::UidSyncTraceStage stage, bool ended,
                        int64_t code, int system_error) noexcept {
    auto& trace = *static_cast<BootStage*>(opaque);
    trace.uid_stage = static_cast<uint32_t>(stage);
    // One persisted entry per coarse stage; PENDING coordination remains inside
    // Publish and never adds disk I/O to its millisecond continuation loop.
    trace.record(ended ? "end" : "begin", code, system_error, !ended || code != 0);
    if (!ended) return;
    const auto reply = kernel_module::maplesu_request_management_reply();
    const auto read = kernel_module::maplesu_request_uid_readback_diagnostic();
    char line[HELPER_PATH_MAX];
    const int length = std::snprintf(line, sizeof(line),
        "MSUSU3 pid=%d seq=%llu stage=%u code=%lld errno=%d command=%u status=%d effects=%u completed=%u "
        "read-phase=%u read-code=%lld read-errno=%d read-command=%u read-status=%d read-effects=%u read-completed=%u",
        static_cast<int>(getpid()), static_cast<unsigned long long>(trace.sequence), trace.uid_stage,
        static_cast<long long>(code), system_error, reply.command, reply.status, reply.effects, reply.completed,
        static_cast<uint32_t>(read.phase), static_cast<long long>(read.errorCode), read.systemErrno,
        read.reply.command, read.reply.status, read.reply.effects, read.reply.completed);
    if (length > 0 && length < static_cast<int>(sizeof(line))) helper_log(&trace.context, line);
}
KModErr refresh_su_authority(helper_context& context) {
    BootStage trace(context, "su-authority");
    {
        install::state::ErrnoGuard restore;
        kernel_module::maplesu_request_uid_readback_diagnostic_reset();
        kernel_module::maplesu_request_owner_failure_reset();
        su_auth::uid_write_diagnostic_state() = {};
    }
    su_auth::UidSyncObserverScope observer(observe_su_refresh, &trace);
    su_auth::ResultV1 result(su_auth::Operation::Refresh);
    const auto error = su_auth::detail::transact_add(nullptr, result);
    const int system_error = errno;
    install::state::ErrnoGuard restore;
    const auto receipt = kernel_module::maplesu_request_management_reply();
    const auto read = kernel_module::maplesu_request_uid_readback_diagnostic();
    const auto owner = kernel_module::maplesu_request_owner_failure_diagnostic();
    const auto sync = su_auth::current_uid_write_diagnostic();
    stage(context, "su-authority rc=", error);
    helper_log_error(&context, "su-authority pid=", getpid());
    helper_log_error(&context, "su-authority seq=", trace.sequence);
    if (is_failed(error)) {
        helper_log_error(&context, "su-authority errno=", system_error);
        helper_log_error(&context, "su-authority phase=", result.primaryPhase);
        helper_log_error(&context, "su-authority commit=", result.commitState);
        helper_log_error(&context, "su-authority delivery=", result.deliveryState);
        helper_log_error(&context, "su-authority result-code=", result.resultCode);
        helper_log_error(&context, "su-authority primary-code=", result.primaryErrorCode);
        helper_log_error(&context, "su-authority restore=", result.restoreState);
        helper_log_error(&context, "su-authority flags=", result.flags);
        helper_log_error(&context, "su-authority recovery-count=", result.recoveryCount);
        helper_log_error(&context, "su-authority command=", receipt.command);
        helper_log_error(&context, "su-authority status=", receipt.status);
        helper_log_error(&context, "su-authority effects=", receipt.effects);
        helper_log_error(&context, "su-authority completed=", receipt.completed);
        helper_log_error(&context, "su-authority has-handle=", receipt.handle != 0);
        helper_log_error(&context, "su-authority sync-count=", sync.syncAttemptCount);
        helper_log_error(&context, "su-authority sync-code=", sync.syncCode);
        helper_log_error(&context, "su-authority sync-errno=", sync.syncErrno);
        helper_log_error(&context, "su-authority auth-mode=", static_cast<uint32_t>(
            kernel_module::maplesu_request_auth_mode(kernel_module::maplesu_request_auth_state())));
        helper_log_error(&context, "su-authority uid=", getuid());
        helper_log_error(&context, "su-authority euid=", geteuid());
        helper_log_error(&context, "su-authority owner-phase=", static_cast<uint32_t>(owner.phase));
        helper_log_error(&context, "su-authority owner-code=", owner.code);
        helper_log_error(&context, "su-authority owner-errno=", owner.system_errno);
        helper_log_error(&context, "su-authority owner-command=", owner.command);
        helper_log_error(&context, "su-authority owner-status=", owner.status);
        helper_log_error(&context, "su-authority owner-completed=", owner.completed);
        helper_log_error(&context, "su-authority owner-dispatched=", owner.dispatch_attempted);
        helper_log_error(&context, "su-authority owner-matches=", owner.identity_matches);
    }
    helper_log_error(&context, "su-authority read-phase=", static_cast<uint32_t>(read.phase));
    helper_log_error(&context, "su-authority read-code=", read.errorCode);
    helper_log_error(&context, "su-authority read-errno=", read.systemErrno);
    helper_log_error(&context, "su-authority read-capabilities=", read.capabilities);
    helper_log_error(&context, "su-authority read-revision=", read.revision);
    helper_log_error(&context, "su-authority read-count=", read.count);
    helper_log_error(&context, "su-authority read-schema=", read.schema);
    helper_log_error(&context, "su-authority read-command=", read.reply.command);
    helper_log_error(&context, "su-authority read-status=", read.reply.status);
    helper_log_error(&context, "su-authority read-effects=", read.reply.effects);
    helper_log_error(&context, "su-authority read-completed=", read.reply.completed);
    trace.finish(error, system_error, true, result.primaryPhase);
    return error;
}
void bind() {
    // SDK built-ins share the original m039 storage identity; helper metadata keeps its own ID.
    __set_current_module_id32_1b0494ae8a788541db46b82cc1f0577c("GEfQdKmhZSkuWJI2rs21JO39Xmp8XcZg");
}
}

module::SdkVersion sdk_version() {
    const auto version = MAPLESU_HELPER_SDK_VERSION;
    return {version.major, version.minor, version.patch};
}

KModErr select_worker(helper_context& context, std::optional<storage::WorkerScope>& worker,
                     kernel_module::RequestAuthMode mode) {
    if (worker) {
        const auto closed = worker->close_checked();
        worker.reset();
        if (is_failed(closed)) return closed;
    }
    if (mode == kernel_module::RequestAuthMode::ManagerOwner && (getuid() || geteuid()))
        return KModErr::ERR_MODULE_ROOT_KEY;
    RETURN_IF_ERROR(kernel_module::maplesu_request_set_auth_mode(mode));
    worker.emplace("GEfQdKmhZSkuWJI2rs21JO39Xmp8XcZg");
    RETURN_IF_ERROR(worker->root());
    std::string directory;
    RETURN_IF_ERROR(storage::current_kernel_directory(directory));
    return directory == std::string(context.env_dir) + "/" ? KModErr::OK : KModErr::ERR_MODULE_ROOT_KEY;
}

KModErr initialize_core(helper_context& context, std::optional<storage::WorkerScope>& worker) {
    using namespace default_modules;
    BootStage core_trace(context, "native-core");
    bind();
    const bool helper = kernel_module::maplesu_request_auth_helper(
        kernel_module::maplesu_request_auth_state());
    RETURN_IF_ERROR(stage(context, "config-root rc=", [&] { return module_root::set_current_root(false); }));
    std::string mode_text;
    RETURN_IF_ERROR(stage(context, "install.mode rc=", [&] { return read_config(context, "install.mode", mode_text); }));
    RETURN_IF_ERROR(stage(context, "allocation-reset rc=", [&] { return reset_boot_allocation_state(context); }));
    if (helper) {
        std::string native_directory;
        RETURN_IF_ERROR(stage(context, "native-su-storage rc=", [&] { return storage::current_system_directory(native_directory); }));
        RETURN_IF_ERROR(stage(context, "native-su-executable rc=", [&] { return maplesu_prepare_su_exec_directory(native_directory.c_str()); }));
    }
    install::state::VendorAttempt vendor;
    const auto observation = [&](const char* name, install::state::Result value) {
        install::state::ErrnoGuard restore;
        if (!value.code) return;
        helper_log_error(&context, name, value.code);
        helper_log_error(&context, "vendor-state phase=", static_cast<uint32_t>(value.phase));
        helper_log_error(&context, "vendor-state applied=", value.applied ? 1 : 0);
    };
    BootStage vendor_begin(context, "vendor-state-begin");
    auto begin = vendor.begin(context.boot_id);
    vendor_begin.finish(static_cast<KModErr>(begin.code), errno);
    if (begin.code != ENODATA) observation("vendor-state-begin error=", begin);
    if (helper) {
        if (vendor.begin_pending()) {
            BootStage vendor_resume(context, "vendor-state-resume");
            timespec now{};
            if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) begin = {errno, install::state::Phase::Gateway, true};
            else {
                const int64_t limit = int64_t(now.tv_sec) * 1000000000 + now.tv_nsec + 30000000000LL;
                const int64_t previous = maplesu_request_operation_deadline_nanos();
                const int64_t deadline = previous && previous < limit ? previous : limit;
                struct RestoreDeadline {
                    int64_t previous;
                    ~RestoreDeadline() { maplesu_request_set_operation_deadline_nanos(previous); }
                } restore{maplesu_request_set_operation_deadline_nanos(deadline)};
                begin = vendor.resume_begin();
            }
            vendor_resume.finish(static_cast<KModErr>(begin.code), errno);
            observation("vendor-state-resume error=", begin);
        }
        if (begin.code) {
            // Unknown or final BEGIN failures retain their original receipt.
            // A completed BEGIN is only coordinated by reads, never replayed.
            if (begin.code > 0 && begin.code <= 4095) errno = static_cast<int>(begin.code);
            return begin.code < -4095 ? static_cast<KModErr>(begin.code) : KModErr::ERR_MODULE_TEST_CHANNEL;
        }
        std::string native_directory;
        RETURN_IF_ERROR(stage(context, "native-su-storage rc=", [&] { return storage::current_system_directory(native_directory); }));
        const std::string native_su = native_directory + "su";
        RETURN_IF_ERROR(stage(context, "native-su-factory rc=", [&] { return module_su_redirect::init(native_su.c_str(), false); }));
    }
    const auto vendor_stage = [&](unsigned index, const char* name, auto init) {
        observation("vendor-state-before error=", vendor.before(index));
        const KModErr result = stage(context, name, init);
        observation("vendor-state-complete error=", vendor.complete(index, static_cast<int64_t>(result)));
        return result;
    };
    (void)vendor_stage(0, "oem-mtk rc=", [] { return module_bypass_mtk_mkp::init(); });
    (void)vendor_stage(1, "oem-oplus-guard rc=", [] { return module_bypass_oplus_secure_guard::init(); });
    (void)vendor_stage(2, "oem-oplus-inte rc=", [] { return module_bypass_oplus_inte::init(); });
    RETURN_IF_ERROR(stage(context, "root rc=", [&] { return module_root::set_current_root(false); }));
    storage::StorageContext storage_context;
    RETURN_IF_ERROR(stage(context, "root-storage rc=", [&] { return storage::current_context(storage_context); }));
    RETURN_IF_ERROR(stage(context, "root-environment rc=",
        [&] { return module_root::init_anti_detect_root_env({storage_context.locator.kernel_component,
                                             storage_context.locator.system_component}, false); }));
    std::string system_directory;
    RETURN_IF_ERROR(stage(context, "su-storage rc=", [&] { return storage::current_system_directory(system_directory); }));
    const std::string su = system_directory + "su";
    RETURN_IF_ERROR(stage(context, "su-redirect rc=", [&] { return module_su_redirect::init(su.c_str(), false); }));
    if (helper) {
        RETURN_IF_ERROR(stage(context, "proc-worker rc=", [&] { return select_worker(context, worker,
            kernel_module::RequestAuthMode::ManagerOwner); }));
        RETURN_IF_ERROR(refresh_su_authority(context));
    }
    (void)stage(context, "proc-bootconfig rc=", [&] { return module_proc_bootconfig::init(); });
    (void)stage(context, "proc-cmdline rc=", [&] { return module_proc_cmdline::init(); });
    if (helper) RETURN_IF_ERROR(stage(context, "selinux-worker rc=", [&] { return select_worker(context, worker,
        kernel_module::RequestAuthMode::EarlyHelper); }));
    // Re-read configuration at the same boundary as the original native chain.
    RETURN_IF_ERROR(stage(context, "selinux-config-root rc=", [&] { return module_root::set_current_root(false); }));
    RETURN_IF_ERROR(stage(context, "selinux-install.mode rc=", [&] { return read_config(context, "install.mode", mode_text); }));
    const auto mode = mode_text == "hotload" ? maplesu::sdk::InstallMode::HotLoad : maplesu::sdk::InstallMode::Boot;
    std::string exploit_text;
    RETURN_IF_ERROR(stage(context, "install_config.exploit rc=",
                          [&] { return read_config(context, "install_config.exploit", exploit_text); }));
    // Preserve the existing parser: magica currently selects None in the boot helper.
    const auto exploit = exploit_text == "cve2026_43499" ? maplesu::sdk::ExploitMethod::CVE2026_43499 :
                                                       maplesu::sdk::ExploitMethod::None;
    // The policy DSO has its own SDK instance and real-Root session. Retire
    // this restricted helper session before crossing that instance boundary.
    if (helper && worker) {
        const auto closed = stage(context, "policy-worker-close rc=", [&] { return worker->close_checked(); });
        worker.reset();
        if (is_failed(closed)) return closed;
    }
    char message[96];
    BootStage policy_trace(context, "policy");
    const int policy = helper_policy_start(&context, message, sizeof(message));
    policy_trace.finish(static_cast<KModErr>(policy), errno);
    context.policy_error = policy;
    helper_log_error(&context, "policy rc=", policy);
    if (policy) helper_log_pair(&context, "policy detail: ", message);
    // Legacy SELinux status/property/ADB compatibility is not part of the native SU factory.
    // Keep its explicit non-helper path and actual failure result.
    if (!helper) RETURN_IF_ERROR(stage(context, "selinux-native rc=", [&] { return module_selinux::init(mode, exploit); }));
    if (helper) RETURN_IF_ERROR(stage(context, "identity-worker rc=", [&] { return select_worker(context, worker,
        kernel_module::RequestAuthMode::EarlyHelper); }));
    helper_log_error(&context, "identity-launch rc=", maplesu_environment_identity_start());
    core_trace.finish(KModErr::OK, errno, true);
    return KModErr::OK;
}

KModErr initialize_modules(helper_context& context) {
    BootStage trace(context, "module-batch");
    context.capability_stage = 'U';
    context.capability_error = HELPER_E_UNKNOWN;
    if (context.policy_ready) {
        std::vector<module_runtime::Record> results;
        const auto batch = module_runtime::run_boot_batch(sdk_version(), results);
        stage(context, "module-batch rc=", batch.first_error);
        if (is_failed(batch.bootstrap_error)) {
            trace.finish(batch.bootstrap_error, errno);
            return stage(context, "module-batch-bootstrap rc=", batch.bootstrap_error);
        }
        if (is_failed(batch.first_error)) {
            context.capability_error = static_cast<helper_i64>(batch.first_error);
            trace.finish(KModErr::OK, errno, true);
            return KModErr::OK;
        }
        context.capability_stage = 'C';
        context.capability_error = 0;
    } else {
        helper_log(&context, "module-batch gated: policy is not ready");
        context.capability_stage = context.policy_error ? 'P' : 'U';
        context.capability_error = context.policy_error ? context.policy_error : HELPER_E_UNKNOWN;
    }
    trace.finish(KModErr::OK, errno, true);
    return KModErr::OK;
}

KModErr initialize(helper_context& context, std::optional<storage::WorkerScope>& worker) {
    RETURN_IF_ERROR(initialize_core(context, worker));
    return initialize_modules(context);
}

int load_single(helper_context& context, const char* id) {
    storage::WorkerScope worker(id);
    const KModErr rooted = worker.root();
    if (is_failed(rooted)) { stage(context, "single-root rc=", rooted); return HELPER_EXIT_ENVIRONMENT; }
    const auto result = module_runtime::run_single(id, sdk_version());
    helper_log_error(&context, "single-loader rc=", static_cast<int64_t>(result.loader));
    helper_log_error(&context, "single-main rc=", result.entry);
    if (result.skipped) helper_log(&context, "single-module skipped");
    const bool succeeded = (is_ok(result.loader) && result.entry == 0) || result.skipped;
    const KModErr closed = worker.close_checked();
    if (is_failed(closed)) helper_log_error(&context, "single-worker-close rc=", static_cast<int64_t>(closed));
    return succeeded && is_ok(closed) ? HELPER_EXIT_OK : HELPER_EXIT_ENVIRONMENT;
}

int load_hotload_batch(helper_context& context) {
    storage::WorkerScope worker;
    const KModErr rooted = worker.root();
    if (is_failed(rooted)) { stage(context, "hotload-batch-root rc=", rooted); return HELPER_EXIT_ENVIRONMENT; }
    std::vector<module_runtime::Record> results;
    const auto batch = module_runtime::run_boot_batch(sdk_version(), results);
    helper_log_error(&context, "hotload-batch rc=", static_cast<int64_t>(batch.first_error));
    if (is_failed(batch.bootstrap_error)) {
        helper_log_error(&context, "hotload-batch-bootstrap rc=", static_cast<int64_t>(batch.bootstrap_error));
    }
    const KModErr closed = worker.close_checked();
    if (is_failed(closed)) helper_log_error(&context, "hotload-batch-close rc=", static_cast<int64_t>(closed));
    return is_ok(batch.bootstrap_error) && is_ok(closed) ? HELPER_EXIT_OK : HELPER_EXIT_ENVIRONMENT;
}
}
