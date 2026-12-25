// Private diagnostics for one authorization worker; never commit or authority facts.
#pragma once
#include "su_auth_result_private.h"
#include "maplesu_request_private.h"
#include <cerrno>
#include <unistd.h>

namespace maplesu::su_auth {
enum class UidSyncTraceStage : uint32_t { Lock = 1, Publish, ReadBefore, Copies, ReadAfter };
using UidSyncObserver = void (*)(void*, UidSyncTraceStage, bool, int64_t, int) noexcept;
struct UidSyncObserverBinding {
    UidSyncObserver callback = nullptr;
    void* context = nullptr;
    pid_t process = 0;
};
inline UidSyncObserverBinding& uid_sync_observer_binding() {
    static thread_local UidSyncObserverBinding value;
    return value;
}
// Only the boot Refresh binds an observer; ordinary SDK calls perform no log I/O.
struct UidSyncObserverScope {
    UidSyncObserverBinding previous = uid_sync_observer_binding();
    UidSyncObserverScope(UidSyncObserver callback, void* context) {
        uid_sync_observer_binding() = {callback, context, getpid()};
    }
    ~UidSyncObserverScope() { uid_sync_observer_binding() = previous; }
};
inline void observe_uid_sync(UidSyncTraceStage stage, bool ended, int64_t code) noexcept {
    const auto binding = uid_sync_observer_binding();
    if (!binding.callback || binding.process != getpid()) return;
    const int saved_errno = errno;
    kernel_module::CleanupReceiptScope preserve;
    binding.callback(binding.context, stage, ended, code, saved_errno);
}
constexpr size_t kUidWriteDiagnosticBytes = 96;
struct UidWriteDiagnosticV1 {
    uint32_t available = 0, actionStage = 0, authMode = 0;
    int64_t actionCode = 0;
    int32_t actionErrno = 0;
    uint32_t syncAttemptCount = 0;
    int64_t syncCode = 0;
    int32_t syncErrno = 0, managementStatus = 0;
    uint32_t managementEffects = 0, managementCommand = 0;
    uint64_t managementResult = 0;
    uint32_t managementCompleted = 0, managementHasHandle = 0;
    int64_t closeCode = 0;
    int32_t closeErrno = 0;
    uint32_t closeCompleted = 0;
};
inline UidWriteDiagnosticV1& uid_write_diagnostic_state() {
    static thread_local UidWriteDiagnosticV1 value;
    return value;
}
inline UidWriteDiagnosticV1 current_uid_write_diagnostic() {
    return uid_write_diagnostic_state();
}
inline void capture_uid_runtime_sync(KModErr error) {
    const int error_number = errno;
    const auto reply = kernel_module::maplesu_request_management_reply();
    auto& value = uid_write_diagnostic_state();
    if (value.syncAttemptCount != UINT32_MAX) ++value.syncAttemptCount;
    value.syncCode = to_num(error);
    value.syncErrno = is_failed(error) ? error_number : 0;
    value.managementStatus = reply.status;
    value.managementEffects = reply.effects;
    value.managementResult = reply.result;
    value.managementCommand = reply.command;
    value.managementCompleted = reply.completed;
    value.managementHasHandle = reply.handle != 0;
    errno = error_number;
}

namespace uid_write_wire {
inline std::array<uint8_t, kUidWriteDiagnosticBytes> encode(const UidWriteDiagnosticV1& r) {
    std::array<uint8_t, kUidWriteDiagnosticBytes> bytes{};
    auto* p = bytes.data();
    wire::put(p, 0, 0x31574453, 4); wire::put(p, 4, 1, 2); wire::put(p, 6, 16, 2);
    wire::put(p, 8, bytes.size(), 4); wire::put(p, 12, r.available, 4);
    wire::put(p, 16, r.actionStage, 4); wire::put(p, 20, r.authMode, 4);
    wire::put(p, 24, static_cast<uint64_t>(r.actionCode), 8);
    wire::put(p, 32, static_cast<uint32_t>(r.actionErrno), 4); wire::put(p, 36, r.syncAttemptCount, 4);
    wire::put(p, 40, static_cast<uint64_t>(r.syncCode), 8);
    wire::put(p, 48, static_cast<uint32_t>(r.syncErrno), 4);
    wire::put(p, 52, static_cast<uint32_t>(r.managementStatus), 4);
    wire::put(p, 56, r.managementEffects, 4); wire::put(p, 60, r.managementCommand, 4);
    wire::put(p, 64, r.managementResult, 8); wire::put(p, 72, r.managementCompleted, 4);
    wire::put(p, 76, r.managementHasHandle, 4); wire::put(p, 80, static_cast<uint64_t>(r.closeCode), 8);
    wire::put(p, 88, static_cast<uint32_t>(r.closeErrno), 4); wire::put(p, 92, r.closeCompleted, 4);
    return bytes;
}
inline bool decode(const uint8_t* p, size_t size, UidWriteDiagnosticV1& output) {
    if (!p || size != kUidWriteDiagnosticBytes || wire::get(p, 0, 4) != 0x31574453 ||
        wire::get(p, 4, 2) != 1 || wire::get(p, 6, 2) != 16 || wire::get(p, 8, 4) != size ||
        wire::get(p, 12, 4) != 1) return false;
    UidWriteDiagnosticV1 r;
    r.available = 1; r.actionStage = wire::get(p, 16, 4); r.authMode = wire::get(p, 20, 4);
    r.actionCode = wire::signed64(wire::get(p, 24, 8));
    r.actionErrno = static_cast<int32_t>(wire::get(p, 32, 4)); r.syncAttemptCount = wire::get(p, 36, 4);
    r.syncCode = wire::signed64(wire::get(p, 40, 8));
    r.syncErrno = static_cast<int32_t>(wire::get(p, 48, 4));
    r.managementStatus = static_cast<int32_t>(wire::get(p, 52, 4));
    r.managementEffects = wire::get(p, 56, 4); r.managementCommand = wire::get(p, 60, 4);
    r.managementResult = wire::get(p, 64, 8); r.managementCompleted = wire::get(p, 72, 4);
    r.managementHasHandle = wire::get(p, 76, 4); r.closeCode = wire::signed64(wire::get(p, 80, 8));
    r.closeErrno = static_cast<int32_t>(wire::get(p, 88, 4)); r.closeCompleted = wire::get(p, 92, 4);
    if ((r.actionStage != 1 && r.actionStage != 2) || r.authMode > 3 ||
        r.managementCompleted > 1 || r.managementHasHandle > 1 || r.closeCompleted != 1) return false;
    output = r;
    return true;
}
} // namespace uid_write_wire
} // namespace maplesu::su_auth
