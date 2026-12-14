#include "maplesu_root_private.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Keep Android's wire errno values when this host fixture runs on Windows.
#undef EOPNOTSUPP
#define EOPNOTSUPP 95
#ifndef ESTALE
#define ESTALE 116
#endif

using u64 = uint64_t;
static bool msu_management_code_available() { return false; }
// EXACT_NATIVE_CAPABILITIES

namespace fixture {
unsigned credentials_calls = 0, task_calls = 0;
KModErr credentials_error = KModErr::OK, task_error = KModErr::OK;
int credentials_errno = 0, task_errno = 0;
kernel_module::RequestManagementReply reply{};
}
namespace kernel_module {
KModErr maplesu_request_owner_root() {
    ++fixture::credentials_calls;
    errno = fixture::credentials_errno;
    fixture::reply = {fixture::credentials_error == KModErr::OK ? 0 : -errno,
        MAPLESU_EFFECT_COMMITTED, 0, 0, MAPLESU_REQUEST_CRED_ROOT, true};
    return fixture::credentials_error;
}
KModErr maplesu_request_owner_task_state() {
    ++fixture::task_calls;
    errno = fixture::task_errno;
    fixture::reply = {fixture::task_error == KModErr::OK ? 0 : -errno,
        MAPLESU_EFFECT_TASK_STATE_CHANGED | MAPLESU_EFFECT_TASK_STATE_COMPLETED,
        0, 2, MAPLESU_REQUEST_TASK_STATE, true};
    return fixture::task_error;
}
RequestManagementReply maplesu_request_management_reply() { return fixture::reply; }
}

static KModErr managed_root(uint64_t capabilities,
    default_modules::module_root::RootTransitionResult& result) {
    bool managed = true;
    KModErr err = KModErr::OK;
    const auto set_phase = [&](const char* phase) { result.phase = phase; };
    const auto finish = [&](KModErr error, int system_error) {
        result.error = error;
        result.system_error = system_error;
        return error;
    };
    // EXACT_MANAGED_ROOT_BRANCH
    return KModErr::OK;
}

#define CHECK(expression) do { ++checks; if (!(expression)) { \
    std::fprintf(stderr, "line %d: %s\n", __LINE__, #expression); return 1; } } while (0)

int main() {
    unsigned checks = 0;
    using default_modules::module_root::RootTransitionResult;
    RootTransitionResult result{};
    const auto native = msu_management_capabilities();
    auto error = managed_root(native, result);
#if MSU_MANAGEMENT_TASK_STATE_VERIFIED
    CHECK(error == KModErr::OK);
    CHECK(result.credentials_attempted && result.credentials_committed && result.task_state_attempted);
    CHECK(fixture::credentials_calls == 1 && fixture::task_calls == 1);
    CHECK(result.credentials.command == MAPLESU_REQUEST_CRED_ROOT && result.task_state.command == MAPLESU_REQUEST_TASK_STATE);
    CHECK(result.task_state.effects & MAPLESU_EFFECT_TASK_STATE_COMPLETED);
#else
    CHECK(error == KModErr::ERR_MODULE_TEST_CHANNEL && result.system_error == EOPNOTSUPP);
    CHECK(!std::strcmp(result.phase, "task_state"));
    CHECK(!result.credentials_attempted && !result.task_state_attempted);
    CHECK(fixture::credentials_calls == 0 && fixture::task_calls == 0);
    std::printf("reproduced phase=%s error=%d errno=%d credentials.attempted=%d taskState.attempted=%d\n",
        result.phase, static_cast<int>(error), result.system_error,
        result.credentials_attempted, result.task_state_attempted);
#endif
    // Failure remains failure and a completed credential commit stays visible.
    fixture::credentials_calls = fixture::task_calls = 0;
    fixture::task_error = KModErr::ERR_MODULE_TEST_CHANNEL;
    fixture::task_errno = ESTALE;
    result = {};
    error = managed_root(native | MAPLESU_CAP_TASK_STATE, result);
    CHECK(error == KModErr::ERR_MODULE_TEST_CHANNEL && errno == ESTALE);
    CHECK(result.credentials_committed && result.task_state_attempted);
    CHECK(result.task_state.effects & MAPLESU_EFFECT_TASK_STATE_CHANGED);
    CHECK(fixture::credentials_calls == 1 && fixture::task_calls == 1);
    // Unqualified capability is not silently bypassed or sent to legacy code.
    fixture::credentials_calls = fixture::task_calls = 0;
    result = {};
    error = managed_root(native & ~MAPLESU_CAP_PROCATTR, result);
    CHECK(error == KModErr::ERR_MODULE_TEST_CHANNEL && result.system_error == EOPNOTSUPP);
    CHECK(fixture::credentials_calls == 0 && fixture::task_calls == 0);
    std::printf("checks=%u passed=1 taskStateCompiled=%d\n", checks, MSU_MANAGEMENT_TASK_STATE_VERIFIED);
    return 0;
}
