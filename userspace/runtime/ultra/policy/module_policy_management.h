#pragma once
#include <cstdint>
#include "../../../sdk/sdk/include/maplesu_request_private.h"

namespace maplesu::module_policy {
enum class FailureStage : uint8_t { None, Admission, Worker };
struct FailureDiagnostic {
    FailureStage stage = FailureStage::None;
    int64_t native_error = 0;
    int system_errno = 0;
    kernel_module::RequestOwnerFailureDiagnostic owner_request{};
    uint32_t root_phase = 0;
    kernel_module::RequestManagementReply management{};
    bool close_attempted = false;
    int64_t close_error = 0;
    int close_errno = 0;
};
struct Reply {
    int64_t error = -1;
    unsigned requested = 0;
    int effective = -1;
    unsigned capabilities = 0;
    bool unverified_hide = false;
    bool can_try_unverified = false;
    bool hide_failed = false;
    char reason[80]{};
    FailureDiagnostic diagnostic{};
};
// -1 reads; 0/1/3 saves. 7 saves Hide with explicit unverified-kernel consent.
Reply manage(int request);
}
