#pragma once

#include "maplesu/compat/native_module_abi.h"
#include "maplesu_request_private.h"
#include "module_base_kernel_request.h"
#include <cstring>

namespace maplesu::compat {

// A copy for one real ABI invocation. Frozen modules keep their own SDK state;
// obtaining this value never switches the host SDK's authentication dialect.
class LegacyModuleCredential final {
public:
    ~LegacyModuleCredential() {
        volatile char* bytes = record_.credential;
        for (size_t i = 0; i < sizeof(record_.credential); ++i) bytes[i] = 0;
    }
    LegacyModuleCredential() = default;
    LegacyModuleCredential(const LegacyModuleCredential&) = delete;
    LegacyModuleCredential& operator=(const LegacyModuleCredential&) = delete;

    KModErr prepare(native_module::Export entry) {
        if (entry.abi != native_module::Abi::LegacyRootKey) return KModErr::OK;
        if (kernel_module::maplesu_request_auth_legacy(kernel_module::maplesu_request_auth_state())) {
            const char* credential = kernel_module::current_module_root_key();
            if (!native_module::valid_legacy_credential(credential)) return KModErr::ERR_MODULE_ROOT_KEY;
            std::memcpy(record_.credential, credential, sizeof(record_.credential));
            return KModErr::OK;
        }
        return kernel_module::maplesu_request_owner_legacy_module_credential(record_);
    }

    const char* value() const { return record_.credential; }

private:
    maplesu_legacy_module_credential_v3 record_{};
};

} // namespace maplesu::compat
