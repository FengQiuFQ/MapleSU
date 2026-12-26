#pragma once
#include <cerrno>
#include <cstring>
#include <string>
#include <vector>

namespace maplesu::module_task {
// Private same-image handoff. Only the signed Manager's module API supplies facts.
// The standalone Root owner accepts the same snapshot from its Root-only task peer.
inline constexpr const char* fact_names[] = {"KSU", "KSU_VER", "KSU_VER_CODE", "KSU_KERNEL_VER_CODE",
    "KSU_UAPI_VER", "KSU_RUNTIME_MODE", "MAPLESU_RUNTIME_MODE", "MAPLESU_KSU_COMPAT", "KSU_LATE_LOAD", "KSU_FACT_SOURCE"};
inline bool retired(const char* value) {
    return !std::strncmp(value, "KSU=", 4) || !std::strncmp(value, "KSU_", 4) ||
        !std::strncmp(value, "MAPLESU_RUNTIME_MODE=", 21) || !std::strncmp(value, "MAPLESU_KSU_COMPAT=", 19);
}
class Environment final {
public:
    int build(char* const inherited[], const std::vector<std::string>& facts) {
        values_.clear(); pointers_.clear();
        if (facts.empty() || facts.size() > 16) return -EINVAL;
        for (const auto& fact : facts) {
            const auto equals = fact.find('=');
            if (equals == 0 || equals == std::string::npos || fact.size() > 256 ||
                fact.find_first_of("\r\n\0", 0, 3) != std::string::npos)
                return -EINVAL;
        }
        if (inherited) for (size_t i = 0; inherited[i]; ++i)
            if (!retired(inherited[i])) values_.emplace_back(inherited[i]);
        values_.insert(values_.end(), facts.begin(), facts.end());
        return 0;
    }
    char* const* data() {
        pointers_.clear();
        for (auto& value : values_) pointers_.push_back(value.data());
        pointers_.push_back(nullptr);
        return pointers_.data();
    }
private:
    std::vector<std::string> values_;
    std::vector<char*> pointers_;
};
} // namespace maplesu::module_task
