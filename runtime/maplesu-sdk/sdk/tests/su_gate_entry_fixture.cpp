#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cerrno>
#include "request_protocol.h"
using u32 = uint32_t;
using u64 = uint64_t;
#undef EOPNOTSUPP
#define EOPNOTSUPP 95
#define MSU_SU_RUNTIME_MAX_HOOKS MAPLESU_SU_RUNTIME_MAX_HOOKS
enum msu_runtime_service_kind { MSU_RUNTIME_SERVICE_UID_SU = 1 };
#define MSU_SU_EXEC 1
// EXACT_HOOK_TYPE
// EXACT_DESCRIPTOR_TYPE
struct msu_su_runtime_entry { msu_su_runtime_hook target; u32 prefix, original; };
static struct {
    msu_su_runtime_entry entries[MSU_SU_RUNTIME_MAX_HOOKS];
    maplesu_host_instance host;
    u32 count;
    u64 service;
} runtime;
struct selected_hook { const char *name; u64 offset; u32 words[6]; msu_su_runtime_hook target; };
// ACTUAL_SELECTED_HOOKS
static char last_log[1024];
static int registration_calls, registered_error, hooks_error;
static u64 copy_error_at;
#define pr_err(...) std::snprintf(last_log, sizeof(last_log), __VA_ARGS__)
static const char *msu_su_runtime_target_name(u32 index) {
    return index < sizeof(selected) / sizeof(selected[0]) ? selected[index].name : "unresolved";
}
static int msu_su_runtime_target_hooks(msu_su_runtime_hook *hooks, u32 *count) {
    *count = sizeof(selected) / sizeof(selected[0]);
    for (u32 i = 0; i < *count; ++i) hooks[i] = selected[i].target;
    return hooks_error;
}
static int copy_from_kernel_nofault(void *output, const void *input, size_t bytes) {
    const auto at = reinterpret_cast<uintptr_t>(input);
    if (at == copy_error_at) return -EFAULT;
    for (const auto& hook : selected) {
        if (at >= hook.offset && at + bytes <= hook.offset + sizeof(hook.words)) {
            std::memcpy(output, reinterpret_cast<const unsigned char*>(hook.words) + at - hook.offset, bytes);
            return 0;
        }
    }
    return -EFAULT;
}
static int msu_runtime_service_register(msu_runtime_service_descriptor *descriptor, u64 *service) {
    ++registration_calls;
    if (descriptor->entry_count != sizeof(selected) / sizeof(selected[0])) return -EINVAL;
    *service = 1;
    return registered_error;
}
// EXACT_GATE_PREDICATE
// EXACT_ENTRY_FAILURE
// EXACT_CREATE_ENTRIES

#define CHECK(expression) do { ++checks; if (!(expression)) { \
    std::fprintf(stderr, "line %d: %s; log=%s\n", __LINE__, #expression, last_log); return 1; } } while (0)
int main() {
    unsigned checks = 0;
    CHECK(create_entries() == 0 && registration_calls == 1);
    for (u32 i = 0; i < runtime.count; ++i) {
        CHECK(runtime.entries[i].target.entry >= selected[i].offset);
        CHECK(msu_su_gate_instruction(runtime.entries[i].original));
    }
    // A PC-relative branch still fails before publication; log the exact bytes.
    auto& hook = selected[0];
    const auto original = hook.words[1];
    hook.words[1] = 0x14000001;
    registration_calls = 0;
    CHECK(create_entries() == -EOPNOTSUPP && registration_calls == 0);
    CHECK(std::strstr(last_log, "index=0") && std::strstr(last_log, hook.name));
    CHECK(std::strstr(last_log, "prefix=0xd503233f") && std::strstr(last_log, "opcode=0x14000001"));
    CHECK(std::strstr(last_log, "errno=-95"));
    hook.words[1] = original;
    copy_error_at = hook.offset + 4;
    CHECK(create_entries() == -EFAULT && registration_calls == 0);
    CHECK(std::strstr(last_log, "opcode=0x00000000"));
    copy_error_at = 0;
    const auto argument = hook.target.argument_register;
    hook.target.argument_register = 9;
    CHECK(create_entries() == -EFAULT && registration_calls == 0);
    hook.target.argument_register = argument;
    hooks_error = -EIO;
    CHECK(create_entries() == -EIO && registration_calls == 0);
    CHECK(std::strstr(last_log, "symbol=unresolved") && std::strstr(last_log, "errno=-5"));
    hooks_error = 0;
    CHECK(create_entries() == 0 && registration_calls == 1);
    std::printf("checks=%u actualHooks=%u passed=1\n", checks, runtime.count);
    return 0;
}
