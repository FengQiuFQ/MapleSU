#pragma once
#include <atomic>
#include <cstdint>
#include <sys/types.h>
#include <unistd.h>

#pragma GCC visibility push(hidden)
namespace maplesu::root_progress {
// Only the dedicated command child binds this same-image shared word.
// Its descendants inherit the pointer but never publish as that worker.
struct Binding { std::atomic<uint64_t>* target = nullptr; pid_t worker = 0; };
inline Binding binding;
static_assert(std::atomic<uint64_t>::is_always_lock_free);
inline void bind(std::atomic<uint64_t>* target) noexcept {
    binding = {target, target ? getpid() : 0};
}
inline void publish(uint32_t phase) noexcept {
    if (binding.target && binding.worker == getpid())
        binding.target->store((uint64_t(uint32_t(binding.worker)) << 32) | phase,
                              std::memory_order_release);
}
inline uint32_t observe(const std::atomic<uint64_t>& value, pid_t worker) noexcept {
    const uint64_t packed = value.load(std::memory_order_acquire);
    return worker > 0 && uint32_t(packed >> 32) == uint32_t(worker) ? uint32_t(packed) : 0;
}
} // namespace maplesu::root_progress
#pragma GCC visibility pop
