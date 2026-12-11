#pragma once
#include "maplesu_deadline_private.h"
#include <cerrno>
#include <cstdint>

// Native vendor receipts and their durable storage are explicit boundaries.
// The production bootstrap, WorkerScope and helper policy flow execute intact.
namespace maplesu::install::state {
struct ErrnoGuard {
    int saved = errno;
    ~ErrnoGuard() { errno = saved; }
};
enum class Phase : uint32_t { None, Gateway = 12 };
struct Result { int64_t code = 0; Phase phase = Phase::None; bool applied = false; };
class VendorAttempt final {
public:
    Result begin(const char*) { return {}; }
    bool begin_pending() const { return false; }
    Result resume_begin() { return {}; }
    Result before(unsigned) { return {}; }
    Result complete(unsigned, int64_t) { return {}; }
};
}
