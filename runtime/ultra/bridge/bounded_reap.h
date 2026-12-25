#pragma once

// Bounded child reaping shared by the WebUI lifecycle and module-control
// workers, following the module-environment capture pattern: receiving is
// bounded by an absolute deadline, reaping is bounded by a grace period, and
// a child that outlives both is handed to a detached reaper instead of
// blocking the calling thread forever. Live calls and deferred children
// share one slot budget, so a wedged child keeps its reservation until it is
// actually reaped and repeated calls cannot fork unbounded hung children.
//
// Header-only on purpose: module_control.cpp is compiled into the pinned SDK
// archive by scripts/build-ultra-module-control.py, outside the bridge
// CMake target, so a shared .cpp would need build and provenance changes in
// both places. Inline variables still give every translation unit linked
// into the same binary one shared budget. The capture worker keeps its own
// copy of this mechanism; unifying it too would churn already-verified code
// and its include-stripping host fixture for no functional gain.

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <csignal>
#include <ctime>
#include <poll.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace maplesu::child_reap {

constexpr int kReapGraceMs = 2000;
constexpr unsigned kChildLimit = 4;

inline int64_t now_ms() {
    timespec now{};
    return clock_gettime(CLOCK_MONOTONIC, &now) == 0
        ? static_cast<int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000 : 0;
}

// Read exactly size bytes before an absolute deadline. EINTR retries with
// the remaining budget, never a fresh timeout, so repeated signals cannot
// stretch the wait past the deadline.
inline bool read_full(int fd, void* bytes, size_t size, int64_t deadline_ms) {
    char* cursor = static_cast<char*>(bytes);
    while (size != 0) {
        const int64_t remaining = deadline_ms - now_ms();
        if (remaining <= 0) { errno = ETIMEDOUT; return false; }
        pollfd ready{fd, POLLIN, 0};
        const int polled = poll(&ready, 1, static_cast<int>(remaining));
        if (polled < 0 && errno == EINTR) continue;
        if (polled == 0) { errno = ETIMEDOUT; return false; }
        if (polled < 0) return false;
        const ssize_t count = read(fd, cursor, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { if (!count) errno = EPIPE; return false; }
        cursor += count;
        size -= static_cast<size_t>(count);
    }
    return true;
}

// 1 = reaped, 0 = still running at the deadline, negative = -errno of the
// wait error (ECHILD: no longer ours to wait for, so the pid must never be
// signalled again -- it may already have been reused).
inline int reap_bounded(pid_t child, int& status, int timeout_ms) {
    const int64_t deadline = now_ms() + timeout_ms;
    for (;;) {
        const pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) return 1;
        if (waited < 0 && errno != EINTR) return errno ? -errno : -EIO;
        if (now_ms() >= deadline) return 0;
        poll(nullptr, 0, 10);
    }
}

namespace detail {
inline std::atomic<unsigned> live_children{0};
inline pthread_mutex_t deferred_lock = PTHREAD_MUTEX_INITIALIZER;
inline pid_t deferred_children[kChildLimit]{};

inline void retain_deferred(pid_t child) {
    pthread_mutex_lock(&deferred_lock);
    for (auto& pending : deferred_children) {
        if (!pending) { pending = child; break; }
    }
    pthread_mutex_unlock(&deferred_lock);
}

inline void collect_deferred() {
    pthread_mutex_lock(&deferred_lock);
    for (auto& pending : deferred_children) {
        if (!pending) continue;
        int status = 0;
        const pid_t waited = waitpid(pending, &status, WNOHANG);
        if (waited == pending || (waited < 0 && errno == ECHILD)) {
            pending = 0;
            live_children.fetch_sub(1);
        }
    }
    pthread_mutex_unlock(&deferred_lock);
}

inline void* reaper_main(void* arg) {
    const pid_t child = static_cast<pid_t>(reinterpret_cast<intptr_t>(arg));
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited == child || (waited < 0 && errno == ECHILD)) live_children.fetch_sub(1);
    else retain_deferred(child);
    return nullptr;
}

inline void hand_to_reaper(pid_t child) {
    pthread_t thread;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) { retain_deferred(child); return; }
    const int detached = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    const int created = detached ? detached : pthread_create(&thread, &attr, reaper_main,
        reinterpret_cast<void*>(static_cast<intptr_t>(child)));
    pthread_attr_destroy(&attr);
    if (created) retain_deferred(child);
}
} // namespace detail

// One slot per live worker, acquired before fork. A deferred child keeps
// the slot until reaped, even after its caller's timeout has returned.
struct Reservation {
    bool owned = false;
    Reservation() = default;
    Reservation(const Reservation&) = delete;
    Reservation& operator=(const Reservation&) = delete;
    bool acquire() {
        detail::collect_deferred();
        unsigned live = detail::live_children.load();
        while (live < kChildLimit) {
            if (detail::live_children.compare_exchange_weak(live, live + 1)) {
                owned = true;
                return true;
            }
        }
        return false;
    }
    void defer(pid_t child) { owned = false; detail::hand_to_reaper(child); }
    ~Reservation() { if (owned) detail::live_children.fetch_sub(1); }
};

// Reap child within the grace period, killing it first when the caller has
// already given up on its reply (kill_first) or when it outlives the grace
// period after replying. Only this unreaped child is signalled; never a
// stored pid. Returns 1 when reaped (status valid), 0 when the child is
// still running after SIGKILL plus grace, and a negative -errno for wait
// or kill failures. Every non-reaped outcome except ECHILD defers the
// child to the reaper and consumes the reservation; ECHILD proves cleanup
// ownership has already ended, so the reservation is simply released.
inline int reap_or_defer(Reservation& reservation, pid_t child, int& status,
                         bool kill_first) {
    const auto kill_child = [child]() -> int {
        // ESRCH means the child already exited and is awaiting reap; the
        // bounded wait below resolves it. Any other failure means SIGKILL
        // will not land, so waiting out the grace period cannot help.
        if (kill(child, SIGKILL) == 0 || errno == ESRCH) return 0;
        return errno ? -errno : -EIO;
    };
    int result;
    if (kill_first) {
        result = kill_child();
        if (result == 0) result = reap_bounded(child, status, kReapGraceMs);
    } else {
        result = reap_bounded(child, status, kReapGraceMs);
        if (result == 0) {
            result = kill_child();
            if (result == 0) result = reap_bounded(child, status, kReapGraceMs);
        }
    }
    if (result == 0 || (result < 0 && result != -ECHILD)) reservation.defer(child);
    return result;
}

} // namespace maplesu::child_reap
