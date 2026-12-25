#pragma once

#include "maplesu_operation_wait_private.h"
#include <atomic>
#include <new>
#include <pthread.h>

namespace maplesu::process { struct CleanupTask; }
extern "C" __attribute__((weak, visibility("hidden"))) bool
maplesu_request_schedule_process_cleanup(maplesu::process::CleanupTask*) noexcept;

#pragma GCC visibility push(hidden)
namespace maplesu::process {

struct CleanupSnapshot {
    pid_t child = 0;
    bool pending = false, scheduled = false, reaped = false, status_valid = false;
    int status = 0, cancel_error = 0, wait_error = 0, schedule_error = 0;
};

// A successful scheduling hook takes the queue reference. It must poll until
// true, then release exactly once. Merely accepting the task is not completion.
struct CleanupTask {
    std::atomic<CleanupTask*> next{nullptr};
    bool (*poll)(CleanupTask*) noexcept = nullptr;
    void (*release)(CleanupTask*) noexcept = nullptr;
    std::atomic<int> error{0}, schedule_error{0};
    std::atomic<bool> scheduled{false};
};
using CancelFn = void (*)(void*, pid_t, int&) noexcept;
using DisposeFn = void (*)(void*) noexcept;

namespace cleanup_detail {
inline void first_error(std::atomic<int>& target, int error) noexcept {
    int empty = 0;
    if (error) target.compare_exchange_strong(empty, error);
}

struct Record final : CleanupTask {
    std::atomic<unsigned> references{1};
    const pid_t creator = getpid();
    pid_t child = 0;
    CancelFn cancel = nullptr;
    DisposeFn dispose = nullptr;
    void* context = nullptr;
    std::atomic<bool> pending{false}, reaped{false}, status_valid{false}, deferred{false};
    std::atomic<int> status{0}, cancel_error{0}, wait_error{0};
};
inline void retain(Record* record) noexcept { record->references.fetch_add(1); }
inline void release(Record* record) noexcept {
    if (record && record->creator == getpid() && record->references.fetch_sub(1) == 1) {
        if (record->dispose) record->dispose(record->context);
        delete record;
    }
}
inline CleanupSnapshot snapshot(const Record* record) noexcept {
    if (!record || record->creator != getpid()) return {};
    CleanupSnapshot result;
    result.child = record->child;
    result.pending = record->pending.load();
    result.scheduled = record->scheduled.load();
    result.reaped = record->reaped.load();
    result.status_valid = record->status_valid.load();
    if (result.status_valid) result.status = record->status.load();
    result.cancel_error = record->cancel_error.load();
    result.wait_error = record->wait_error.load();
    result.schedule_error = record->schedule_error.load();
    return result;
}
struct Observation {
    pid_t process = 0;
    Record* record = nullptr;
    CleanupSnapshot value{};
    ~Observation() { release(record); }
};
inline thread_local Observation observation;
inline void observe(Record* record, CleanupSnapshot value = {}) noexcept {
    auto& previous = observation;
    if (record) retain(record);
    release(previous.record);
    previous.process = getpid();
    previous.record = record;
    previous.value = value;
}

inline void cancel(Record* record, pid_t child) noexcept {
    int error = 0;
    if (record->cancel) record->cancel(record->context, child, error);
    else if (child > 0 && kill(child, SIGKILL) < 0) error = errno;
    first_error(record->cancel_error, error);
    first_error(record->error, error);
}
inline void complete(Record* record, bool reaped, int status, int error = 0) noexcept {
    if (error) {
        first_error(record->wait_error, error);
        first_error(record->error, error);
    }
    // A custom supervisor may publish its cleanup error immediately before
    // exiting. child == 0 is observation only: the callback must send no signal.
    if (record->cancel) cancel(record, 0);
    if (reaped) {
        record->status.store(status);
        record->status_valid.store(true);
        record->reaped.store(true);
    }
    record->pending.store(false);
}
inline bool poll(CleanupTask* task) noexcept {
    auto* record = static_cast<Record*>(task);
    if (!record->pending.load()) return true;
    int status = 0;
    const pid_t waited = waitpid(record->child, &status, WNOHANG);
    if (waited == record->child) {
        complete(record, true, status);
        return true;
    }
    if (waited < 0) {
        const int error = errno;
        if (error == ECHILD) { complete(record, false, 0, error); return true; }
        if (error != EINTR) {
            first_error(record->wait_error, error);
            first_error(record->error, error);
        }
    } else if (record->cancel) {
        // Only this owner waits for the child. An unreaped child pins its PID;
        // custom cancellation may advance a supervisor after this live check.
        // The default SIGKILL is sent once, before the first queue handoff.
        cancel(record, record->child);
    }
    return false;
}
inline void release_task(CleanupTask* task) noexcept { release(static_cast<Record*>(task)); }

struct Fallback {
    const pid_t process = getpid();
    std::atomic<CleanupTask*> pending{nullptr};
    // 0 is idle, 1 is pthread_create in progress, 2 is a real worker.
    std::atomic<unsigned> worker{0};
};
inline std::atomic<Fallback*> fallback{nullptr};
inline Fallback* domain(bool create) noexcept {
    auto* current = fallback.load();
    const pid_t process = getpid();
    if (current && current->process == process) return current;
    if (!create) return nullptr;
    auto* fresh = new (std::nothrow) Fallback;
    if (!fresh) { errno = ENOMEM; return nullptr; }
    for (;;) {
        if (current && current->process == process) { delete fresh; return current; }
        if (fallback.compare_exchange_weak(current, fresh)) return fresh;
    }
    // The fork child's copied queue is never freed or joined. Its references
    // and vanished cleanup thread belong exclusively to the parent process.
}
inline void enqueue(Fallback* state, CleanupTask* task) noexcept {
    auto* head = state->pending.load();
    do { task->next.store(head); }
    while (!state->pending.compare_exchange_weak(head, task));
}
inline void* worker(void* argument) noexcept {
    auto* state = static_cast<Fallback*>(argument);
    state->worker.store(2);
    for (;;) {
        auto* batch = state->pending.exchange(nullptr);
        if (!batch) {
            state->worker.store(0);
            if (!state->pending.load()) return nullptr;
            unsigned idle = 0;
            if (!state->worker.compare_exchange_strong(idle, 2)) return nullptr;
            continue;
        }
        bool pending = false;
        while (batch) {
            auto* task = batch;
            batch = task->next.load();
            task->scheduled.store(true);
            if (task->poll(task)) task->release(task);
            else { enqueue(state, task); pending = true; }
        }
        if (pending) {
            const timespec delay{0, 1000000};
            (void)nanosleep(&delay, nullptr);
        }
    }
}
inline void start(Fallback* state, CleanupTask* reporting = nullptr) noexcept {
    if (!state || !state->pending.load()) return;
    unsigned idle = 0;
    if (!state->worker.compare_exchange_strong(idle, 1)) return;
    pthread_attr_t attributes;
    int error = pthread_attr_init(&attributes);
    bool created = false;
    if (!error) {
        error = pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
        if (!error) {
            pthread_t thread;
            error = pthread_create(&thread, &attributes, worker, state);
            created = !error;
        }
        const int destroyed = pthread_attr_destroy(&attributes);
        if (!error) error = destroyed;
    }
    if (error && reporting) {
        first_error(reporting->schedule_error, error);
        first_error(reporting->error, error);
    }
    if (!created) {
        unsigned starting = 1;
        state->worker.compare_exchange_strong(starting, 0);
    }
}
inline void defer(Record* record) noexcept {
    bool empty = false;
    if (!record->deferred.compare_exchange_strong(empty, true)) return;
    retain(record);
    const int saved = errno;
    errno = 0;
    if (maplesu_request_schedule_process_cleanup && maplesu_request_schedule_process_cleanup(record)) {
        errno = saved;
        return;
    }
    const int hook_error = errno;
    if (hook_error) {
        first_error(record->schedule_error, hook_error);
        first_error(record->error, hook_error);
    }
    // prepare() reserved this process domain before fork, so handoff allocates
    // nothing even if the scheduling thread or bridge hook could not start.
    auto* state = domain(false);
    enqueue(state, record);
    start(state, record);
    errno = saved;
}
} // namespace cleanup_detail

inline CleanupSnapshot current_cleanup_snapshot() noexcept {
    const auto& current = cleanup_detail::observation;
    if (current.process != getpid()) return {};
    return current.record ? cleanup_detail::snapshot(current.record) : current.value;
}

class ChildOwner final {
public:
    bool prepare(CancelFn cancel = nullptr, void* context = nullptr, DisposeFn dispose = nullptr) noexcept {
        if (prepared_) { errno = EBUSY; return false; }
        process_ = getpid();
        cleanup_detail::observe(nullptr); // Initialize this parent's TLS before fork.
        cleanup_detail::start(cleanup_detail::domain(false));
        if (maplesu_request_operation_deadline_nanos() || context || cancel || dispose) {
            if (!cleanup_detail::domain(true)) return false;
            record_ = new (std::nothrow) cleanup_detail::Record;
            if (!record_) { errno = ENOMEM; return false; }
            record_->cancel = cancel;
            record_->context = context;
            record_->dispose = dispose;
            record_->poll = cleanup_detail::poll;
            record_->release = cleanup_detail::release_task;
            cleanup_detail::observe(record_);
        }
        prepared_ = true;
        return true; // On success only, the record owns context and dispose.
    }
    void bind(pid_t child) noexcept {
        if (!prepared_ || process_ != getpid() || child <= 0 || local_.child > 0) return;
        local_.child = child;
        local_.pending = true;
        if (record_) { record_->child = child; record_->pending.store(true); }
    }
    pid_t wait(int* status) noexcept {
        if (!prepared_ || process_ != getpid() || local_.child <= 0) { errno = ECHILD; return -1; }
        if (!local_.pending) { errno = EALREADY; return -1; }
        if (record_ && (record_->deferred.load() || !record_->pending.load())) { errno = EALREADY; return -1; }
        int child_status = 0;
        const pid_t waited = maplesu::deadline::wait_child(local_.child, &child_status);
        const int error = waited < 0 ? errno : 0;
        local_.wait_error = error;
        if (record_) cleanup_detail::first_error(record_->wait_error, error);
        if (waited == local_.child) {
            if (record_) cleanup_detail::complete(record_, true, child_status);
            local_.status = child_status;
            local_.reaped = local_.status_valid = true;
            local_.pending = false;
            if (status) *status = child_status;
        } else if (error == ECHILD) {
            if (record_) cleanup_detail::complete(record_, false, 0, error);
            local_.pending = false;
        } else if (record_) {
            cleanup_detail::cancel(record_, record_->child);
            // Do not add any grace to the original absolute deadline. This one
            // nonblocking observation may retain a real status; zero is pending.
            const pid_t reaped = waitpid(record_->child, &child_status, WNOHANG);
            if (reaped == record_->child) {
                cleanup_detail::complete(record_, true, child_status);
                if (status) *status = child_status;
                errno = error;
                return reaped;
            }
            if (reaped < 0 && errno == ECHILD) cleanup_detail::complete(record_, false, 0, ECHILD);
            else {
                if (reaped < 0 && errno != EINTR) cleanup_detail::first_error(record_->error, errno);
                cleanup_detail::defer(record_);
            }
        }
        if (!record_) cleanup_detail::observe(nullptr, local_);
        errno = error;
        return waited;
    }
    CleanupSnapshot snapshot() const noexcept {
        if (process_ != getpid()) return {};
        return record_ ? cleanup_detail::snapshot(record_) : local_;
    }
    ~ChildOwner() {
        if (process_ != getpid()) return;
        const int saved = errno;
        if (record_) {
            if (record_->pending.load() && !record_->deferred.load()) {
                cleanup_detail::cancel(record_, record_->child);
                cleanup_detail::defer(record_);
            }
            cleanup_detail::release(record_);
        } else if (local_.pending) {
            // Deadline zero retains a synchronous lifecycle and needs no heap
            // reservation. An abandoned unbounded child still has this owner.
            if (kill(local_.child, SIGKILL) < 0) local_.cancel_error = errno;
            int status = 0;
            pid_t waited;
            do { waited = waitpid(local_.child, &status, 0); } while (waited < 0 && errno == EINTR);
            if (waited == local_.child) {
                local_.status = status;
                local_.reaped = local_.status_valid = true;
                local_.pending = false;
            } else local_.wait_error = errno;
            cleanup_detail::observe(nullptr, local_);
        }
        errno = saved;
    }
    ChildOwner() = default;
    ChildOwner(const ChildOwner&) = delete;
    ChildOwner& operator=(const ChildOwner&) = delete;
private:
    pid_t process_ = 0;
    bool prepared_ = false;
    cleanup_detail::Record* record_ = nullptr;
    CleanupSnapshot local_{};
};
} // namespace maplesu::process
#pragma GCC visibility pop
