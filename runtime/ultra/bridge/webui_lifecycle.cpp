#include "webui_lifecycle.h"
#include "bounded_reap.h"
#include "../../maplesu-sdk/sdk/include/maplesu_request_private.h"
#include "maplesu_sdk/features/maplesu_module_webui_loader.h"
#include "../../maplesu-sdk/sdk/src/maplesu_core/module_webui_host.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace maplesu {
namespace {
KModErr start_detached_module_webui(const char* id, int& port,
                                  std::string* module_directory) {
    // The SDK loader watches its creator and repeatedly runs device adaptation
    // until that creator exits. A short-lived creator hands server lifetime to
    // the module's KeepRunning callback instead. Deployment facts travel through the private pipe.
    struct Receipt {
        KModErr error;
        int port;
        char module_directory[128];
    } receipt{KModErr::ERR_READ_CHILD_ERRCODE, 0, {}};
    const auto admission = kernel_module::maplesu_request_worker_admission();
    if (is_failed(admission)) return admission;
    // Live and deferred workers share the bounded-reap slot budget; a wedged
    // creator keeps its slot until reaped instead of accumulating children.
    child_reap::Reservation reservation;
    if (!reservation.acquire()) return static_cast<KModErr>(-EBUSY);
    int fds[2];
    if (pipe2(fds, O_CLOEXEC) != 0) return receipt.error;
    const pid_t worker = fork();
    if (worker == 0) {
        close(fds[0]);
        try {
            if (module_directory) {
                std::string directory;
                receipt.error = maplesu::sdk::features::web_ui::start_module_web_ui_server_for_manager(
                    id, receipt.port, directory);
                if (is_ok(receipt.error)) {
                    if (directory.empty() || directory.size() >= sizeof(receipt.module_directory)) {
                        receipt.error = KModErr::ERR_READ_CHILD_DATA;
                    } else {
                        std::memcpy(receipt.module_directory, directory.c_str(), directory.size() + 1);
                    }
                }
            } else {
                receipt.error = maplesu::sdk::features::web_ui::start_module_web_ui_server_async(id, receipt.port);
            }
        } catch (...) {}
        ssize_t count;
        do { count = write(fds[1], &receipt, sizeof(receipt)); } while (count < 0 && errno == EINTR);
        _exit(count == sizeof(receipt) ? 0 : 1);
    }
    close(fds[1]);
    if (worker < 0) { close(fds[0]); return receipt.error; }
    // Absolute deadline: EINTR retries spend the remaining budget instead of
    // restarting a fresh 10s poll each time.
    const bool received = child_reap::read_full(fds[0], &receipt, sizeof(receipt),
                                                child_reap::now_ms() + 10000);
    close(fds[0]);
    // Bounded reap: a creator that wedges before or after its receipt is
    // killed, given the grace period, then deferred to the reaper. The
    // receipt, not the creator's exit status, is authoritative here.
    int status = 0;
    const int reaped = child_reap::reap_or_defer(reservation, worker, status, !received);
    (void)status;
    if (!received) return KModErr::ERR_READ_CHILD_ERRCODE;
    if (reaped < 0) return static_cast<KModErr>(reaped);
    if (reaped == 0) return static_cast<KModErr>(-ETIMEDOUT);
    if (is_failed(receipt.error)) return receipt.error;
    if (module_directory) {
        // The server may already be running at this point; a directory that
        // fails validation cannot be un-started from here, only reported.
        const auto length = strnlen(receipt.module_directory, sizeof(receipt.module_directory));
        if (length == 0 || length >= sizeof(receipt.module_directory)) return KModErr::ERR_READ_CHILD_DATA;
        module_directory->assign(receipt.module_directory, length);
    }
    port = receipt.port;
    return receipt.error;
}
}

KModErr start_detached_module_webui(const char* id, int& port) {
    return start_detached_module_webui(id, port, nullptr);
}

KModErr start_detached_module_webui(const char* id, int& port,
                                 std::string& module_directory) {
    return start_detached_module_webui(id, port, &module_directory);
}
}
