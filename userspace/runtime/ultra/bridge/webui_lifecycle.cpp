#include "webui_lifecycle.h"
#include "bounded_reap.h"
#include "../../../sdk/sdk/include/maplesu_request_private.h"
#include "maplesu_sdk/features/maplesu_module_webui_loader.h"
#include "../../../sdk/sdk/src/maplesu_core/module_webui_host.h"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace maplesu {
namespace {
KModErr start_detached_module_webui(const char* id, int& port, std::string* module_directory) {
    struct Receipt {
        KModErr error;
        int port;
        char module_directory[128];
    } receipt{KModErr::ERR_READ_CHILD_ERRCODE, 0, {}};
    const auto admission = kernel_module::maplesu_request_worker_admission();
    if (is_failed(admission)) return admission;
    child_reap::Reservation reservation;
    if (!reservation.acquire()) return static_cast<KModErr>(-EBUSY);
    int fds[2];
    if (pipe2(fds, O_CLOEXEC) != 0) return receipt.error;
    const pid_t owner_pid = getpid();
    const pid_t worker = fork();
    if (worker == 0) {
        close(fds[0]);
        char owner_buf[32];
        if (std::snprintf(owner_buf, sizeof(owner_buf), "%d", static_cast<int>(owner_pid)) > 0) {
            setenv("MAPLESU_WEBUI_OWNER_PID", owner_buf, 1);
        }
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
    errno = 0;
    const bool received = child_reap::read_full(fds[0], &receipt, sizeof(receipt), child_reap::now_ms() + 10000);
    const int read_errno = errno;
    close(fds[0]);
    int status = 0;
    const int reaped = child_reap::reap_or_defer(reservation, worker, status, !received);
    (void)status;
    if (!received) {
        return read_errno == ETIMEDOUT ? static_cast<KModErr>(-ETIMEDOUT) : KModErr::ERR_READ_CHILD_ERRCODE;
    }
    if (reaped < 0 && reaped != -ECHILD) return static_cast<KModErr>(reaped);
    if (is_failed(receipt.error)) return receipt.error;
    if (module_directory) {
        const auto length = strnlen(receipt.module_directory, sizeof(receipt.module_directory));
        if (length == 0 || length >= sizeof(receipt.module_directory)) return KModErr::ERR_READ_CHILD_DATA;
        module_directory->assign(receipt.module_directory, length);
    }
    port = receipt.port;
    return receipt.error;
}
} // namespace

KModErr start_detached_module_webui(const char* id, int& port) {
    return start_detached_module_webui(id, port, nullptr);
}

KModErr start_detached_module_webui(const char* id, int& port, std::string& module_directory) {
    return start_detached_module_webui(id, port, &module_directory);
}
} // namespace maplesu
