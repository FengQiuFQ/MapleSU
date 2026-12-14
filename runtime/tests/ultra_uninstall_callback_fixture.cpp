#include "maplesu_sdk/module_callback.h"
#include <csignal>
#include <string>
#include <unistd.h>

extern "C" uid_t __wrap_getuid() { return 0; }
extern "C" const char* __get_current_module_root_key_hd04aBTnbSZlTRP7S4mQpIeVvr2ssGjW() { return ""; }
extern "C" const char* __get_current_module_id32_1b0494ae8a788541db46b82cc1f0577c() { return ""; }

namespace maplesu::sdk::features::callback {
KModErr invoke_module_on_uninstall(const std::string& id) {
    if (id == "stall") for (;;) pause();
    if (id == "crash") raise(SIGKILL);
    if (id == "error") return KModErr::ERR_MODULE_PARAM;
    if (id == "descendant") {
        if (fork() == 0) for (;;) pause();
        for (;;) pause();
    }
    return KModErr::OK;
}
}
