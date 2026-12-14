#include "maplesu_storage_worker_private.h"
#include "fixture_config.h"
#include <cassert>
#include <cstdio>
#include <string>

extern KModErr bounded_callback(const std::string&)
    asm("__wrap_maplesu_module_uninstall_callback");
extern KModErr original_callback(const std::string&)
    asm("maplesu_module_uninstall_callback");
extern "C" const char* __get_current_module_root_key_hd04aBTnbSZlTRP7S4mQpIeVvr2ssGjW() { return ""; }
extern "C" const char* __get_current_module_id32_1b0494ae8a788541db46b82cc1f0577c() { return ""; }

namespace {
KModErr callback_context(const std::string& id) {
    maplesu::storage::StorageContext context;
    const auto result = maplesu::storage::current_context(context);
    if (is_failed(result)) return result;
    return context.module_id == id ? KModErr::OK : KModErr::ERR_MODULE_PARAM;
}
}

KModErr original_callback(const std::string& id) {
    // The production SDK callback first resolves its log/module paths through
    // this same process-bound storage context. Kernel authentication is the
    // existing module_state fixture; the watchdog and storage scope are real.
    const auto context = callback_context(id);
    if (is_failed(context)) return context;
    return fixture::install_result;
}

int main() {
    maplesu::storage::WorkerScope parent("fixture");
    assert(parent.root() == KModErr::OK);
    assert(callback_context("fixture") == KModErr::OK);
    const auto result = bounded_callback("fixture");
    std::printf("watchdog child storage result=%d expected=0\n", static_cast<int>(result));
    if (result != KModErr::OK) return 1;
    assert(callback_context("fixture") == KModErr::OK);

    fixture::install_result = KModErr::ERR_MODULE_DLOPEN;
    assert(bounded_callback("fixture") == KModErr::ERR_MODULE_DLOPEN);
    fixture::fail_close = true;
    assert(bounded_callback("fixture") == KModErr::ERR_MODULE_DLOPEN);
    fixture::install_result = KModErr::OK;
    assert(bounded_callback("fixture") == KModErr::ERR_MODULE_ROOT_KEY);
    fixture::fail_close = false;
    fixture::root_result = KModErr::ERR_MODULE_NO_ROOT;
    assert(bounded_callback("fixture") == KModErr::ERR_MODULE_NO_ROOT);
    fixture::root_result = KModErr::OK;
    assert(bounded_callback("fixture") == KModErr::OK);
    assert(callback_context("fixture") == KModErr::OK);
    std::puts("PASS 8 watchdog child storage, failure, cleanup and parent-lifetime cases");
}
