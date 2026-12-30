#pragma once

#include <cstdint>
#include <limits>

#include "aarch64_asm_helper.h"
#include "module_base_kernel_func_executor.h"
#include "module_base_kernel_mem.h"
#include "module_base_kernel_request.h"
#include "module_base_kernel_symbol_kaddr.h"
#include "../../../runtime/ultra/authorization/kernel_read_metadata.h"

namespace kernel_module {

// Allocates kernel memory that must outlive the current Owner/Helper management
// session for the remainder of the boot (e.g. replacement saved_boot_config buffer,
// idle-mem alias trampoline, hook-disable-flag table). Normal Owner MAPLESU_REQUEST_ALLOC
// is session staging and is vfree()'d on MAPLESU_REQUEST_SESSION_CLOSE.
inline KModErr alloc_boot_retained_kernel_mem(uint32_t size, uint64_t& out_kaddr) {
    out_kaddr = 0;
    if (size == 0) return KModErr::ERR_MODULE_PARAM;
    if (!maplesu_request_owner_mode()) {
        return request_kernel_alloc_mem(size, out_kaddr);
    }
    const uint64_t page_size = get_page_size();
    if (page_size == 0 || (page_size & (page_size - 1)) != 0 ||
        static_cast<uint64_t>(size) > std::numeric_limits<uint64_t>::max() - (page_size - 1)) {
        return KModErr::ERR_MODULE_PARAM;
    }
    const uint64_t aligned_size = (static_cast<uint64_t>(size) + (page_size - 1)) & ~(page_size - 1);
    uint64_t vmalloc_fn = 0;
    KModErr lookup_err = kallsyms_lookup_name("vmalloc_noprof", vmalloc_fn);
    if (lookup_err == KModErr::ERR_MODULE_SYMBOL_NOT_EXIST || vmalloc_fn == 0) {
        lookup_err = kallsyms_lookup_name("vmalloc", vmalloc_fn);
    }
    if (is_failed(lookup_err)) return lookup_err;
    vmalloc_fn = maplesu_kernel_read::untag_kernel_va(vmalloc_fn);
    if (!maplesu_kernel_read::is_kernel_va(vmalloc_fn) || (vmalloc_fn & 3u) != 0) {
        return KModErr::ERR_MODULE_NOT_KADDR;
    }
    auto asm_ctx = init_aarch64_asm();
    auto* a = asm_ctx.assembler();
    if (!a) return KModErr::ERR_MODULE_ASM;
    arm64_module_asm_func_start(a);
    aarch64_asm_mov_x(a, asmjit::a64::x0, aligned_size);
    aarch64_asm_mov_x(a, asmjit::a64::x16, vmalloc_fn);
    a->blr(asmjit::a64::x16);
    arm64_module_asm_func_end(a, asmjit::a64::x0);
    const auto code = aarch64_asm_to_bytes(a);
    if (asm_ctx.has_error() || code.empty()) return KModErr::ERR_MODULE_ASM;
    uint64_t allocated = 0;
    const KModErr exec_err = execute_kernel_asm_func(code, allocated);
    if (is_failed(exec_err)) return exec_err;
    if (!maplesu_kernel_read::is_kernel_va(allocated)) return KModErr::ERR_MODULE_ALLOC_MEM;
    out_kaddr = maplesu_kernel_read::untag_kernel_va(allocated);
    return KModErr::OK;
}

}  // namespace kernel_module
