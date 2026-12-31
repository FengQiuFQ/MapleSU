// SPDX-License-Identifier: GPL-3.0-only
#include <linux/compiler.h>
#include <linux/errno.h>
#include <linux/irqflags.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/preempt.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include "native_cfi.h"
#include "native_lookup.h"
#if MSU_INIT_BRIDGE_CFI_LEGACY && defined(MSU_LEGACY_RAW_OWNER)
#include "native_legacy_raw_owner.h"
#elif MSU_INIT_BRIDGE_CFI_LEGACY && defined(MODULE)
#include "native_legacy_cfi.h"
#endif

#ifndef CONFIG_ARM64
#error "Ultra init bridge native lookup requires ARM64"
#endif

#if MSU_INIT_BRIDGE_CFI_KCFI
/* ARM64 KCFI places the compiler's type word immediately before its entry.
 * Read the actual word without depending on newer cfi.h helper declarations;
 * indirect calls below retain the compiler's normal KCFI checks. */
static u32 msu_native_cfi_hash(const void *function)
{
    unsigned long entry = (unsigned long)function;
    u32 hash;

    if (entry < sizeof(hash) || (entry & 3) ||
        copy_from_kernel_nofault(&hash, (const void *)(entry - sizeof(hash)), sizeof(hash)))
        return 0;
    return hash;
}
#endif

static typeof(&kallsyms_lookup_name) native_lookup;
_Static_assert(__builtin_types_compatible_p(typeof(&msu_init_bridge_lookup),
    typeof(&kallsyms_lookup_name)), "target kallsyms lookup prototype");

#if !MSU_INIT_BRIDGE_CFI_LEGACY || (defined(MODULE) && defined(MSU_INIT_BRIDGE_RUNTIME_FACTS) && MSU_INIT_BRIDGE_RUNTIME_FACTS)
#define MSU_HAS_KALLSYMS_SUFFIX_FALLBACK 1
#else
#define MSU_HAS_KALLSYMS_SUFFIX_FALLBACK 0
#endif

#if MSU_HAS_KALLSYMS_SUFFIX_FALLBACK
struct msu_kallsyms_suffix_ctx {
    const char *target;
    size_t target_len;
    unsigned long found;
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
static int msu_kallsyms_suffix_cb(void *data, const char *name, unsigned long addr)
#else
static int msu_kallsyms_suffix_cb(void *data, const char *name,
    struct module *mod, unsigned long addr)
#endif
{
    struct msu_kallsyms_suffix_ctx *ctx = data;
    char next;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
    if (mod)
        return 0;
#endif
    if (!name || !addr || strncmp(name, ctx->target, ctx->target_len) != 0)
        return 0;
    next = name[ctx->target_len];
    if (next == '$' || !strncmp(name + ctx->target_len, ".llvm.", 6)) {
        ctx->found = addr;
        return 1;
    }
    return 0;
}

#if MSU_INIT_BRIDGE_CFI_LEGACY
extern int msu_direct_target_kallsyms_on_each_symbol(
    int (*fn)(void *, const char *, struct module *, unsigned long), void *data);
#endif
static noinline int native_each_symbol_prototype(
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
    int (*fn)(void *, const char *, unsigned long),
#else
    int (*fn)(void *, const char *, struct module *, unsigned long),
#endif
    void *data)
{
#if MSU_INIT_BRIDGE_CFI_LEGACY
    return msu_direct_target_kallsyms_on_each_symbol(fn, data);
#else
    (void)fn;
    (void)data;
    return 0;
#endif
}
_Static_assert(__builtin_types_compatible_p(typeof(&native_each_symbol_prototype),
    typeof(&kallsyms_on_each_symbol)), "target kallsyms_on_each_symbol prototype");

#if !MSU_INIT_BRIDGE_CFI_LEGACY
static typeof(&kallsyms_on_each_symbol) native_each_symbol;
static int native_each_symbol_checked;
#endif
#endif

/* This real forwarding function also supplies the compiler's own CFI hash for
 * exactly the native lookup prototype. No separately computed type ID is used. */
noinline unsigned long msu_init_bridge_lookup(const char *name)
{
    typeof(native_lookup) lookup = READ_ONCE(native_lookup);
    unsigned long addr;

    if (!lookup || !name || !*name)
        return 0;
    addr = lookup(name);
#if MSU_HAS_KALLSYMS_SUFFIX_FALLBACK
    if (!addr && in_task() && !in_atomic() && !irqs_disabled()) {
#if MSU_INIT_BRIDGE_CFI_LEGACY
        typeof(&kallsyms_on_each_symbol) each = native_each_symbol_prototype;
#else
        typeof(native_each_symbol) each = READ_ONCE(native_each_symbol);
        if (!each && !READ_ONCE(native_each_symbol_checked)) {
            unsigned long each_addr = lookup("kallsyms_on_each_symbol");
#if MSU_INIT_BRIDGE_CFI_KCFI
            u32 expected = msu_native_cfi_hash((const void *)native_each_symbol_prototype);
            if (expected && each_addr && msu_native_cfi_hash((const void *)each_addr) == expected)
                each = (typeof(each))each_addr;
#else
            if (each_addr && !(each_addr & 3UL))
                each = (typeof(each))each_addr;
#endif
            if (each)
                WRITE_ONCE(native_each_symbol, each);
            WRITE_ONCE(native_each_symbol_checked, 1);
        }
#endif
        if (each) {
            struct msu_kallsyms_suffix_ctx ctx = {
                .target = name,
                .target_len = strlen(name),
                .found = 0,
            };
            each(msu_kallsyms_suffix_cb, &ctx);
            addr = ctx.found;
        }
    }
#endif
    return addr;
}

int msu_init_bridge_resolve_cfi(const char *name, const void *prototype,
    unsigned long *address)
{
#if !MSU_INIT_BRIDGE_CFI_LEGACY
    unsigned long found;
#if MSU_INIT_BRIDGE_CFI_KCFI
    unsigned int expected;
#endif
#endif

    if (!name || !prototype || !address) return -EINVAL;
#if MSU_INIT_BRIDGE_CFI_LEGACY
#if defined(MSU_LEGACY_RAW_OWNER)
    if (!msu_legacy_raw_text(prototype, sizeof(u32))) return -ESTALE;
    return msu_legacy_raw_resolve_entry(READ_ONCE(native_lookup), name, address);
#elif defined(MODULE)
    /* Canonical identity is established here. Each actual typed import call
     * retains compiler-generated legacy CFI; a void* prototype is no type ID. */
    if (!msu_legacy_module_text(prototype, sizeof(u32))) return -ESTALE;
    return msu_legacy_resolve_entry(READ_ONCE(native_lookup), name, address);
#else
    return -EOPNOTSUPP;
#endif
#else
    if (!READ_ONCE(native_lookup)) return -EAGAIN;
    found = msu_init_bridge_lookup(name);
#if MSU_INIT_BRIDGE_CFI_KCFI
    expected = msu_native_cfi_hash((void *)prototype);
    if (!expected || !found || msu_native_cfi_hash((void *)found) != expected)
        return -EOPNOTSUPP;
#else
    if (!found || (found & 3)) return -EOPNOTSUPP;
#endif
    *address = found;
    return 0;
#endif
}

#if !MSU_INIT_BRIDGE_CFI_LEGACY || !defined(MSU_LEGACY_RAW_OWNER)
#if MSU_INIT_BRIDGE_CFI_LEGACY && defined(MODULE) && defined(MSU_INIT_BRIDGE_RUNTIME_FACTS) && MSU_INIT_BRIDGE_RUNTIME_FACTS
extern int msu_direct_target_kallsyms_lookup_size_offset(unsigned long address,
    unsigned long *bytes, unsigned long *offset);
#endif
static noinline int native_size_prototype(unsigned long address,
    unsigned long *bytes, unsigned long *offset)
{
#if MSU_INIT_BRIDGE_CFI_LEGACY && defined(MODULE) && defined(MSU_INIT_BRIDGE_RUNTIME_FACTS) && MSU_INIT_BRIDGE_RUNTIME_FACTS
    return msu_direct_target_kallsyms_lookup_size_offset(address, bytes, offset);
#else
    (void)address; (void)bytes; (void)offset;
    return 0;
#endif
}
_Static_assert(__builtin_types_compatible_p(typeof(&native_size_prototype),
    typeof(&kallsyms_lookup_size_offset)), "target symbol size prototype");
#endif

int msu_init_bridge_lookup_size(const char *name, unsigned long *address,
    unsigned long *bytes)
{
    unsigned long entry, size = 0, offset = 0;
#if !MSU_INIT_BRIDGE_CFI_LEGACY || !defined(MSU_LEGACY_RAW_OWNER)
    typeof(&kallsyms_lookup_size_offset) size_of;
    unsigned long function;
    int error;
#endif

    if (!name || !*name || !address || !bytes) return -EINVAL;
    entry = msu_init_bridge_lookup(name);
    if (!entry) return -ENOENT;
#if MSU_INIT_BRIDGE_CFI_LEGACY && defined(MSU_LEGACY_RAW_OWNER)
    if (!msu_legacy_raw_lookup_size_offset(entry, &size, &offset) ||
        offset || !size || size > ~0UL - entry) return -EOPNOTSUPP;
#else
#if MSU_INIT_BRIDGE_CFI_LEGACY && defined(MODULE) && defined(MSU_INIT_BRIDGE_RUNTIME_FACTS) && MSU_INIT_BRIDGE_RUNTIME_FACTS
    /* No canonical jumptable is emitted for this helper on some 5.15 builds. */
    function = (unsigned long)native_size_prototype;
    error = 0;
#else
    error = msu_init_bridge_resolve_cfi("kallsyms_lookup_size_offset",
        (void *)native_size_prototype, &function);
#endif
    if (error) return error;
    size_of = (typeof(size_of))function;
    if (!size_of(entry, &size, &offset) || offset || !size || size > ~0UL - entry)
        return -EOPNOTSUPP;
#endif
    *address = entry; *bytes = size;
    return 0;
}

#if MSU_INIT_BRIDGE_CFI_NONE
static unsigned long native_symbol_entry(unsigned long address)
{
    char symbol[KSYM_SYMBOL_LEN], trailing;
    unsigned long offset, size, cur;
    unsigned int instruction;

    /* Use the normal exported formatter before the first private call. Its
     * real symbol offset distinguishes entry from a kprobe that skipped BTI
     * landing pads and dynamic-ftrace NOP slots. */
    if (sprint_symbol(symbol, address) <= 0 ||
        sscanf(symbol, "kallsyms_lookup_name+%lx/%lx%c", &offset, &size, &trailing) != 2 ||
        size <= offset || (offset & 3UL) || offset > 16UL || address < offset)
        return 0;
    for (cur = address - offset; cur < address; cur += 4UL) {
        if (copy_from_kernel_nofault(&instruction, (void *)cur, sizeof(instruction)) ||
            (instruction != 0xd503201fU && (instruction & 0xffffff3fU) != 0xd503241fU))
            return 0;
    }
    return address - offset;
}
#endif

int msu_init_bridge_lookup_init(void)
{
#if MSU_INIT_BRIDGE_CFI_LEGACY
#if defined(MSU_LEGACY_RAW_OWNER) || defined(MODULE)
    typeof(native_lookup) lookup;
    int error;

    if (READ_ONCE(native_lookup)) return -EALREADY;
#if defined(MSU_LEGACY_RAW_OWNER)
    error = msu_legacy_raw_bootstrap_lookup(&lookup);
#else
    error = msu_legacy_bootstrap_lookup(&lookup);
#endif
    if (error) return error;
    WRITE_ONCE(native_lookup, lookup);
    return 0;
#else
    /* Raw copied payloads retain their real missing-owner failure. */
    return -EOPNOTSUPP;
#endif
#else
    struct {
        struct kprobe kp;
        unsigned long oem_pad[16];
    } probe_holder = { .kp = { .symbol_name = "kallsyms_lookup_name" } };
#define probe (probe_holder.kp)
    unsigned long address, entry = 0;
    typeof(native_lookup) lookup;
#if MSU_INIT_BRIDGE_CFI_KCFI
    unsigned int expected, instruction;
#endif
    int error;

    if (!in_task() || in_atomic() || irqs_disabled()) return -EWOULDBLOCK;
    if (READ_ONCE(native_lookup)) return -EALREADY;
#if MSU_INIT_BRIDGE_CFI_KCFI
    expected = msu_native_cfi_hash((void *)msu_init_bridge_lookup);
    if (!expected) return -EOPNOTSUPP;
#endif
    error = register_kprobe(&probe);
    if (error) return error;
    address = (unsigned long)probe.addr;
    unregister_kprobe(&probe);
#undef probe
    if (!address || (address & 3)) return -EOPNOTSUPP;
#if MSU_INIT_BRIDGE_CFI_KCFI
    /* Reads follow unregister, after the native instruction is restored.
     * ARM64 arch_adjust_kprobe_addr skips BTI and up to 3 ftrace NOP slots. */
    {
        unsigned long back;
        for (back = 0; back <= 16UL && address >= back; back += 4UL) {
            unsigned long cand = address - back;
            if (back > 0) {
                if (copy_from_kernel_nofault(&instruction, (void *)cand, sizeof(instruction)) ||
                    (instruction != 0xd503201fU && (instruction & 0xffffff3fU) != 0xd503241fU))
                    break;
            }
            if (msu_native_cfi_hash((void *)cand) == expected) {
                if (entry) return -EOPNOTSUPP;
                entry = cand;
            }
        }
    }
#else
    entry = native_symbol_entry(address);
#endif
    if (!entry) return -EOPNOTSUPP;
    lookup = (typeof(native_lookup))entry;
    /* KCFI retains the real compiler check; no-CFI retains the target ABI. */
    if (lookup("kallsyms_lookup_name") != entry) return -EOPNOTSUPP;
    WRITE_ONCE(native_lookup, lookup);
    return 0;
#endif
}
