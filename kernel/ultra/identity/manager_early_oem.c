// SPDX-License-Identifier: GPL-2.0-only
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/compiler.h>
#include <asm/ptrace.h>
#include <asm/set_memory.h>

#include "manager_early_oem.h"
#include "manager_management.h"
#include "manager_su_gate.h"
#include "manager_deployment_namespace.h"
#include "manager_dynamic_layout.h"

/* KModErr values are part of the existing SDK result ABI.  This provider does
 * not include the C++ module header, but preserves its numeric contract. */
#define OEM_OK 0
#define OEM_ERR_NOT_KADDR (-19987)
#define OEM_ERR_SYMBOL_PARAM (-20021)
#define OEM_ERR_SYMBOL_NOT_EXIST (-19978)
#define OEM_ERR_HOOK_INSN_NOT_SUPPORT (-19971)
#define OEM_ERR_DUPLICATE (-20020)
#define OEM_ERR_STORAGE_WRITE (-20037)

#define OEM_MAX_TARGETS 24U
#define OEM_MAX_BYTES 8U

/* The three qualified OPlus g_boot_state symbols below use the verified-boot
 * enum: GREEN=0, ORANGE=1.  is_unlocked() accepts ORANGE, not a zero flag. */
#define OEM_OPLUS_BOOT_STATE_ORANGE 1U

struct oem_entry {
    u64 address;
    u32 original;
    u32 prefix;
    u32 symbol;
    u64 gate;
    u64 gate_handle;
    u64 payload;
    u64 payload_handle;
    u64 publication;
    bool publish_attempted, published;
};

struct oem_byte_backup {
    u64 address;
    u8 original;
    u8 replacement;
    bool changed;
};

struct oem_operation_state {
    struct oem_entry entries[OEM_MAX_TARGETS];
    struct oem_byte_backup bytes[OEM_MAX_BYTES];
    u32 count, byte_count;
    u64 service;
    u32 inflight;
    bool active, quarantined;
};
static struct {
    maplesu_host_instance host;
    struct msu_deployment_namespace_record deployment;
    unsigned long (*lookup)(const char *);
    int (*resolve_cfi)(const char *, const void *, unsigned long *);
    struct oem_operation_state operations[3];
    unsigned char generation[16];
    bool bound, initialized, closed, pre_root_initialized, pre_root_done;
} oem;
static DEFINE_MUTEX(oem_lock);
/* Diagnostic sequence only: never exported as a request, service or handle. */
static u64 oem_attempt;

/* Fixed callback: all supported OEM bypass handlers return zero and skip the
 * original body.  It owns no borrowed pointer and runs without provider locks. */
static u64 oem_return_zero(struct msu_su_gate_frame *frame, const void *context)
{
    (void)context;
    if (!frame) return 0;
    frame->x[0] = 0;
    return 1;
}

static long oem_cfi_reference(const struct pt_regs *regs)
{
    return regs ? -EOPNOTSUPP : -EINVAL;
}

static bool pac_or_bti(u32 word)
{
    return word == 0xd503231fU || word == 0xd503233fU ||
        word == 0xd503235fU || word == 0xd503237fU ||
        (word & 0xffffff3fU) == 0xd503241fU;
}

static int oem_failure(u64 attempt, u32 operation, const char *kind,
    const char *stage, int entry, int symbol, int error, u32 prefix, u32 instruction)
{
    u32 prefix_kind = !prefix ? 0 : (prefix & 0xffffff3fU) == 0xd503241fU ? 2 : 1;
    pr_warn("MapleSU OEM failure: attempt=%llu operation=%u class=%s stage=%s entry=%d symbol=%d errno=%d prefix=%08x insn=%08x prefix_kind=%u\n",
        (unsigned long long)attempt, operation, kind, stage, entry, symbol,
        error, prefix, instruction, prefix_kind);
    return error;
}

/* Called with oem_lock held; only bounded scalar state is recorded. */
static void oem_result(u64 attempt, u32 operation, int error,
    const struct msu_early_fixed_result *result, const struct oem_operation_state *state)
{
    pr_warn("MapleSU OEM result: attempt=%llu operation=%u return=%d code=%lld native_errno=%d effects=%08x targets=%u state_bytes=%u active=%u inflight=%u initialized=%u closed=%u quarantined=%u service_retained=%u\n",
        (unsigned long long)attempt, operation, error, result ? (long long)result->code : 0LL,
        result ? result->native_errno : 0, result ? result->effects : 0,
        state ? state->count : 0, state ? state->byte_count : 0,
        state ? state->active : 0, state ? state->inflight : 0,
        oem.initialized, oem.closed, state ? state->quarantined : 0, state && state->service);
}

static void oem_lifecycle(u64 attempt, const char *stage, int error, u32 effects)
{
    pr_warn("MapleSU OEM lifecycle: attempt=%llu stage=%s error=%d effects=%08x\n",
        (unsigned long long)attempt, stage, error, effects);
}

static void result_runtime_effects(u32 native, u32 *effects)
{
    if (native & MAPLESU_EFFECT_PENDING) *effects |= MSU_EARLY_FIXED_EFFECT_PENDING;
    if (native & MAPLESU_EFFECT_RELEASED) *effects |= MSU_EARLY_FIXED_EFFECT_RELEASED;
    if (native & MAPLESU_EFFECT_QUARANTINED) *effects |= MSU_EARLY_FIXED_EFFECT_QUARANTINED;
}

static int result_error(struct msu_early_fixed_result *result, int native,
    s64 code, u32 effects)
{
    if (result) {
        memset(result, 0, sizeof(*result));
        result->native_errno = native < 0 ? -native : native;
        result->code = code;
        result->effects = effects;
    }
    return native;
}

static void result_ok(struct msu_early_fixed_result *result, u32 effects,
    u64 value)
{
    memset(result, 0, sizeof(*result));
    result->effects = effects;
    result->values[0] = value;
}

static int lookup_optional(const char *name, u64 *address)
{
    unsigned long value;
    if (!name || !address || !oem.lookup) return -EINVAL;
    value = oem.lookup(name);
    if (!value) {
        *address = 0;
        return 0;
    }
    *address = (u64)value;
    if ((*address & 3U) || *address > ~0ULL - 4)
        return -EFAULT;
    return 0;
}

static int qualify_native_bind(u64 attempt, unsigned long (*lookup)(const char *),
    int (*resolve_cfi)(const char *, const void *, unsigned long *))
{
    unsigned long anchor = 0;
    unsigned long cfi = 0;
    int error;
    /* Both calls are real resolver qualifications; no result is retained as a
     * target until the operation-specific symbol set is selected. */
    anchor = lookup("schedule_work");
    if (!anchor) anchor = lookup("wake_up_process");
    if (!anchor) return oem_failure(attempt, 0, "resolver", "bind-anchor", -1, -1, -ENOENT, 0, 0);
    error = resolve_cfi("__arm64_sys_setresuid", (const void *)oem_cfi_reference, &cfi);
    if (error || !cfi) {
        oem_failure(attempt, 0, "resolver", "bind-cfi", -1, -1, error ? error : -ENOENT, 0, 0);
        return -ENOENT;
    }
    return 0;
}

static int add_target(struct oem_operation_state *state, u64 address, u32 symbol)
{
    u32 i;
    if (!address) return 0;
    for (i = 0; i < state->count; ++i)
        if (state->entries[i].address == address) return 0;
    if (state->count == OEM_MAX_TARGETS) return -EOVERFLOW;
    state->entries[state->count].symbol = symbol;
    state->entries[state->count++].address = address;
    return 0;
}

static int write_state_byte(u64 address, u8 value)
{
    unsigned long untagged = (unsigned long)msu_untag_kernel_va(address);
    bool executable;
    preempt_disable();
    executable = core_kernel_text(untagged) ||
        __module_text_address(untagged) != NULL;
    preempt_enable();
    if (executable) return -EFAULT;
    /* Never call set_memory_rw/set_memory_ro on OEM module data pages:
     * Gunyah/pKVM Stage-2 RO pages trigger an uncatchable hypervisor fault,
     * and marking a shared 4KB module .data/.bss page RO crashes neighbor
     * variables when MTE tag checks fail copy_to_kernel_nofault. */
    return copy_to_kernel_nofault((void *)untagged, &value, sizeof(value)) ? -EFAULT : 0;
}

static int read_targets(struct oem_operation_state *state, u64 attempt, u32 operation)
{
    u32 i, kept = 0;
    for (i = 0; i < state->count; ++i) {
        u32 word;
        struct oem_entry entry = state->entries[i];
        if (copy_from_kernel_nofault(&word, (void *)(unsigned long)entry.address,
                sizeof(word))) {
            (void)oem_failure(attempt, operation, "read", "read-entry", i, entry.symbol, -EFAULT, 0, 0);
            continue;
        }
        entry.prefix = 0;
        if (pac_or_bti(word)) {
            entry.prefix = word;
            entry.address += 4;
            if (copy_from_kernel_nofault(&word,
                    (void *)(unsigned long)entry.address, sizeof(word))) {
                (void)oem_failure(attempt, operation, "read", "read-prefix", i, entry.symbol, -EFAULT, entry.prefix, 0);
                continue;
            }
        }
        if ((entry.address & 3U) || !msu_su_gate_instruction(word)) {
            (void)oem_failure(attempt, operation, "instruction", "instruction-skip",
                i, entry.symbol, -EOPNOTSUPP, entry.prefix, word);
            continue;
        }
        entry.original = word;
        if (kept != i) state->entries[kept] = entry;
        else state->entries[i] = entry;
        ++kept;
    }
    if (state->count && !kept)
        return oem_failure(attempt, operation, "instruction", "no-usable-targets", -1, -1, -EOPNOTSUPP, 0, 0);
    state->count = kept;
    return 0;
}

static int collect_symbols(struct oem_operation_state *state, u64 attempt, u32 operation)
{
    static const char *const mtk[] = {
        "handle_mkp_err_action",
    };
    static const char *const guard[] = {
        /* Patch only normal enforcement/reboot/report functions; never patch
         * atomic kprobe/kretprobe callbacks with spinlock-acquiring gates. */
        "oplus_root_check_succ_upload",
        "oplus_root_check_succ", "oplus_report_execveat_new",
        "report_security_event", "oplus_secure_harden_kevent",
        "oplus_check_execveat_perm", "oplus_exec_block", "oplus_root_reboot",
    };
    static const char *const inte[] = {
        "inte:add_ko_event", "inte:add_systbl_event", "inte:ko_proc_show",
        "inte:systbl_proc_show",
    };
    const char *const *names = NULL;
    u32 count = 0, i;
    if (operation == MSU_EARLY_FIXED_OEM_MTK) {
        u64 pkvm_addr = 0, mkp_addr = 0;
        /* pkvm_mkp.ko and mkp.ko lock their own module .text physical pages
         * Stage-2 RO in EL2 (MKP_POLICY_MKP_CODE). Patching them via
         * aarch64_insn_patch_text inside stop_machine triggers an uncatchable
         * EL2 Stage-2 Data Abort and hard watchdog reboot. */
        if (lookup_optional("pkvm_mkp:handle_mkp_err_action", &pkvm_addr) ||
            lookup_optional("mkp:handle_mkp_err_action", &mkp_addr))
            return oem_failure(attempt, operation, "symbol", "lookup-mkp", 0, 0, -EFAULT, 0, 0);
        if (pkvm_addr || mkp_addr) {
            state->count = 0;
            state->byte_count = 0;
            return 0;
        }
        names = mtk;
        count = ARRAY_SIZE(mtk);
    }
    else if (operation == MSU_EARLY_FIXED_OEM_OPLUS_GUARD) { names = guard; count = ARRAY_SIZE(guard); }
    else if (operation == MSU_EARLY_FIXED_OEM_OPLUS_INTE) { names = inte; count = ARRAY_SIZE(inte); }
    else return oem_failure(attempt, operation, "argument", "operation", -1, -1, -EINVAL, 0, 0);
    state->count = 0;
    for (i = 0; i < count; ++i) {
        u64 address = 0;
        int error = lookup_optional(names[i], &address);
        if (error) return oem_failure(attempt, operation, "symbol", "lookup", i, i, error, 0, 0);
        error = add_target(state, address, i);
        if (error) return oem_failure(attempt, operation, "symbol", "target", i, i, error, 0, 0);
    }
    if (operation == MSU_EARLY_FIXED_OEM_OPLUS_GUARD) {
        static const char *const state_names[] = {
            "oplus_secure_guard:g_boot_state", "oplus_secure_guard_new:g_boot_state",
            "oplus_security_guard:g_boot_state",
        };
        state->byte_count = 0;
        for (i = 0; i < ARRAY_SIZE(state_names); ++i) {
            u64 address = 0;
            u8 value;
            int state_error = lookup_optional(state_names[i], &address);
            if (state_error) return oem_failure(attempt, operation, "symbol", "lookup-state", i, i, state_error, 0, 0);
            if (!address) continue;
            if (state->byte_count == OEM_MAX_BYTES)
                return oem_failure(attempt, operation, "capacity", "state-capacity", i, i, -EOVERFLOW, 0, 0);
            if (copy_from_kernel_nofault(&value, (void *)(unsigned long)msu_untag_kernel_va(address),
                    sizeof(value))) return oem_failure(attempt, operation, "read", "read-state", i, i, -EFAULT, 0, 0);
            pr_warn("MapleSU OEM state: attempt=%llu operation=%u stage=collected index=%u original=%u replacement=%u\n",
                (unsigned long long)attempt, operation, i, value, OEM_OPLUS_BOOT_STATE_ORANGE);
            state->bytes[state->byte_count].address = address;
            state->bytes[state->byte_count].original = value;
            ++state->byte_count;
        }
    } else {
        state->byte_count = 0;
    }
    return read_targets(state, attempt, operation);
}

static int apply_state_bytes(struct oem_operation_state *state, u64 attempt, u32 operation)
{
    u32 i;
    for (i = 0; i < state->byte_count; ++i) {
        struct oem_byte_backup *backup = &state->bytes[i];
        u8 replacement = OEM_OPLUS_BOOT_STATE_ORANGE, observed;
        int write_err;
        if (backup->original == replacement) continue;
        write_err = write_state_byte(backup->address, replacement);
        if (write_err) {
            (void)oem_failure(attempt, operation, "write", "write-state-skip", i, i, write_err, 0, 0);
            if (!state->count) return write_err;
            continue;
        }
        if (copy_from_kernel_nofault(&observed,
                (void *)(unsigned long)msu_untag_kernel_va(backup->address), sizeof(observed)) ||
            observed != replacement) {
            (void)oem_failure(attempt, operation, "verify", "verify-state-skip", i, i, -EIO, 0, 0);
            if (!state->count) return -EIO;
            continue;
        }
        backup->replacement = replacement;
        backup->changed = true;
        pr_warn("MapleSU OEM state: attempt=%llu operation=%u stage=verify index=%u original=%u replacement=%u observed=%u\n",
            (unsigned long long)attempt, operation, i, backup->original, replacement, observed);
    }
    return 0;
}

static int publish_entries(struct oem_operation_state *state, u64 attempt, u32 operation, u32 *effects)
{
    struct msu_runtime_service_descriptor descriptor = {0};
    u64 addresses[OEM_MAX_TARGETS];
    u32 i, written;
    int error;
    maplesu_response_owner_v3 response;
    if (!state->count) return 0;
    for (i = 0; i < state->count; ++i) addresses[i] = state->entries[i].address;
    descriptor.host = oem.host;
    descriptor.kind = MSU_RUNTIME_SERVICE_EARLY_FIXED;
    descriptor.lifecycle_owner = state;
    descriptor.entries = addresses;
    descriptor.entry_count = state->count;
    error = msu_runtime_service_register(&descriptor, &state->service);
    if (error) return oem_failure(attempt, operation, "runtime", "register", -1, -1, error, 0, 0);
    for (i = 0; i < state->count; ++i) {
        struct oem_entry *entry = &state->entries[i];
        maplesu_publication_member_v3 members[2] = {0};
        maplesu_publication_prepare_v3 prepare = {0};
        maplesu_publication_control_v3 control = {0};
        u32 gate[MSU_SU_GATE_BYTES / 4], payload[MSU_SU_PAYLOAD_BYTES / 4];
        error = msu_runtime_service_alloc(&oem.host, state->service, state,
            MSU_SU_GATE_BYTES, true, entry->address, &response);
        result_runtime_effects(response.metadata_length, effects);
        entry->gate_handle = response.metadata_address;
        entry->gate = response.result;
        if (error) return oem_failure(attempt, operation, "runtime", "alloc-gate", i, entry->symbol, error, entry->prefix, entry->original);
        error = msu_runtime_service_alloc(&oem.host, state->service, state,
            MSU_SU_PAYLOAD_BYTES, true, 0, &response);
        result_runtime_effects(response.metadata_length, effects);
        entry->payload_handle = response.metadata_address;
        entry->payload = response.result;
        if (error) return oem_failure(attempt, operation, "runtime", "alloc-payload", i, entry->symbol, error, entry->prefix, entry->original);
        members[0].handle = entry->gate_handle;
        members[0].role = MAPLESU_PUBLICATION_GATE_CODE;
        members[1].handle = entry->payload_handle;
        members[1].role = MAPLESU_PUBLICATION_PAYLOAD_CODE;
        prepare.member_count = 2;
        prepare.gate_index = 0;
        prepare.entry_address = entry->address;
        prepare.expected_instruction = entry->original;
        prepare.payload_entry = entry->payload;
        error = msu_runtime_service_prepare(&oem.host, state->service, state,
            &prepare, members, &response);
        result_runtime_effects(response.metadata_length, effects);
        entry->publication = response.result;
        if (error) return oem_failure(attempt, operation, "runtime", "prepare", i, entry->symbol, error, entry->prefix, entry->original);
        if (!response.metadata_address || copy_from_kernel_nofault(&control,
                (void *)(unsigned long)response.metadata_address, sizeof(control)))
            return oem_failure(attempt, operation, "read", "read-control", i, entry->symbol, -EFAULT, entry->prefix, entry->original);
        error = msu_su_gate_build(gate, sizeof(gate), entry->gate, &control,
            entry->original, entry->prefix, &written);
        if (error) return oem_failure(attempt, operation, "emitter", "build-gate", i, entry->symbol, error, entry->prefix, entry->original);
        error = msu_su_payload_build(payload, sizeof(payload),
            (u64)(unsigned long)oem_return_zero, (u64)(unsigned long)state);
        if (error) return oem_failure(attempt, operation, "emitter", "build-payload", i, entry->symbol, error, entry->prefix, entry->original);
        error = msu_runtime_service_write(&oem.host, state->service, state,
            entry->payload_handle, 0, payload, sizeof(payload), &response);
        result_runtime_effects(response.metadata_length, effects);
        if (error) return oem_failure(attempt, operation, "runtime", "write-payload", i, entry->symbol, error, entry->prefix, entry->original);
        error = msu_runtime_service_write(&oem.host, state->service, state,
            entry->gate_handle, 0, gate, sizeof(gate), &response);
        result_runtime_effects(response.metadata_length, effects);
        if (error) return oem_failure(attempt, operation, "runtime", "write-gate", i, entry->symbol, error, entry->prefix, entry->original);
    }
    for (i = 0; i < state->count; ++i) {
        struct oem_entry *entry = &state->entries[i];
        entry->publish_attempted = true;
        error = msu_runtime_service_publish(&oem.host, state->service, state,
            entry->publication, &response);
        result_runtime_effects(response.metadata_length, effects);
        if (response.metadata_length & (MAPLESU_EFFECT_WRITTEN | MAPLESU_EFFECT_PUBLICATION_PUBLISHED))
            entry->published = true;
        if (error) return oem_failure(attempt, operation, "runtime", "publish", i, entry->symbol, error, entry->prefix, entry->original);
        entry->published = true;
    }
    return 0;
}

/* Called only after admission is closed and inflight is zero.  It performs all
 * management/service callbacks without oem_lock, then returns the real drain
 * status. */
static int revoke_unlocked(struct oem_operation_state *state, u64 attempt, u32 operation, u32 *effects)
{
    u32 local = 0, i;
    int error = 0;
    bool publish_attempted = false;
    for (i = 0; i < state->count; ++i)
        publish_attempted |= state->entries[i].publish_attempted;
    if (state->service) {
        error = publish_attempted ?
            msu_runtime_service_revoke(&oem.host, state->service, &local) :
            msu_runtime_service_abort_unexposed(&oem.host, state->service, state, &local);
        if (error) oem_failure(attempt, operation, "cleanup", publish_attempted ?
            "service-revoke" : "service-abort", -1, -1, error, 0, 0);
        if (error && error != -EINPROGRESS) state->quarantined = true;
        if (!error) state->service = 0;
    }
    if (local) *effects |= local;
    for (i = 0; i < state->byte_count; ++i) {
        struct oem_byte_backup *backup = &state->bytes[i];
        u8 observed;
        if (!backup->changed) continue;
        if (copy_from_kernel_nofault(&observed,
                (void *)(unsigned long)msu_untag_kernel_va(backup->address), sizeof(observed))) {
            oem_failure(attempt, operation, "cleanup", "restore-read", i, i, -EFAULT, 0, 0);
            state->quarantined = true;
            error = error ? error : -EFAULT;
            continue;
        }
        if (observed != backup->replacement) {
            pr_warn("MapleSU OEM state: attempt=%llu operation=%u stage=restore-mismatch index=%u original=%u replacement=%u observed=%u\n",
                (unsigned long long)attempt, operation, i, backup->original, backup->replacement, observed);
            oem_failure(attempt, operation, "cleanup", "restore-mismatch", i, i, -ESTALE, 0, 0);
            state->quarantined = true;
            error = error ? error : -ESTALE;
            continue;
        }
        if (write_state_byte(backup->address, backup->original)) {
            oem_failure(attempt, operation, "cleanup", "restore-write", i, i, -EIO, 0, 0);
            state->quarantined = true;
            error = error ? error : -EIO;
            continue;
        }
        backup->changed = false;
        *effects |= MAPLESU_EFFECT_RELEASED;
    }
    if (!error && !state->quarantined) *effects |= MAPLESU_EFFECT_RELEASED;
    if (state->quarantined) *effects |= MAPLESU_EFFECT_QUARANTINED;
    if (error == -EINPROGRESS || state->quarantined) *effects |= MAPLESU_EFFECT_PENDING;
    return error;
}

static bool oem_fixed_validate(const struct msu_early_fixed_provider *provider)
{
    return provider && provider->generation_valid && (provider->host.low | provider->host.high);
}
static int oem_fixed_operation(struct msu_early_fixed_provider *provider, u32 operation,
    u32 mode, u32 exploit, u64 value, struct msu_early_fixed_result *result)
{
    (void)provider;
    return msu_early_oem_operation(operation, mode, exploit, value, result);
}
static int oem_fixed_revoke(struct msu_early_fixed_provider *provider,
    const unsigned char generation[16], u32 *effects)
{
    return msu_early_oem_revoke((void *)&oem, &provider->host, generation, effects);
}
static int oem_fixed_close(struct msu_early_fixed_provider *provider, u32 *effects)
{
    (void)provider;
    return msu_early_oem_close(effects);
}
static struct msu_early_fixed_provider oem_fixed_provider;

int msu_early_oem_target_bind(unsigned long (*lookup)(const char *),
    int (*resolve_cfi)(const char *, const void *, unsigned long *))
{
    int error = 0;
    u64 attempt;
    mutex_lock(&oem_lock);
    attempt = ++oem_attempt;
    if (oem.bound) error = -EALREADY;
    else if (!lookup || !resolve_cfi) error = -EINVAL;
    else {
        error = qualify_native_bind(attempt, lookup, resolve_cfi);
        if (!error) {
            oem.lookup = lookup; oem.resolve_cfi = resolve_cfi; oem.bound = true;
        }
    }
    mutex_unlock(&oem_lock);
    if (error == -EINVAL || error == -EALREADY)
        oem_failure(attempt, 0, error == -EINVAL ? "argument" : "admission", "bind", -1, -1, error, 0, 0);
    oem_lifecycle(attempt, "bind", error, 0);
    return error;
}

int msu_early_oem_init(const maplesu_host_instance *host, const void *deployment,
    const unsigned char generation[16])
{
    int error = 0;
    u64 attempt;
    mutex_lock(&oem_lock);
    attempt = ++oem_attempt;
    if (!oem.bound || !host || !(host->low | host->high) ||
        !deployment || !msu_deployment_namespace_valid(deployment) ||
        !generation || !memchr_inv(generation, 0, 16)) error = -EINVAL;
    else if (oem.initialized && !oem.closed) error = -EALREADY;
    else {
        if (!oem.pre_root_initialized || oem.closed ||
            oem.host.low != host->low || oem.host.high != host->high)
            memset(oem.operations, 0, sizeof(oem.operations));
        oem.host = *host; oem.deployment = *(const struct msu_deployment_namespace_record *)deployment;
        memcpy(oem.generation, generation, 16);
        oem.initialized = true; oem.closed = false;
    }
    mutex_unlock(&oem_lock);
    if (error) oem_failure(attempt, 0, error == -EINVAL ? "argument" : "admission", "init", -1, -1, error, 0, 0);
    if (!error) {
        memset(&oem_fixed_provider, 0, sizeof(oem_fixed_provider));
        oem_fixed_provider.host = *host;
        memcpy(oem_fixed_provider.generation, generation, 16);
        oem_fixed_provider.generation_valid = true;
        oem_fixed_provider.owner = &oem;
        oem_fixed_provider.deployment = deployment;
        oem_fixed_provider.validate = oem_fixed_validate;
        oem_fixed_provider.operation = oem_fixed_operation;
        oem_fixed_provider.revoke = oem_fixed_revoke;
        oem_fixed_provider.close = oem_fixed_close;
        error = msu_early_fixed_provider_register(MSU_EARLY_FIXED_OEM_MTK,
            MSU_EARLY_FIXED_OEM_OPLUS_INTE, &oem_fixed_provider);
        if (error) oem_failure(attempt, 0, "runtime", "provider-register", -1, -1, error, 0, 0);
    }
    oem_lifecycle(attempt, "init", error, 0);
    return error;
}

int msu_early_oem_operation(u32 operation, u32 mode, u32 exploit, u64 value,
    struct msu_early_fixed_result *result)
{
    struct oem_operation_state *state = NULL;
    const char *kind = "admission", *failure_stage = "admission";
    int error;
    u64 attempt;
    u32 effects = MSU_EARLY_FIXED_EFFECT_ATTEMPTED;
    mutex_lock(&oem_lock);
    attempt = ++oem_attempt;
    pr_warn("MapleSU OEM begin: attempt=%llu operation=%u mode=%u exploit=%u\n",
        (unsigned long long)attempt, operation, mode, exploit);
    if (!result) {
        error = oem_failure(attempt, operation, "argument", "result-null", -1, -1, -EINVAL, 0, 0);
        oem_result(attempt, operation, error, NULL, NULL);
        mutex_unlock(&oem_lock);
        return error;
    }
    memset(result, 0, sizeof(*result));
    if (operation < MSU_EARLY_FIXED_OEM_MTK || operation > MSU_EARLY_FIXED_OEM_OPLUS_INTE) {
        error = -EINVAL; kind = "argument"; failure_stage = "operation";
        goto out_error;
    }
    state = &oem.operations[operation - MSU_EARLY_FIXED_OEM_MTK];
    if ((!oem.initialized && !oem.pre_root_initialized) || oem.closed || state->quarantined) {
        error = -ESHUTDOWN;
        goto out_error;
    }
    if (mode > MAPLESU_EARLY_FIXED_MODE_MAX || exploit > MAPLESU_EARLY_FIXED_EXPLOIT_MAX) {
        error = -EINVAL; kind = "argument"; failure_stage = "parameters";
        goto out_error;
    }
    if (state->active) {
        u32 done_effects = MSU_EARLY_FIXED_EFFECT_ATTEMPTED;
        if (state->count || state->byte_count)
            done_effects |= MSU_EARLY_FIXED_EFFECT_READBACK | MSU_EARLY_FIXED_EFFECT_APPLIED;
        result_ok(result, done_effects, state->count);
        oem_result(attempt, operation, 0, result, state);
        mutex_unlock(&oem_lock);
        return 0;
    }
    if (state->inflight) {
        error = -EBUSY;
        goto out_error;
    }
    memset(state->entries, 0, sizeof(state->entries));
    memset(state->bytes, 0, sizeof(state->bytes));
    state->count = state->byte_count = 0;
    state->inflight = 1;
    mutex_unlock(&oem_lock);
    /* The provider admission is now held by this operation only.  No service
     * callback is made while oem_lock (or a registry lock) is held. */
    error = collect_symbols(state, attempt, operation);
    if (!error && (state->count || state->byte_count))
        effects |= MSU_EARLY_FIXED_EFFECT_READBACK;
    if (!error) error = apply_state_bytes(state, attempt, operation);
    if (!error) error = publish_entries(state, attempt, operation, &effects);
    {
        u32 i;
        for (i = 0; i < state->count; ++i)
            if (state->entries[i].published) effects |= MSU_EARLY_FIXED_EFFECT_APPLIED;
        for (i = 0; i < state->byte_count; ++i)
            if (state->bytes[i].changed) effects |= MSU_EARLY_FIXED_EFFECT_APPLIED;
    }
    if (!error) {
        mutex_lock(&oem_lock);
        if (!oem.closed) {
            state->active = true;
            state->inflight = 0;
            result_ok(result, effects, state->count);
            oem_result(attempt, operation, 0, result, state);
            mutex_unlock(&oem_lock);
            return 0;
        }
        mutex_unlock(&oem_lock);
        error = oem_failure(attempt, operation, "admission", "closed-after-publish", -1, -1, -ESHUTDOWN, 0, 0);
    }
    {
        u32 cleanup_effects = 0;
        int cleanup = revoke_unlocked(state, attempt, operation, &cleanup_effects);
        result_runtime_effects(cleanup_effects, &effects);
        pr_warn("MapleSU OEM cleanup: attempt=%llu operation=%u error=%d cleanup_error=%d effects=%08x\n",
            (unsigned long long)attempt, operation, error, cleanup, effects);
        mutex_lock(&oem_lock);
        state->inflight = 0;
        state->active = false;
        if (cleanup) oem.closed = true;
        result_error(result, error, error == -ENOENT ? OEM_ERR_SYMBOL_NOT_EXIST :
            (error == -EOPNOTSUPP ? OEM_ERR_HOOK_INSN_NOT_SUPPORT : OEM_ERR_NOT_KADDR), effects);
        oem_result(attempt, operation, error, result, state);
        mutex_unlock(&oem_lock);
        return error;
    }
out_error:
    oem_failure(attempt, operation, kind, failure_stage, -1, -1, error, 0, 0);
    result_error(result, error, error == -ENOENT ? OEM_ERR_SYMBOL_NOT_EXIST :
        (error == -EOPNOTSUPP ? OEM_ERR_HOOK_INSN_NOT_SUPPORT : OEM_ERR_NOT_KADDR), effects);
    oem_result(attempt, operation, error, result, state);
    mutex_unlock(&oem_lock);
    return error;
}

void msu_early_oem_pre_root(const maplesu_host_instance *host, const void *deployment)
{
    struct msu_early_fixed_result result;
    bool run = false;
    if (!host || !(host->low | host->high)) return;
    mutex_lock(&oem_lock);
    if (oem.bound && !oem.closed && !oem.pre_root_done) {
        if (!oem.initialized && !oem.pre_root_initialized) {
            memset(oem.operations, 0, sizeof(oem.operations));
            oem.host = *host;
            if (deployment && msu_deployment_namespace_valid(deployment))
                oem.deployment = *(const struct msu_deployment_namespace_record *)deployment;
            oem.pre_root_initialized = true;
        }
        if (oem.host.low == host->low && oem.host.high == host->high) {
            oem.pre_root_done = true;
            run = true;
        }
    }
    mutex_unlock(&oem_lock);
    if (!run) return;
    (void)msu_early_oem_operation(MSU_EARLY_FIXED_OEM_MTK, 0, 0, 0, &result);
    (void)msu_early_oem_operation(MSU_EARLY_FIXED_OEM_OPLUS_GUARD, 0, 0, 0, &result);
}

static bool operations_inflight(void)
{
    u32 i;
    for (i = 0; i < ARRAY_SIZE(oem.operations); ++i)
        if (oem.operations[i].inflight) return true;
    return false;
}

static int revoke_operations(u64 attempt, u32 *effects)
{
    u32 i;
    int error = 0;
    for (i = 0; i < ARRAY_SIZE(oem.operations); ++i) {
        struct oem_operation_state *state = &oem.operations[i];
        int next = revoke_unlocked(state, attempt, MSU_EARLY_FIXED_OEM_MTK + i, effects);
        mutex_lock(&oem_lock);
        if (!next) state->active = false;
        mutex_unlock(&oem_lock);
        if (!error) error = next;
    }
    return error;
}

int msu_early_oem_revoke(void *context, const maplesu_host_instance *host,
    const unsigned char generation[16], u32 *effects)
{
    u64 attempt;
    int error;
    mutex_lock(&oem_lock);
    attempt = ++oem_attempt;
    if (!effects) {
        oem_failure(attempt, 0, "argument", "revoke-effects", -1, -1, -EINVAL, 0, 0);
        oem_lifecycle(attempt, "revoke", -EINVAL, 0);
        mutex_unlock(&oem_lock); return -EINVAL;
    }
    *effects = 0;
    if (context && context != &oem) {
        oem_failure(attempt, 0, "admission", "revoke-context", -1, -1, -ESTALE, 0, 0);
        oem_lifecycle(attempt, "revoke", -ESTALE, 0);
        mutex_unlock(&oem_lock); return -ESTALE;
    }
    if (!host || host->low != oem.host.low || host->high != oem.host.high ||
        !generation || memcmp(generation, oem.generation, 16)) {
        oem_failure(attempt, 0, "admission", "revoke-binding", -1, -1, -ESTALE, 0, 0);
        oem_lifecycle(attempt, "revoke", -ESTALE, 0);
        mutex_unlock(&oem_lock); return -ESTALE;
    }
    oem.closed = true;
    if (operations_inflight()) {
        *effects |= MAPLESU_EFFECT_PENDING;
        oem_failure(attempt, 0, "lifecycle", "revoke-pending", -1, -1, -EINPROGRESS, 0, 0);
        oem_lifecycle(attempt, "revoke", -EINPROGRESS, *effects);
        mutex_unlock(&oem_lock);
        return -EINPROGRESS;
    }
    mutex_unlock(&oem_lock);
    error = revoke_operations(attempt, effects);
    mutex_lock(&oem_lock);
    if (!error) {
        oem.pre_root_initialized = false;
        oem.pre_root_done = false;
    }
    mutex_unlock(&oem_lock);
    oem_lifecycle(attempt, "revoke", error, *effects);
    return error;
}

int msu_early_oem_close(u32 *effects)
{
    u64 attempt;
    int error;
    mutex_lock(&oem_lock);
    attempt = ++oem_attempt;
    if (!effects) {
        oem_failure(attempt, 0, "argument", "close-effects", -1, -1, -EINVAL, 0, 0);
        oem_lifecycle(attempt, "close", -EINVAL, 0);
        mutex_unlock(&oem_lock); return -EINVAL;
    }
    *effects = 0;
    oem.closed = true;
    if (operations_inflight()) {
        *effects |= MAPLESU_EFFECT_PENDING;
        oem_failure(attempt, 0, "lifecycle", "close-pending", -1, -1, -EINPROGRESS, 0, 0);
        oem_lifecycle(attempt, "close", -EINPROGRESS, *effects);
        mutex_unlock(&oem_lock);
        return -EINPROGRESS;
    }
    mutex_unlock(&oem_lock);
    error = revoke_operations(attempt, effects);
    mutex_lock(&oem_lock);
    if (!error) {
        oem.pre_root_initialized = false;
        oem.pre_root_done = false;
    }
    mutex_unlock(&oem_lock);
    oem_lifecycle(attempt, "close", error, *effects);
    return error;
}

int msu_early_oem_discarded(void)
{
    u32 i;
    int discarded = 1;
    mutex_lock(&oem_lock);
    if (oem.initialized)
        for (i = 0; i < ARRAY_SIZE(oem.operations); ++i) {
            const struct oem_operation_state *state = &oem.operations[i];
            if (state->active || state->inflight || state->service || state->quarantined) {
                discarded = 0;
                break;
            }
        }
    mutex_unlock(&oem_lock);
    return discarded;
}
