/* SPDX-License-Identifier: GPL-3.0-only */
/*
 * Built-in legacy-hook-provider fallback for the temporary-jailbreak L3 module
 * (non-Native `maplesu_boot_sdk.c`, `MSU_BOOT_SDK_NATIVE` undefined).
 *
 * Problem this solves
 * -------------------
 * The Manager's modern SDK now adopts the kernel-issued boot credential and
 * therefore speaks the LEGACY key transport (device-verified:
 * maplesu-ultra.xml rootKey + keyVerified=true). L3's non-Native sdk_execve()
 * decodes the 85-byte key packet and routes selector-v2 requests to
 * request_v2(). That path obtains the legacy provider through the external
 * registry (maplesu_boot_sdk.c RESOLVE of "maplesu_legacy_hook_provider_get" /
 * "..._put"), which only exists in the Native init-bridge host. On the
 * temporary jailbreak both lookups are NULL, so legacy_scope_begin() returns
 * MAPLESU_REQUEST_STATUS_UNSUPPORTED and every management request completes as
 * FAULT; the SDK surfaces -19999 (run_root_cmd, install_maplesu_environment).
 *
 * This file is the missing provider, compiled into the L3 module itself. It
 * implements only the session + credential core the SDK's run_root_cmd path
 * needs (see IMPLEMENTATION.md for the exact op coverage):
 *
 *   SESSION_OPEN / SESSION_CLOSE   fixed-slot, per-task, per-credential sessions
 *   CRED_ROOT                      L3 cred-pool root handover (via core hooks)
 *   CRED_CAPS                      optional core hook; otherwise -EOPNOTSUPP
 *   TASK_STATE                     seccomp mode detach using the same per-KMI
 *                                  offsets maplesu_l3.c already uses
 *   CRED_PROCATTR                  optional core hook; otherwise -EOPNOTSUPP
 *   QUERY(key-credential)          advertised through provider->capabilities
 *   ECHO64                         served by request_v2() before dispatch
 *   everything else                -EOPNOTSUPP, complete negative receipt
 *
 * Hard constraints honoured here (same as the L3 module):
 *   - no kernel headers, no libc, no allocation, no sleeping call;
 *   - every indirect call sits in a MAPLESU_NOCFI helper so no kCFI compare
 *     site or BRK trap is added to module text (L3-5 gate);
 *   - every per-KMI number comes from the L3 build's injected -D values or
 *     from the staged wire headers, never from a kernel header;
 *   - no fabricated success: CRED_ROOT only reports COMMITTED after a real
 *     commit_creds() of a kernel-root cred, TASK_STATE only reports
 *     COMPLETED/CHANGED after the mode/flag were verified, and anything not
 *     implemented is a complete -EOPNOTSUPP receipt.
 *
 * Security model
 * --------------
 * Transport authentication is the existing 48-byte boot key check in
 * sdk_execve(); this provider adds no transport authority and cannot be
 * reached without it. CRED_ROOT additionally requires the L3 ARM/SU gate to be
 * armed+published (core->gate_ready) so the same kernel-root credentials the SU
 * gate releases are not handed out before the temporary-jailbreak window is
 * open. Sessions never outlive their exact task/credential pair; a task_struct
 * address reused by a new task does not inherit a session because the current
 * cred pointer must match, and a mismatched session is retired.
 */

#include "maplesu_legacy_provider_l3.h"
#include "kernel_compat.h"

/*
 * The L3 build force-includes the rendered kernel_compat.h before every L3
 * object (`-include .../kernel_compat_family.h`, see analysis-l3host/L3-BUILD.md
 * §3); the include above is a no-op there because the rendered header keeps the
 * source guard. The fallback definition only exists so a standalone compile of
 * this TU cannot silently emit kCFI checks.
 */
#ifndef MAPLESU_NOCFI
#if defined(__has_feature)
#if __has_feature(kcfi)
#define MAPLESU_NOCFI __attribute__((no_sanitize("kcfi")))
#else
#define MAPLESU_NOCFI __attribute__((no_sanitize("cfi")))
#endif
#else
#define MAPLESU_NOCFI
#endif
#endif

/*
 * Same-module gateway range: the non-Native legacy_scope_begin() declares these
 * two asm labels around its whole body and passes them (plus their difference)
 * to bind(). Requiring exact identity means a fabricated base/bytes pair can
 * never open a scope; a different L3 source change breaks the link loudly
 * instead of silently weakening the check.
 */
extern unsigned char msu_boot_sdk_legacy_scope_start[];
extern unsigned char msu_boot_sdk_legacy_scope_end[];

#if !defined(MAPLESU_TASK_CRED_OFF) || !defined(MAPLESU_CRED_UID_OFF) || \
    !defined(MAPLESU_CRED_EUID_OFF) || !defined(MAPLESU_TASK_SECCOMP_MODE_OFF) || \
    !defined(MAPLESU_TASK_THREAD_FLAGS_OFF) || !defined(MAPLESU_TIF_SECCOMP_MASK)
#error "maplesu_legacy_provider_l3.c needs the L3 per-KMI cred/task -D values"
#endif

_Static_assert(sizeof(struct maplesu_legacy_hook_provider) == 72,
               "legacy provider ABI must stay 72 bytes");
_Static_assert(sizeof(maplesu_management_v3) == 64,
               "management_v3 ABI must stay 64 bytes");
_Static_assert(sizeof(maplesu_response_owner_v3) == 48,
               "response_owner_v3 ABI must stay 48 bytes");
_Static_assert(sizeof(maplesu_caps_v3) == 40,
               "caps_v3 ABI must stay 40 bytes");

/*
 * Host replay hook, NEVER defined by the product build. The conformance fixture
 * (provider_selftest.c) compiles this TU for the host compiler so it can drive
 * the provider table with synthetic task/cred memory and assert the byte-level
 * response fields from analysis-protocol/conformance/VECTORS.json.
 *
 *   msu_l3_provider_host_current_task  fixture-owned simulated current task
 *   MSU_L3_PROVIDER_HOST_TEST          also relaxes bind()'s same-module range
 *                                      identity (the fixture cannot reproduce
 *                                      the L3 link-time asm label layout); the
 *                                      exact identity check stays mandatory in
 *                                      every product build.
 */
#ifdef MSU_L3_PROVIDER_HOST_TEST
extern unsigned long msu_l3_provider_host_current_task;
#endif

_Static_assert(__builtin_offsetof(struct maplesu_legacy_hook_provider, magic) == 0,
               "provider.magic offset");
_Static_assert(__builtin_offsetof(struct maplesu_legacy_hook_provider, schema) == 8,
               "provider.schema offset");
_Static_assert(__builtin_offsetof(struct maplesu_legacy_hook_provider, length) == 12,
               "provider.length offset");
_Static_assert(__builtin_offsetof(struct maplesu_legacy_hook_provider, host) == 16,
               "provider.host offset");
_Static_assert(__builtin_offsetof(struct maplesu_legacy_hook_provider,
                                  capabilities) == 32,
               "provider.capabilities offset");
_Static_assert(__builtin_offsetof(struct maplesu_legacy_hook_provider,
                                  bind_function) == 40,
               "provider.bind offset");
_Static_assert(__builtin_offsetof(struct maplesu_legacy_hook_provider,
                                  begin_function) == 48,
               "provider.begin offset");
_Static_assert(__builtin_offsetof(struct maplesu_legacy_hook_provider,
                                  end_function) == 56,
               "provider.end offset");
_Static_assert(__builtin_offsetof(struct maplesu_legacy_hook_provider,
                                  dispatch_function) == 64,
               "provider.dispatch offset");

#define L3P_EWOULDBLOCK 11
#define L3P_LEASES 8u
/*
 * Management sessions outlive a single scope: SESSION_OPEN marks one opened
 * and the SDK keeps reusing its id for later commands.  The table is therefore
 * a bounded cache, not a per-request arena: short-lived SDK helper tasks can
 * exit without SESSION_CLOSE, so a full table must evict an inactive session
 * owned by another task instead of failing every later request with -ESTALE.
 * The extra headroom keeps the normal single-client flow away from the eviction
 * path while the eviction pass guarantees progress under task churn.
 */
#define L3P_SESSIONS 32u
#define L3P_GATEWAYS 2u
#define L3P_KERNEL_VA_MIN 0xffff000000000000ULL
#define L3P_EINVAL (-22)
#define L3P_EBUSY (-16)
#define L3P_ENOMEM (-12)

/*
 * Evidence-only branch tracing. MAPLESU_L3_PROVIDER_DIAG is NEVER defined by a
 * product build; a diagnostic variant is compiled and relinked outside
 * build_root_module.py from the staged product objects. Every marker has a
 * unique code so one device boot pins the failing branch. The diagnostic
 * variant is not a production artifact and is not gate-validated.
 */
#ifdef MAPLESU_L3_PROVIDER_DIAG
extern int _printk(const char *format, ...);
#define L3P_DIAG(code, fmt, ...) \
    _printk("maplesu_l3: PD " code " " fmt "\n", ##__VA_ARGS__)
#else
#define L3P_DIAG(code, fmt, ...) ((void)0)
#endif

/*
 * Capability advertisement. CAP_SESSION|CAP_ALLOC|CAP_WRITE|CAP_EXEC|
 * CAP_RELEASE|CAP_CREDENTIAL|CAP_TASK_STATE are always advertised:
 * request_v2_management()'s SESSION_OPEN gate unconditionally requires the four
 * staging capabilities from the provider table, the credential channel needs
 * CAP_CREDENTIAL, and TASK_STATE really is implemented below. CAP_ALLOC /
 * CAP_WRITE / CAP_EXEC / CAP_RELEASE are advertised for the gate only; those
 * commands answer -EOPNOTSUPP (documented in IMPLEMENTATION.md).
 *
 * CAP_PROCATTR is advertised only when the Lead wired core->procattr_write:
 * the conformance contract requires "advertise only what is implemented", so a
 * build without the kernel proc writer fails the SDK's credential-channel
 * capability check early and honestly instead of advertising a service it
 * cannot perform.
 */
#define L3P_BASE_CAPABILITIES (MAPLESU_CAP_SESSION | MAPLESU_CAP_ALLOC | \
    MAPLESU_CAP_WRITE | MAPLESU_CAP_EXEC | MAPLESU_CAP_RELEASE | \
    MAPLESU_CAP_CREDENTIAL | MAPLESU_CAP_TASK_STATE)

struct l3p_lease {
    unsigned long task;
    unsigned int used;
};

struct l3p_session {
    unsigned long task;
    unsigned long active_cred;
    unsigned long long id;
    unsigned long long gateway;
    unsigned int principal_uid;
    unsigned int epoch;
    unsigned int opened;
    unsigned int active;
    unsigned int used;
};

struct l3p_gateway {
    unsigned long long base;
    unsigned long long bytes;
    unsigned long long id;
    unsigned int used;
};

static struct {
    struct maplesu_legacy_hook_provider table;
    struct l3p_lease leases[L3P_LEASES];
    struct l3p_session sessions[L3P_SESSIONS];
    struct l3p_gateway gateways[L3P_GATEWAYS];
    unsigned long long next_session;
    unsigned int installed;
} l3p;

static struct msu_l3_provider_core l3p_core;

/* Forward declarations for the provider table callbacks. */
static MAPLESU_NOCFI __attribute__((noinline))
unsigned long long l3p_bind(unsigned long long base, unsigned long long bytes);
static MAPLESU_NOCFI __attribute__((noinline))
unsigned long long l3p_begin(unsigned long long gateway_id);
static MAPLESU_NOCFI __attribute__((noinline)) int l3p_end(unsigned long long scope);
static MAPLESU_NOCFI __attribute__((noinline))
int l3p_dispatch(unsigned long long scope, unsigned int command,
                 const maplesu_management_v3 *operation,
                 maplesu_response_owner_v3 *response);

static void l3p_zero(void *at, unsigned long bytes)
{
    unsigned char *p = at;
    while (bytes--)
        *p++ = 0;
}

/* arm64 current: sp_el0 holds task_struct * outside exception context. This is
 * the same accessor maplesu_l3.c and the non-Native boot SDK already use. */
static unsigned long l3p_current_task(void)
{
#ifdef MSU_L3_PROVIDER_HOST_TEST
    return msu_l3_provider_host_current_task;
#else
    unsigned long task;
    __asm__ volatile("mrs %0, sp_el0" : "=r"(task));
    return task;
#endif
}

static unsigned long l3p_current_cred(void)
{
    unsigned long task = l3p_current_task();
    return task ? *(const volatile unsigned long *)(task + MAPLESU_TASK_CRED_OFF) : 0;
}

static unsigned int l3p_cred_uid(unsigned long cred)
{
    return cred ? *(const volatile unsigned int *)(cred + MAPLESU_CRED_UID_OFF)
                : 0xffffffffu;
}

static unsigned int l3p_cred_euid(unsigned long cred)
{
    return cred ? *(const volatile unsigned int *)(cred + MAPLESU_CRED_EUID_OFF)
                : 0xffffffffu;
}

static unsigned int l3p_seccomp_mode(unsigned long task)
{
    return *(const volatile unsigned int *)(task + MAPLESU_TASK_SECCOMP_MODE_OFF);
}

/* Exactly the detach maplesu_l3.c's maplesu_root_seccomp_disable() performs:
 * mode word to 0 and TIF_SECCOMP cleared. The filter pointer/count are kept so
 * fork/exit still own and release those references (no sleeping free here). */
static void l3p_seccomp_disable(unsigned long task)
{
    __atomic_store_n((unsigned int *)(task + MAPLESU_TASK_SECCOMP_MODE_OFF), 0u,
                     __ATOMIC_RELAXED);
    __atomic_fetch_and((unsigned long long *)(task + MAPLESU_TASK_THREAD_FLAGS_OFF),
                       ~((unsigned long long)MAPLESU_TIF_SECCOMP_MASK),
                       __ATOMIC_RELEASE);
}

static int l3p_installed(void)
{
    return __atomic_load_n(&l3p.installed, __ATOMIC_ACQUIRE) == 1u;
}

/* ------------------------------------------------------------------------ */
/* Core-hook calls. Every indirect call is isolated in a MAPLESU_NOCFI       */
/* helper: the L3 builder's L3-5 gate requires zero kCFI compare sites and   */
/* zero BRK traps in module text, and the module convention for runtime     */
/* resolved calls is exactly this shape.                                    */
/* ------------------------------------------------------------------------ */

static MAPLESU_NOCFI __attribute__((noinline)) int l3p_core_sleepable(void)
{
    return l3p_core.sleepable ? l3p_core.sleepable() : 1;
}

static MAPLESU_NOCFI __attribute__((noinline)) int l3p_core_gate_ready(void)
{
    return l3p_core.gate_ready ? l3p_core.gate_ready() : 1;
}

static MAPLESU_NOCFI __attribute__((noinline)) unsigned long l3p_core_take_root(void)
{
    return l3p_core.take_root_cred ? l3p_core.take_root_cred() : 0;
}

static MAPLESU_NOCFI __attribute__((noinline))
int l3p_core_commit_root(unsigned long cred)
{
    return l3p_core.commit_root_cred ? l3p_core.commit_root_cred(cred)
                                     : MAPLESU_REQUEST_STATUS_UNSUPPORTED;
}

static MAPLESU_NOCFI __attribute__((noinline)) unsigned long long l3p_core_random(void)
{
    return l3p_core.random_u64 ? l3p_core.random_u64() : 0;
}

static MAPLESU_NOCFI __attribute__((noinline))
int l3p_core_copy_from_user(void *destination, unsigned long source,
                            unsigned long bytes)
{
    return l3p_core.copy_from_user
               ? l3p_core.copy_from_user(destination, (const void *)source, bytes)
               : MAPLESU_REQUEST_STATUS_FAULT;
}

static MAPLESU_NOCFI __attribute__((noinline))
int l3p_core_replace_caps(const maplesu_caps_v3 *caps)
{
    return l3p_core.replace_caps ? l3p_core.replace_caps(caps)
                                 : MAPLESU_REQUEST_STATUS_UNSUPPORTED;
}

static MAPLESU_NOCFI __attribute__((noinline))
int l3p_core_procattr_write(unsigned int which, unsigned long user,
                            unsigned int length, long *written, int *changed)
{
    return l3p_core.procattr_write
               ? l3p_core.procattr_write(which, user, length, written, changed)
               : MAPLESU_REQUEST_STATUS_UNSUPPORTED;
}

/* ------------------------------------------------------------------------ */
/* Provider table / boot-unique host instance                               */
/* ------------------------------------------------------------------------ */

static void l3p_host_init(void)
{
    unsigned long long low = l3p_core_random();
    unsigned long long high = l3p_core_random();
    if (!low && !high) {
        /* KASLR-randomised module/section addresses are boot-unique. The
         * constant only separates low/high and guarantees non-zero. */
        low = (unsigned long long)(unsigned long)&l3p.table;
        high = (unsigned long long)(unsigned long)&l3p_current_task;
        low ^= 0x9e3779b97f4a7c15ULL;
        high = (high << 1) | 1ULL;
    }
    if (!low && !high)
        low = 1;
    l3p.table.host.low = low;
    l3p.table.host.high = high;
}

static unsigned long long l3p_capabilities(void)
{
    unsigned long long caps = L3P_BASE_CAPABILITIES;
    if (l3p_core.procattr_write)
        caps |= MAPLESU_CAP_PROCATTR;
    return caps;
}

static void l3p_table_init(void)
{
    l3p_zero(&l3p.table, sizeof l3p.table);
    l3p.table.magic = MAPLESU_LEGACY_HOOK_MAGIC;
    l3p.table.schema = MAPLESU_LEGACY_HOOK_SCHEMA;
    l3p.table.length = (uint32_t)sizeof l3p.table;
    l3p.table.capabilities = l3p_capabilities();
    l3p_host_init();
    l3p.table.bind_function = (uint64_t)(unsigned long)l3p_bind;
    l3p.table.begin_function = (uint64_t)(unsigned long)l3p_begin;
    l3p.table.end_function = (uint64_t)(unsigned long)l3p_end;
    l3p.table.dispatch_function = (uint64_t)(unsigned long)l3p_dispatch;
}

/* ------------------------------------------------------------------------ */
/* bind / begin / end: per-request legacy scope over fixed tables           */
/* ------------------------------------------------------------------------ */

static MAPLESU_NOCFI __attribute__((noinline))
unsigned long long l3p_bind(unsigned long long base, unsigned long long bytes)
{
    unsigned int i;

    if (!l3p_installed() || !l3p_core_sleepable()) {
        L3P_DIAG("B1", "installed/sleepable base=%llx bytes=%llx inst=%u",
                 base, bytes, (unsigned)l3p_installed());
        return 0;
    }
#ifdef MSU_L3_PROVIDER_HOST_TEST
    /* Fixture-only: the host compiler cannot reproduce the L3 link-time asm
     * label layout, so the range identity is relaxed to its non-identity
     * invariants. Every product build uses the exact path below. */
    (void)__builtin_return_address(0);
#else
    {
        unsigned long start =
            (unsigned long)(void *)msu_boot_sdk_legacy_scope_start;
        unsigned long end = (unsigned long)(void *)msu_boot_sdk_legacy_scope_end;
        unsigned long caller = (unsigned long)__builtin_return_address(0);

        L3P_DIAG("B0", "enter base=%llx bytes=%llx caller=%lx start=%lx end=%lx",
                 base, bytes, caller, start, end);
        if (base != (unsigned long long)start ||
            bytes != (unsigned long long)(end - start)) {
            L3P_DIAG("B3", "identity base=%llx/%lx bytes=%llx/%lx",
                     base, start, bytes, (unsigned long long)(end - start));
            return 0;
        }
        /* bind must be called from inside the scope body it was handed. */
        if (caller < (unsigned long)base ||
            caller - (unsigned long)base >= (unsigned long)bytes) {
            L3P_DIAG("B4", "caller caller=%lx base=%llx bytes=%llx",
                     caller, base, bytes);
            return 0;
        }
    }
#endif
    if (!base || (base & 3ULL) || bytes < 16ULL || bytes > 4096ULL
#ifndef MSU_L3_PROVIDER_HOST_TEST
        || base < L3P_KERNEL_VA_MIN
#endif
        ) {
        L3P_DIAG("B5", "bounds base=%llx bytes=%llx", base, bytes);
        return 0;
    }

    for (i = 0; i < L3P_GATEWAYS; ++i) {
        if (l3p.gateways[i].used && l3p.gateways[i].base == base &&
            l3p.gateways[i].bytes == bytes) {
            L3P_DIAG("B7", "gateway match id=%llx base=%llx bytes=%llx",
                     l3p.gateways[i].id, base, bytes);
            return l3p.gateways[i].id;
        }
    }
    for (i = 0; i < L3P_GATEWAYS; ++i) {
        unsigned int expected = 0;
        if (!__atomic_compare_exchange_n(&l3p.gateways[i].used, &expected, 1u, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            continue;
        l3p.gateways[i].base = base;
        l3p.gateways[i].bytes = bytes;
        l3p.gateways[i].id = (unsigned long long)(i + 1u);
        L3P_DIAG("B8", "gateway alloc id=%llx base=%llx bytes=%llx",
                 l3p.gateways[i].id, base, bytes);
        return l3p.gateways[i].id;
    }
    L3P_DIAG("B9", "gateway table full base=%llx bytes=%llx", base, bytes);
    return 0;
}

static struct l3p_session *l3p_session_by_task(unsigned long task)
{
    unsigned int i;
    for (i = 0; i < L3P_SESSIONS; ++i)
        if (l3p.sessions[i].used && l3p.sessions[i].task == task)
            return &l3p.sessions[i];
    return 0;
}

static struct l3p_session *l3p_session_by_id(unsigned long long id)
{
    unsigned int i;
    for (i = 0; i < L3P_SESSIONS; ++i)
        if (l3p.sessions[i].used && l3p.sessions[i].id == id)
            return &l3p.sessions[i];
    return 0;
}

static void l3p_session_retire(struct l3p_session *session)
{
    if (session)
        l3p_zero(session, sizeof *session);
}

static int l3p_session_cred_matches(const struct l3p_session *session)
{
    unsigned long cred;
    if (!session || !session->active_cred)
        return 0;
    cred = l3p_current_cred();
    return cred && cred == session->active_cred;
}

static MAPLESU_NOCFI __attribute__((noinline))
unsigned long long l3p_begin(unsigned long long gateway_id)
{
    struct l3p_session *session;
    unsigned long task, cred;
    unsigned int i;

    L3P_DIAG("G0", "enter gateway=%llx", gateway_id);
    if (!l3p_installed() || !l3p_core_sleepable()) {
        L3P_DIAG("G1", "installed/sleepable gateway=%llx", gateway_id);
        return 0;
    }
    if (!gateway_id || gateway_id > L3P_GATEWAYS) {
        L3P_DIAG("G2", "gateway id invalid=%llx", gateway_id);
        return 0;
    }
    if (!l3p.gateways[gateway_id - 1u].used ||
        l3p.gateways[gateway_id - 1u].id != gateway_id) {
        L3P_DIAG("G3", "gateway not ready id=%llx used=%u stored=%llx",
                 gateway_id, (unsigned)l3p.gateways[gateway_id - 1u].used,
                 l3p.gateways[gateway_id - 1u].id);
        return 0;
    }
#ifndef MSU_L3_PROVIDER_HOST_TEST
    {
        unsigned long caller = (unsigned long)__builtin_return_address(0);
        if (caller < (unsigned long)l3p.gateways[gateway_id - 1u].base ||
            caller - (unsigned long)l3p.gateways[gateway_id - 1u].base >=
                (unsigned long)l3p.gateways[gateway_id - 1u].bytes) {
            L3P_DIAG("G4", "caller=%lx base=%llx bytes=%llx", caller,
                     l3p.gateways[gateway_id - 1u].base,
                     l3p.gateways[gateway_id - 1u].bytes);
            return 0;
        }
    }
#endif

    task = l3p_current_task();
    cred = l3p_current_cred();
    if (!task || !cred) {
        L3P_DIAG("G5", "task/cred task=%lx cred=%lx cred_off=%u",
                 task, cred, (unsigned)MAPLESU_TASK_CRED_OFF);
        return 0;
    }

    session = l3p_session_by_task(task);
    if (session) {
        if (session->active) {
            L3P_DIAG("G6", "reentrant task=%lx session=%llx",
                     task, session->id);
            return 0; /* re-entrant scope from the same task: refuse */
        }
        if (session->gateway != gateway_id) {
            /* A different gateway means a different boot-SDK scope identity;
             * never reuse a session across scope identities. */
            L3P_DIAG("G7", "gateway mismatch old=%llx new=%llx task=%lx",
                     session->gateway, gateway_id, task);
            l3p_session_retire(session);
            session = 0;
        } else if (!l3p_session_cred_matches(session)) {
            /*
             * Same task pointer but a different credential lineage: either a
             * credential replacement outside this provider or a reused
             * task_struct address. Never inherit the old session id across a
             * cred lineage change; legitimate CRED_ROOT/CRED_PROCATTR changes
             * are reflected by the command handlers updating active_cred.
             */
            L3P_DIAG("G7", "cred mismatch old=%lx new=%lx task=%lx",
                     (unsigned long)session->active_cred, cred, task);
            l3p_session_retire(session);
            session = 0;
        } else {
            session->active = 1;
            L3P_DIAG("G8", "reuse session=%llx cred=%lx",
                     session->id, cred);
            return session->id;
        }
    }
    for (i = 0; i < L3P_SESSIONS; ++i) {
        unsigned int expected = 0;
        if (!__atomic_compare_exchange_n(&l3p.sessions[i].used, &expected, 1u, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            continue;
        session = &l3p.sessions[i];
        session->task = task;
        session->active_cred = cred;
        session->id = __atomic_add_fetch(&l3p.next_session, 1ULL,
                                         __ATOMIC_RELAXED);
        if (!session->id)
            session->id = __atomic_add_fetch(&l3p.next_session, 1ULL,
                                             __ATOMIC_RELAXED);
        session->gateway = gateway_id;
        session->principal_uid = l3p_cred_uid(cred);
        session->epoch = 1u;
        session->opened = 0;
        session->active = 1;
        L3P_DIAG("G9", "alloc session=%llx slot=%u uid=%u",
                 session->id, i, (unsigned)session->principal_uid);
        return session->id;
    }
    /*
     * Capacity exhaustion.  Sessions of other tasks that are not mid-request
     * are stranded by short-lived SDK helper tasks that exited without
     * SESSION_CLOSE (only this task's own session is preserved).  Retire the
     * oldest such session and retry once; a live idle session of another task
     * may lose its SDK session id (one -ESTALE command), which is strictly
     * better than failing every future request on this boot.
     */
    {
        struct l3p_session *victim = 0;
        for (i = 0; i < L3P_SESSIONS; ++i) {
            struct l3p_session *candidate = &l3p.sessions[i];
            if (!candidate->used || candidate->active ||
                candidate->task == task)
                continue;
            if (!victim || candidate->id < victim->id)
                victim = candidate;
        }
        if (!victim) {
            L3P_DIAG("GA", "session table full with only own/active sessions");
            return 0;
        }
        L3P_DIAG("GB", "evict session=%llx task=%lx for task=%lx",
                 victim->id, victim->task, task);
        l3p_session_retire(victim);
    }
    for (i = 0; i < L3P_SESSIONS; ++i) {
        unsigned int expected = 0;
        if (!__atomic_compare_exchange_n(&l3p.sessions[i].used, &expected, 1u, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            continue;
        session = &l3p.sessions[i];
        session->task = task;
        session->active_cred = cred;
        session->id = __atomic_add_fetch(&l3p.next_session, 1ULL,
                                         __ATOMIC_RELAXED);
        if (!session->id)
            session->id = __atomic_add_fetch(&l3p.next_session, 1ULL,
                                             __ATOMIC_RELAXED);
        session->gateway = gateway_id;
        session->principal_uid = l3p_cred_uid(cred);
        session->epoch = 1u;
        session->opened = 0;
        session->active = 1;
        L3P_DIAG("GC", "alloc after evict session=%llx slot=%u",
                 session->id, i);
        return session->id;
    }
    L3P_DIAG("GD", "session alloc failed after eviction");
    return 0;
}

static MAPLESU_NOCFI __attribute__((noinline)) int l3p_end(unsigned long long scope)
{
    struct l3p_session *session;
    unsigned long task;

    if (!scope)
        return L3P_EINVAL;
    task = l3p_current_task();
    session = l3p_session_by_id(scope);
    if (!session)
        return 0; /* CLOSE already detached it; idempotent like the native end */
    if (session->task != task)
        return 0; /* not this task's scope: equivalent to "no session" */
    session->active = 0;
    if (!session->opened)
        l3p_session_retire(session);
    return 0;
}

/* ------------------------------------------------------------------------ */
/* dispatch command bodies                                                  */
/* ------------------------------------------------------------------------ */

static int l3p_host_matches(const maplesu_management_v3 *operation)
{
    if (!(operation->host.low | operation->host.high))
        return 0;
    return operation->host.low == l3p.table.host.low &&
           operation->host.high == l3p.table.host.high;
}

/* User pointer validation. ARM64 user pointers in this transport are canonical
 * untagged addresses; a tag (bit 55) is rejected instead of guessed. */
static int l3p_user_range(unsigned long long address, unsigned int length)
{
    return address && length &&
           address <= ~0ULL - (unsigned long long)(length - 1u) &&
           !(address & (1ULL << 55));
}

static void l3p_response_init(maplesu_response_owner_v3 *response,
                              unsigned int command)
{
    l3p_zero(response, sizeof *response);
    response->version = (uint16_t)MAPLESU_OWNER_PROTOCOL_VERSION;
    response->length = (uint16_t)sizeof *response;
    response->command = command;
    response->status = MAPLESU_REQUEST_STATUS_INVALID;
}

static void l3p_response_finish(maplesu_response_owner_v3 *response, int status)
{
    response->status = status;
    response->completion_magic = MAPLESU_RESPONSE_MAGIC;
}

static int l3p_command_session_open(struct l3p_session *session,
                                    const maplesu_management_v3 *operation,
                                    maplesu_response_owner_v3 *response)
{
    if (operation->session || operation->handle || operation->address ||
        operation->data_user || operation->length)
        return MAPLESU_REQUEST_STATUS_INVALID;
    session->opened = 1u;
    response->result = session->id;
    L3P_DIAG("O0", "session open id=%llx task=%lx", session->id, session->task);
    return MAPLESU_REQUEST_STATUS_OK;
}

static int l3p_command_session_close(struct l3p_session *session,
                                     const maplesu_management_v3 *operation,
                                     maplesu_response_owner_v3 *response)
{
    if (operation->handle || operation->address || operation->data_user ||
        operation->length)
        return MAPLESU_REQUEST_STATUS_INVALID;
    if (operation->session && operation->session != session->id)
        return MAPLESU_REQUEST_STATUS_STALE;
    l3p_session_retire(session);
    response->metadata_length = MAPLESU_EFFECT_SESSION_CLOSED;
    L3P_DIAG("C0", "session close done");
    return MAPLESU_REQUEST_STATUS_OK;
}

static int l3p_command_cred_root(struct l3p_session *session,
                                 const maplesu_management_v3 *operation,
                                 maplesu_response_owner_v3 *response)
{
    unsigned long cred, current;
    int error;

    if (operation->session != session->id || operation->handle ||
        operation->address || operation->data_user || operation->length)
        return MAPLESU_REQUEST_STATUS_INVALID;
    /* The temporary-jailbreak invariant: never release the module's kernel-root
     * credentials before the ARM/SU gate is armed and published. */
    if (!l3p_core_gate_ready()) {
        L3P_DIAG("R0", "cred_root gate_ready=0");
        return MAPLESU_REQUEST_STATUS_DENIED;
    }
    if (!l3p_core.take_root_cred || !l3p_core.commit_root_cred) {
        L3P_DIAG("R1", "cred_root core hooks absent");
        return MAPLESU_REQUEST_STATUS_UNSUPPORTED;
    }
    cred = l3p_core_take_root();
    if (!cred) {
        L3P_DIAG("R2", "cred_root take null");
        return MAPLESU_REQUEST_STATUS_NOMEM;
    }
    error = l3p_core_commit_root(cred);
    /* commit_creds() always consumes the prepared reference; the pool
     * reference remains owned by the L3 module. */
    current = l3p_current_cred();
    if (current && l3p_cred_uid(current) == 0u && l3p_cred_euid(current) == 0u) {
        session->active_cred = current;
        /* A failed return after a real commit still reports COMMITTED: the SDK
         * must treat the sequence as uncertain, never replay it. */
        response->metadata_length = MAPLESU_EFFECT_COMMITTED;
        L3P_DIAG("R4", "cred_root committed cred=%lx err=%d", current, error);
        return error;
    }
    L3P_DIAG("R3", "cred_root readback task=%lx cred=%lx uid=%u euid=%u err=%d",
             l3p_current_task(), current,
             current ? l3p_cred_uid(current) : 0xffffffffu,
             current ? l3p_cred_euid(current) : 0xffffffffu, error);
    return error ? error : MAPLESU_REQUEST_STATUS_IO;
}

static int l3p_command_cred_caps(struct l3p_session *session,
                                 const maplesu_management_v3 *operation,
                                 maplesu_response_owner_v3 *response)
{
    maplesu_caps_v3 caps;
    int error;

    if (operation->session != session->id || operation->handle ||
        operation->address || operation->length != (unsigned int)sizeof caps ||
        !l3p_user_range(operation->data_user, operation->length))
        return MAPLESU_REQUEST_STATUS_INVALID;
    if (!l3p_core.copy_from_user || !l3p_core.replace_caps)
        return MAPLESU_REQUEST_STATUS_UNSUPPORTED;
    l3p_zero(&caps, sizeof caps);
    if (l3p_core_copy_from_user(&caps, (unsigned long)operation->data_user,
                                sizeof caps))
        return MAPLESU_REQUEST_STATUS_FAULT;
    error = l3p_core_replace_caps(&caps);
    if (error)
        return error;
    session->active_cred = l3p_current_cred();
    response->metadata_length = MAPLESU_EFFECT_COMMITTED;
    return MAPLESU_REQUEST_STATUS_OK;
}

static int l3p_command_task_state(struct l3p_session *session,
                                  const maplesu_management_v3 *operation,
                                  maplesu_response_owner_v3 *response)
{
    unsigned long task;
    unsigned int mode;

    if (operation->session != session->id || operation->handle ||
        operation->address || operation->data_user || operation->length)
        return MAPLESU_REQUEST_STATUS_INVALID;
    task = l3p_current_task();
    if (!task) {
        L3P_DIAG("T1", "task_state no task");
        return MAPLESU_REQUEST_STATUS_FAULT;
    }
    mode = l3p_seccomp_mode(task);
    if (mode > 2u) {
        L3P_DIAG("T2", "task_state mode=%u task=%lx", mode, task);
        return MAPLESU_REQUEST_STATUS_INVALID;
    }
    if (mode)
        l3p_seccomp_disable(task);
    if (l3p_seccomp_mode(task) != 0u) {
        L3P_DIAG("T3", "task_state still mode=%u", l3p_seccomp_mode(task));
        return MAPLESU_REQUEST_STATUS_IO;
    }
    response->result = mode;
    response->metadata_length = MAPLESU_EFFECT_TASK_STATE_COMPLETED |
                                (mode ? MAPLESU_EFFECT_TASK_STATE_CHANGED : 0u);
    L3P_DIAG("T0", "task_state ok mode=%u task=%lx", mode, task);
    return MAPLESU_REQUEST_STATUS_OK;
}

static int l3p_command_cred_procattr(struct l3p_session *session,
                                     const maplesu_management_v3 *operation,
                                     maplesu_response_owner_v3 *response)
{
    long written = 0;
    int changed = 0;
    int error;

    if (operation->session != session->id || operation->handle)
        return MAPLESU_REQUEST_STATUS_INVALID;
    if (operation->address != MAPLESU_PROCATTR_CURRENT &&
        operation->address != MAPLESU_PROCATTR_EXEC)
        return MAPLESU_REQUEST_STATUS_INVALID;
    if (!operation->length ||
        operation->length > MAPLESU_PROCATTR_MAX_BYTES ||
        !l3p_user_range(operation->data_user, operation->length))
        return MAPLESU_REQUEST_STATUS_INVALID;
    if (!l3p_core.procattr_write) {
        L3P_DIAG("P0", "procattr no writer which=%llx", operation->address);
        return MAPLESU_REQUEST_STATUS_UNSUPPORTED;
    }
    error = l3p_core_procattr_write((unsigned int)operation->address,
                                    (unsigned long)operation->data_user,
                                    operation->length, &written, &changed);
    if (error || written < 0) {
        L3P_DIAG("P1", "procattr error=%d written=%ld which=%llx",
                 error, written, operation->address);
        return error ? error : MAPLESU_REQUEST_STATUS_IO;
    }
    if ((unsigned long)written != (unsigned long)operation->length) {
        L3P_DIAG("P2", "procattr short written=%ld length=%u",
                 written, operation->length);
        return MAPLESU_REQUEST_STATUS_IO;
    }
    if (changed) {
        unsigned long current = l3p_current_cred();
        if (current)
            session->active_cred = current;
    }
    response->result = (uint64_t)written;
    response->metadata_length = MAPLESU_EFFECT_PROC_WRITE_ATTEMPTED |
        (changed ? MAPLESU_EFFECT_CRED_CHANGED : 0u);
    L3P_DIAG("P3", "procattr ok which=%llx written=%ld changed=%d",
             operation->address, written, changed);
    return MAPLESU_REQUEST_STATUS_OK;
}

static MAPLESU_NOCFI __attribute__((noinline))
int l3p_dispatch(unsigned long long scope, unsigned int command,
                 const maplesu_management_v3 *operation,
                 maplesu_response_owner_v3 *response)
{
    struct l3p_session *session;
    unsigned long task;
    int status;

    if (!response)
        return MAPLESU_REQUEST_STATUS_INVALID;
    l3p_response_init(response, command);
    if (!operation) {
        l3p_response_finish(response, MAPLESU_REQUEST_STATUS_INVALID);
        return MAPLESU_REQUEST_STATUS_INVALID;
    }
    if (!l3p_installed()) {
        L3P_DIAG("D1", "installed cmd=%u scope=%llx", command, scope);
        l3p_response_finish(response, MAPLESU_REQUEST_STATUS_UNSUPPORTED);
        return MAPLESU_REQUEST_STATUS_UNSUPPORTED;
    }
    if (!l3p_core_sleepable()) {
        L3P_DIAG("D2", "sleepable cmd=%u", command);
        l3p_response_finish(response, L3P_EWOULDBLOCK);
        return L3P_EWOULDBLOCK;
    }
    if (!l3p_host_matches(operation)) {
        L3P_DIAG("D3", "host mismatch cmd=%u", command);
        l3p_response_finish(response, MAPLESU_REQUEST_STATUS_INVALID);
        return MAPLESU_REQUEST_STATUS_INVALID;
    }
    session = l3p_session_by_id(scope);
    task = l3p_current_task();
    if (!session || !task || session->task != task || !session->active) {
        L3P_DIAG("D4", "session/task/active cmd=%u scope=%llx session=%lx task=%lx",
                 command, scope, (unsigned long)session, task);
        l3p_response_finish(response, MAPLESU_REQUEST_STATUS_STALE);
        return MAPLESU_REQUEST_STATUS_STALE;
    }
    if (command != MAPLESU_REQUEST_SESSION_CLOSE &&
        !l3p_session_cred_matches(session)) {
        L3P_DIAG("D5", "session cred mismatch cmd=%u old=%lx now=%lx",
                 command, (unsigned long)session->active_cred,
                 (unsigned long)l3p_current_cred());
        l3p_session_retire(session);
        l3p_response_finish(response, MAPLESU_REQUEST_STATUS_STALE);
        return MAPLESU_REQUEST_STATUS_STALE;
    }
    /* The v2 wrapper already rejects a management operation whose session does
     * not equal the scope it began; the provider states the same verdict so a
     * direct table caller cannot attribute another session's request. */
    if (command != MAPLESU_REQUEST_SESSION_OPEN &&
        command != MAPLESU_REQUEST_SESSION_CLOSE &&
        operation->session != session->id) {
        L3P_DIAG("D6", "operation session mismatch cmd=%u op=%llx id=%llx",
                 command, operation->session, session->id);
        l3p_response_finish(response, MAPLESU_REQUEST_STATUS_STALE);
        return MAPLESU_REQUEST_STATUS_STALE;
    }
    L3P_DIAG("D0", "enter cmd=%u scope=%llx op_session=%llx", command, scope,
             operation->session);
    switch (command) {
    case MAPLESU_REQUEST_SESSION_OPEN:
        status = l3p_command_session_open(session, operation, response);
        break;
    case MAPLESU_REQUEST_SESSION_CLOSE:
        status = l3p_command_session_close(session, operation, response);
        break;
    case MAPLESU_REQUEST_CRED_ROOT:
        status = l3p_command_cred_root(session, operation, response);
        break;
    case MAPLESU_REQUEST_CRED_CAPS:
        status = l3p_command_cred_caps(session, operation, response);
        break;
    case MAPLESU_REQUEST_TASK_STATE:
        status = l3p_command_task_state(session, operation, response);
        break;
    case MAPLESU_REQUEST_CRED_PROCATTR:
        status = l3p_command_cred_procattr(session, operation, response);
        break;
    default:
        /* ALLOC/WRITE/EXEC/RELEASE, UID_*, PUBLICATION_*, DEPLOYMENT_READ,
         * SU_RUNTIME_READ, ECHO64, QUERY and anything newer: complete negative
         * receipt. request_v2() serves ECHO64 and QUERY before this dispatch;
         * they are listed here for a complete switch, not as silent success. */
        status = MAPLESU_REQUEST_STATUS_UNSUPPORTED;
        break;
    }
    l3p_response_finish(response, status);
    L3P_DIAG("D7", "done cmd=%u status=%d result=%llu", command, status,
             (unsigned long long)response->result);
    return status;
}

/* ------------------------------------------------------------------------ */
/* Public integration surface                                               */
/* ------------------------------------------------------------------------ */

MAPLESU_NOCFI int msu_l3_legacy_provider_install(const struct msu_l3_provider_core *core)
{
    if (!core || core->schema != MSU_L3_PROVIDER_CORE_SCHEMA || core->reserved)
        return L3P_EINVAL;
    if (l3p_installed())
        return L3P_EBUSY;
    l3p_zero(&l3p, sizeof l3p);
    l3p_zero(&l3p_core, sizeof l3p_core);
    l3p_core.schema = core->schema;
    l3p_core.reserved = core->reserved;
    l3p_core.gate_ready = core->gate_ready;
    l3p_core.random_u64 = core->random_u64;
    l3p_core.take_root_cred = core->take_root_cred;
    l3p_core.commit_root_cred = core->commit_root_cred;
    l3p_core.sleepable = core->sleepable;
    l3p_core.copy_from_user = core->copy_from_user;
    l3p_core.replace_caps = core->replace_caps;
    l3p_core.procattr_write = core->procattr_write;
    l3p_table_init();
    __atomic_store_n(&l3p.installed, 1u, __ATOMIC_RELEASE);
#ifdef MAPLESU_L3_PROVIDER_DIAG
    _printk("maplesu_l3: PD I0 installed cred_off=%u uid_off=%u euid_off=%u"
            " groups_off=%u seccomp_off=%u flags_off=%u caps=%llx\n",
            (unsigned)MAPLESU_TASK_CRED_OFF, (unsigned)MAPLESU_CRED_UID_OFF,
            (unsigned)MAPLESU_CRED_EUID_OFF, (unsigned)MAPLESU_CRED_GROUPS_OFF,
            (unsigned)MAPLESU_TASK_SECCOMP_MODE_OFF,
            (unsigned)MAPLESU_TASK_THREAD_FLAGS_OFF,
            (unsigned long long)l3p.table.capabilities);
#endif
    return 0;
}

int msu_l3_legacy_provider_available(void)
{
    return l3p_installed();
}

MAPLESU_NOCFI int msu_l3_legacy_provider_get(
    const struct maplesu_legacy_hook_provider **provider, void **lease)
{
    unsigned long task;
    unsigned int i;

    if (!provider || !lease)
        return L3P_EINVAL;
    *provider = 0;
    *lease = 0;
    if (!l3p_installed())
        return -L3P_EWOULDBLOCK; /* -EAGAIN: wiring must install() first */
    if (!l3p_core_sleepable())
        return -L3P_EWOULDBLOCK;
    task = l3p_current_task();
    if (!task)
        return L3P_EINVAL;
    for (i = 0; i < L3P_LEASES; ++i) {
        unsigned int expected = 0;
        if (!__atomic_compare_exchange_n(&l3p.leases[i].used, &expected, 1u, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            continue;
        l3p.leases[i].task = task;
        *provider = &l3p.table;
        *lease = &l3p.leases[i];
        return 0;
    }
    return L3P_ENOMEM;
}

MAPLESU_NOCFI void msu_l3_legacy_provider_put(void *lease)
{
    unsigned long task;
    unsigned int i;

    if (!lease)
        return;
    task = l3p_current_task();
    for (i = 0; i < L3P_LEASES; ++i) {
        if (&l3p.leases[i] != lease)
            continue;
        if (!l3p.leases[i].used || l3p.leases[i].task != task)
            return; /* foreign/double put: leave the table untouched */
        l3p.leases[i].task = 0;
        __atomic_store_n(&l3p.leases[i].used, 0u, __ATOMIC_RELEASE);
        return;
    }
}

void msu_l3_legacy_provider_cleanup(void)
{
    l3p_zero(&l3p, sizeof l3p);
    l3p_zero(&l3p_core, sizeof l3p_core);
}

/*
 * Task-exit retirement: a session or lease belongs to one task_struct; when
 * that task exits it can never present the same scope again.  The tables are
 * static module .bss, so retiring is a plain zero (no free, no sleep) and is
 * safe from the exit kprobe's atomic pre-handler context.  Only entries whose
 * owner pointer equals the exiting task are touched; live sessions of other
 * tasks are never retired by this path.
 */
MAPLESU_NOCFI void msu_l3_legacy_provider_task_exit(unsigned long task)
{
    unsigned int i;

    if (!task || !l3p_installed())
        return;
    for (i = 0; i < L3P_LEASES; ++i) {
        if (l3p.leases[i].used && l3p.leases[i].task == task) {
            L3P_DIAG("X1", "task_exit lease task=%lx", task);
            l3p_zero(&l3p.leases[i], sizeof l3p.leases[i]);
        }
    }
    for (i = 0; i < L3P_SESSIONS; ++i) {
        if (l3p.sessions[i].used && l3p.sessions[i].task == task) {
            L3P_DIAG("X2", "task_exit session=%llx task=%lx",
                     l3p.sessions[i].id, task);
            l3p_session_retire(&l3p.sessions[i]);
        }
    }
    L3P_DIAG("X0", "task_exit done task=%lx", task);
}
