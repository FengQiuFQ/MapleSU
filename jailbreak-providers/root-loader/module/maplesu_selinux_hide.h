/* SPDX-License-Identifier: GPL-3.0-only */
/* One-shot, process-context normalization of the SELinux status page.
 *
 * The status page is a notification counter, not the policy. The temporary
 * jailbreak opens its own enforcing window with /sys/fs/selinux/enforce writes
 * and closes it from the helper; those two native notifications advance the
 * sequence (4 -> 5/6) and a platform detector reports a modified status page.
 *
 * This backend does NOT hook kernel text: it installs no kprobe at all. The
 * sequence is normalized exactly once, from L3's existing authenticated control
 * dispatch, which already runs in normal syscall process context (the
 * `__arm64_sys_prctl` policy listener redirects into sleepable module code for
 * the boot SDK). No allocation, no mutex, no page write happens in a kprobe
 * handler or any atomic context.
 *
 * The normalization writes only the status-page sequence, and only when the page
 * already reports a settled enforcing state (enforcing == 1). It writes the
 * exact stock-initial pair the detector expects: 4 for a page that carries the
 * policy-load counter, 0 for the legacy late-created page. Version, enforcing,
 * policyload, deny_unknown and the policy itself are never written. Both switch
 * states produce the same page, so OFF/ON only record the user preference.
 *
 * A second, equally safe trigger exists for the case where the hide switch is
 * never touched: any other authenticated L3 control (boot SDK / policy) settles
 * the page once. The code is compiled out entirely with
 * MAPLESU_L3_STATUS_VIEW=0 for a diagnostic build with no status interaction.
 */
#include "../selinux_hide_abi.h"

#if !defined(MAPLESU_L3_STATUS_VIEW)
#define MAPLESU_L3_STATUS_VIEW 0
#endif

#if MAPLESU_L3_STATUS_VIEW >= 1
static u32 maplesu_status_available, maplesu_status_initialized;
static u32 maplesu_status_settled, maplesu_status_enabled;
static struct msu_selinux_hide maplesu_status_request;
static struct msu_selinux_anchors maplesu_status_anchors;
static struct msu_selinux_layout maplesu_status_layout;
static uptr maplesu_status_page_function;
static uptr maplesu_status_lock_address;
static struct msu_selinux_status *maplesu_status_live;
static long (*maplesu_copy_from_nofault)(void *, const void *, unsigned long);
static long (*maplesu_copy_to_nofault)(void *, const void *, unsigned long);
static void *(*maplesu_vm_map_ram)(void *, unsigned int, int);
static void (*maplesu_vm_unmap_ram)(void *, unsigned int);
static void (*maplesu_status_mutex_lock)(void *);
static void (*maplesu_status_mutex_unlock)(void *);

/* The page accessor changed from `f(struct selinux_state *)` to `f(void)` when
 * the state argument was removed. The ABI comes from the running image's own
 * prologue, never from a release string. */
static MAPLESU_NOCFI uptr maplesu_status_page(void)
{
    if (maplesu_status_layout.status_page_abi) {
        uptr (*page)(void *) = (void *)maplesu_status_page_function;
        return (uptr)page((void *)maplesu_selinux);
    } else {
        uptr (*page)(void) = (void *)maplesu_status_page_function;
        return (uptr)page();
    }
}

/* Map the real status page once. Only ever called from process-context control
 * dispatch, so vm_map_ram may take its internal mutex. */
static MAPLESU_NOCFI int maplesu_status_attach(void)
{
    uptr page;
    struct msu_selinux_status *live;
    if (__atomic_load_n(&maplesu_status_live, __ATOMIC_ACQUIRE)) return 0;
    page = maplesu_status_page();
    if (!page) return -12;
    live = maplesu_vm_map_ram(&page, 1, -1);
    if (!live) return -12;
    __atomic_store_n(&maplesu_status_live, live, __ATOMIC_RELEASE);
    return 0;
}

/* Publish a counter value with the seqlock order libselinux already expects:
 * odd marks an update in progress, the even target is the final state. Only the
 * sequence field changes; every other field keeps its live value. */
static MAPLESU_NOCFI void maplesu_status_store_sequence(
    struct msu_selinux_status *live, unsigned int sequence)
{
    __atomic_store_n(&live->sequence, sequence | 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    __atomic_store_n(&live->sequence, sequence, __ATOMIC_RELEASE);
}

/* One-shot normalization. The status mutex excludes the kernel's own writers,
 * so the page read here is a settled value: a leftover odd sequence is the
 * jailbreak window's last notification, not a live seqlock window. A page that
 * is already stock is not written at all. */
static MAPLESU_NOCFI int maplesu_status_normalize(int use_baseline)
{
    struct msu_selinux_status before;
    struct msu_selinux_status *live;
    unsigned int target, delta;
    int rc = 0;

    if (maplesu_status_attach()) return -12;
    live = __atomic_load_n(&maplesu_status_live, __ATOMIC_ACQUIRE);
    if (!live) return -12;
    if (maplesu_status_lock_address) maplesu_status_mutex_lock((void *)maplesu_status_lock_address);
    before = *live;
    if (before.version != 1 || before.deny_unknown > 1) {
        rc = -22;
    } else if (before.enforcing != 1) {
        /* The jailbreak window is still open; the caller retries after it
         * closes instead of hiding a permissive status. */
        rc = -11;
    } else if (use_baseline) {
        switch (maplesu_status_request.baseline_kind) {
        case MSU_STATUS_BASELINE_WINDOW:
            if (msu_status_window_delta(&maplesu_status_request, &before, &delta))
                target = maplesu_status_request.baseline.sequence;
            else
                rc = -22;
            break;
        case MSU_STATUS_BASELINE_SNAPSHOT:
            if (msu_status_baseline_settled(&maplesu_status_request.baseline, &before))
                target = maplesu_status_request.baseline.sequence;
            else if (maplesu_status_request.allow_default)
                target = msu_status_stock_sequence(before.policyload);
            else
                rc = -22;
            break;
        default: /* explicit normalized default: the live page stays the authority */
            target = msu_status_stock_sequence(before.policyload);
            break;
        }
    } else {
        target = msu_status_stock_sequence(before.policyload);
    }
    if (!rc) {
        if (before.sequence != target) maplesu_status_store_sequence(live, target);
        maplesu_status_request.before = before;
        maplesu_status_request.after = *live;
    }
    if (maplesu_status_lock_address) maplesu_status_mutex_unlock((void *)maplesu_status_lock_address);
    return rc;
}

/* Any authenticated L3 control (boot SDK / policy / status) settles the page
 * once if the jailbreak left it above the stock-initial counter. Fail-silent by
 * design: a diagnostic page that cannot be read must not break the control that
 * triggered this. */
static MAPLESU_NOCFI void maplesu_status_settle(void)
{
    struct msu_selinux_status before;
    struct msu_selinux_status *live;
    unsigned int target;

    if (!__atomic_load_n(&maplesu_status_available, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&maplesu_status_settled, __ATOMIC_ACQUIRE)) return;
    if (maplesu_status_attach()) return;
    live = __atomic_load_n(&maplesu_status_live, __ATOMIC_ACQUIRE);
    if (!live) return;
    if (maplesu_status_lock_address) maplesu_status_mutex_lock((void *)maplesu_status_lock_address);
    before = *live;
    if (before.version == 1 && before.enforcing == 1 && before.deny_unknown <= 1) {
        target = msu_status_stock_sequence(before.policyload);
        if (before.sequence != target) maplesu_status_store_sequence(live, target);
        __atomic_store_n(&maplesu_status_settled, 1u, __ATOMIC_RELEASE);
    }
    if (maplesu_status_lock_address) maplesu_status_mutex_unlock((void *)maplesu_status_lock_address);
}

static MAPLESU_NOCFI int maplesu_status_matches(const struct maplesu_pt_regs *args)
{
    return args && (u32)args->regs[0] == 4 &&
        (u32)args->regs[1] == MSU_STATUS_OP &&
        (u32)args->regs[2] == MSU_STATUS_TAG_LO &&
        (u32)args->regs[3] == MSU_STATUS_TAG_HI;
}

/* Runs from the existing process-context policy listener, never from a kprobe
 * handler. All waits and page writes below are therefore legal. */
static MAPLESU_NOCFI int maplesu_status_control(uptr user)
{
    struct msu_selinux_hide packet;
    struct msu_selinux_layout anchored;
    unsigned int version;
    int rc = 0;

    if (!__atomic_load_n(&maplesu_status_available, __ATOMIC_ACQUIRE) ||
        !maplesu_root_subject(maplesu_current_task())) return -1;
    if (!maplesu_copy_from_nofault || !maplesu_copy_to_nofault) return -1;
    if (maplesu_copy_from_nofault(&version, (const void *)user, sizeof(version)) ||
        version != MSU_STATUS_VERSION ||
        maplesu_copy_from_nofault(&packet, (const void *)user, sizeof(packet))) return -1;
    if (packet.version != MSU_STATUS_VERSION || packet.requested > 1 ||
        packet.baseline_kind > MSU_STATUS_BASELINE_DEFAULT || packet.allow_default > 1) return -1;
    if (packet.command == MSU_STATUS_QUERY) maplesu_status_settle();
    if (packet.command == MSU_STATUS_INITIALIZE) {
        if (!msu_status_layout_valid(&packet.layout)) rc = -22;
        else if (packet.layout.status_page_abi != maplesu_status_layout.status_page_abi) rc = -22;
        else if (maplesu_status_lock_address &&
            packet.layout.status_lock != maplesu_status_layout.status_lock) rc = -22;
        else if (packet.layout.source == MSU_STATUS_RUNTIME_ANCHORS &&
            (!msu_status_layout_from_anchors(&maplesu_status_anchors, packet.layout.page_bytes,
                                             &anchored) ||
             anchored.status_lock != packet.layout.status_lock ||
             anchored.status_page_abi != packet.layout.status_page_abi)) rc = -22;
        else {
            __builtin_memcpy_inline(&maplesu_status_request, &packet, sizeof(packet));
            rc = maplesu_status_normalize(1);
            if (!rc) {
                maplesu_status_initialized = 1;
                maplesu_status_enabled = packet.requested;
            }
        }
    } else if (packet.command == MSU_STATUS_SET) {
        if (!__atomic_load_n(&maplesu_status_initialized, __ATOMIC_ACQUIRE)) {
            rc = -11;
        } else {
            maplesu_status_request.requested = packet.requested;
            maplesu_status_enabled = packet.requested;
        }
    } else if (packet.command != MSU_STATUS_QUERY) {
        rc = -22;
    }
    packet.result = rc;
    packet.available = MSU_STATUS_AVAILABLE | MSU_STATUS_CAN_SET;
    packet.initialized = __atomic_load_n(&maplesu_status_initialized, __ATOMIC_ACQUIRE);
    packet.effective = packet.initialized && maplesu_status_enabled;
    packet.layout = maplesu_status_layout;
    if (packet.initialized) {
        packet.baseline = maplesu_status_request.baseline;
        packet.before = maplesu_status_request.before;
        packet.after = maplesu_status_request.after;
        packet.baseline_kind = maplesu_status_request.baseline_kind;
        packet.window_end = maplesu_status_request.window_end;
    }
    __builtin_memcpy_inline(&packet.anchors, &maplesu_status_anchors, sizeof(packet.anchors));
    packet.acknowledged = MSU_STATUS_ACK;
    (void)maplesu_copy_to_nofault((void *)user, &packet, sizeof(packet));
    return 0;
}

/* Everything after the prologue proof: record the verified layout and make the
 * control dispatch available. Kept separate from maplesu_status_init() so the
 * proof and the effect each have one entry (and one host-test seam). No page is
 * touched here. */
static MAPLESU_NOCFI void maplesu_status_install(const struct msu_selinux_layout *layout)
{
    maplesu_status_layout = *layout;
    maplesu_status_lock_address = layout->status_lock
        ? (uptr)maplesu_selinux + layout->status_lock : 0;
    __atomic_store_n(&maplesu_status_available, 1u, __ATOMIC_RELEASE);
    _printk(MAPLESU_TAG "SELinux status view ready (one-shot, abi=%u lock=%u, no text hook)\n",
            (unsigned)layout->status_page_abi, (unsigned)layout->status_lock);
}

/* Module-init: resolve the accessor and verify its prologue. No page is touched
 * and no kernel text is probed or patched here. */
static MAPLESU_NOCFI void maplesu_status_init(void)
{
    struct msu_selinux_layout layout;
    u32 index;

    maplesu_status_page_function = maplesu_sym("selinux_kernel_status_page");
    maplesu_vm_map_ram = (void *)maplesu_sym("vm_map_ram");
    maplesu_vm_unmap_ram = (void *)maplesu_sym("vm_unmap_ram");
    maplesu_copy_from_nofault = (void *)maplesu_sym("copy_from_user_nofault");
    maplesu_copy_to_nofault = (void *)maplesu_sym("copy_to_user_nofault");
    maplesu_status_mutex_lock = (void *)maplesu_sym("mutex_lock");
    maplesu_status_mutex_unlock = (void *)maplesu_sym("mutex_unlock");
    if (!maplesu_status_page_function || !maplesu_vm_map_ram || !maplesu_vm_unmap_ram ||
        !maplesu_copy_from_nofault || !maplesu_copy_to_nofault ||
        !maplesu_status_mutex_lock || !maplesu_status_mutex_unlock) goto unavailable;
    maplesu_status_anchors.page_function = maplesu_status_page_function;
    maplesu_status_anchors.mutex_lock = (uptr)maplesu_status_mutex_lock;
    maplesu_status_anchors.state = (uptr)maplesu_selinux;
    for (index = 0; index < MSU_STATUS_ANCHOR_WORDS; ++index)
        maplesu_status_anchors.page_code[index] =
            ((const volatile u32 *)maplesu_status_page_function)[index];
    if (!msu_status_layout_from_anchors(&maplesu_status_anchors, 4096, &layout))
        goto unavailable;
    if (!layout.status_lock) goto unavailable;
    /* The native accessor takes the state argument only on kernels whose page
     * function carries it; this backend needs the resolved object either way to
     * reach the status mutex. */
    if (!maplesu_selinux) goto unavailable;
    maplesu_status_install(&layout);
    return;
unavailable:
    __atomic_store_n(&maplesu_status_available, 0u, __ATOMIC_RELEASE);
    _printk(MAPLESU_TAG "SELinux status view unavailable\n");
}

static MAPLESU_NOCFI void maplesu_status_cleanup(void)
{
    struct msu_selinux_status *live = __atomic_load_n(&maplesu_status_live, __ATOMIC_ACQUIRE);
    __atomic_store_n(&maplesu_status_available, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&maplesu_status_initialized, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&maplesu_status_settled, 0u, __ATOMIC_RELEASE);
    if (live) maplesu_vm_unmap_ram(live, 1);
    __atomic_store_n(&maplesu_status_live, MAPLESU_NULL, __ATOMIC_RELEASE);
}
#else
/* Diagnostic build: no status-page interaction of any kind. */
#define MAPLESU_STATUS_STUB __attribute__((unused))
static MAPLESU_STATUS_STUB int maplesu_status_matches(const struct maplesu_pt_regs *args)
{
    (void)args;
    return 0;
}
static MAPLESU_STATUS_STUB int maplesu_status_control(uptr user)
{
    (void)user;
    return -MAPLESU_ENOSYS;
}
static MAPLESU_STATUS_STUB void maplesu_status_settle(void) { }
static MAPLESU_STATUS_STUB void maplesu_status_init(void)
{
    _printk(MAPLESU_TAG "SELinux status view disabled (diagnostic build, no status interaction)\n");
}
static MAPLESU_STATUS_STUB void maplesu_status_cleanup(void) { }
#endif
