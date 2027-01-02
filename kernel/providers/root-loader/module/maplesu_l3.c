/*
 * maplesu_l3 -- the kernel-side credential gate (ABI v4), entered through
 * per-task SYSCALL_TRACEPOINT (__tracepoint_sys_enter) + cold-path carrier.
 *
 * Architecture
 * ------------
 *   * Hot syscall entry points (`__arm64_sys_prctl`, `__arm64_sys_execve`,
 *     `__arm64_sys_execveat`, `__arm64_sys_setresuid`) carry ZERO kprobes and
 *     ZERO BRK instructions at all times.
 *   * `maplesu_l3_sys_enter` is registered on `__tracepoint_sys_enter` with
 *     `INT_MIN` priority so any external ftrace/perf/eBPF `sys_enter` listener
 *     runs first and sees untouched syscall numbers.
 *   * `TIF_SYSCALL_TRACEPOINT` is marked ONLY on tasks/threads whose UID is
 *     `0` (`init`, `zygote`, root helpers), `2000` (`adbd`/`shell`),
 *     `maplesu_owner_uid` (once armed), or in the Manager-published standard-SU
 *     allowlist (`msu_su_compat_uid_authorized`). Unprivileged third-party app
 *     children drop `TIF_SYSCALL_TRACEPOINT` immediately after `zygote`'s
 *     `setresuid` privilege drop inside `SpecializeCommon`, taking the fast
 *     `el0_svc_common` path with 0.0 ns overhead for the rest of their life.
 *   * Cold-path kprobes on `tracepoint_probe_register_prio`,
 *     `tracepoint_probe_register_prio_may_exist` and
 *     `tracepoint_probe_unregister` (0 hits/sec in normal operation) detect
 *     external `sys_enter`/`sys_exit` tracers and restore global
 *     `TIF_SYSCALL_TRACEPOINT` while an external tracer is attached.
 *   * `maplesu_l3_gate(const struct maplesu_pt_regs *argp)` handles `ARM`
 *     (op 0), `SU` (op 1), `APP_SU` (op 5) and `ORIGIN` (op 6) strictly
 *     read-only on the syscall frame (zero frame writes, unchanged native
 *     `PR_SET_DUMPABLE` return value).
 *   * Sleepable process-context work (`maplesu_policy_control`, `boot-sdk`
 *     `execve`/`execveat`/`setresuid`, and synchronous `avc_denied` kprobe
 *     enable/disable transitions) redirects through a single cold-path kprobe
 *     on `__arm64_sys_ni_syscall` (`MAPLESU_L3_NI_SCNO`), gated by a one-shot
 *     per-task redirect token so direct unredirected `syscall(295)` probes
 *     receive native `-ENOSYS` untouched.
 *   * `maplesu_avc_probe` (`avc_denied`) is disabled immediately on load via
 *     `disable_kprobe` (restoring the original instruction word: 0 BRK, 0.0 ns)
 *     and enabled only while at least one module-minted root credential or
 *     legacy SDK environment AVC bridge is active.
 */
#include "kernel_compat.h"

/*
 * The kernel's export table. `register_kprobe`/`unregister_kprobe` are
 * EXPORT_SYMBOL_GPL and `_printk` is the exported printk entry; these three are
 * the module's complete import set (L3-2).
 */
struct maplesu_l3_probe;
extern int register_kprobe(struct maplesu_l3_probe *probe);
extern void unregister_kprobe(struct maplesu_l3_probe *probe);
extern int _printk(const char *fmt, ...);

#define MAPLESU_TAG "maplesu_l3: "

/* ------------------------------------------------------------------------ */
/* ABI v4 -- fixed by the controller; not tunable per build.                 */
/* ------------------------------------------------------------------------ */

#define MAPLESU_L3_ABI_VERSION	4u
#define MAPLESU_L3_OPTION	4u	/* prctl option: PR_SET_DUMPABLE */
#define MAPLESU_L3_OP_ARM	0u	/* arg2 = 0: arm the gate */
#define MAPLESU_L3_OP_SU	1u	/* arg2 = 1: take one cred */
#define MAPLESU_L3_OP_APP_SU	5u	/* arg2 = 5: allowlisted app uid takes one */
#define MAPLESU_L3_APP_SU_TAG_LO	0x53555041u
#define MAPLESU_L3_APP_SU_TAG_HI	0x4d535533u

#define MAPLESU_L3_OP_ORIGIN	6u	/* arg2 = 6: claim the escaped caller uid */
#define MAPLESU_L3_ORIGIN_TAG_LO	0x4f524947u
#define MAPLESU_L3_ORIGIN_TAG_HI	0x2d33554du
#define MAPLESU_L3_ORIGIN_SLOTS	32u

#define MAPLESU_L3_MAGIC(arg3, arg4) \
	((((u32)(arg3)) | ((u32)(arg4))) != 0u)
#define MAPLESU_L3_TOKEN(arg3, arg4) \
	((((u64)(arg4)) << 32) | (((u64)(arg3)) & 0xffffffffu))

#define MAPLESU_L3_POOL		64u

#define MAPLESU_L3_OWNER_MIN	10000u
#define MAPLESU_L3_OWNER_MAX	2147483648u
#define MAPLESU_L3_APPID_VALID(u) \
	((((u32)(u) % 100000u) >= 10000u) && (((u32)(u) % 100000u) <= 19999u))

/*
 * The target prctl syscall symbol and the single cold-path process-context
 * carrier symbol. `__arm64_sys_prctl` is never kprobed; it is resolved for
 * ABI verification and native passthrough after cold-path AVC state sync.
 */
#define MAPLESU_L3_SYMBOL	"__arm64_sys_prctl"
#define MAPLESU_L3_CARRIER_SYMBOL	"__arm64_sys_ni_syscall"

/* Fixed AArch64 asm-generic/unistd.h syscall numbers. */
#define MAPLESU_NR_SETRESUID	147L
#define MAPLESU_NR_PRCTL	167L
#define MAPLESU_NR_GETUID	174L
#define MAPLESU_NR_EXECVE	221L
#define MAPLESU_NR_EXECVEAT	281L

/* INT_MIN tracepoint priority: run after any external sys_enter listener. */
#define MAPLESU_TP_PRIO_MIN	(-2147483647 - 1)

/* errno values from asm-generic (the kernel's numbering, not the host CRT's). */
#define MAPLESU_EPERM		1
#define MAPLESU_ENOENT		2
#define MAPLESU_EIO		5
#define MAPLESU_ENOMEM		12
#define MAPLESU_ENOSYS		38

#define MAPLESU_CRED_NULL	0
#define MAPLESU_CRED_INIT_TASK	1

#define MAPLESU_KERNEL_VA_MIN	0xFFFF000000000000UL

static inline uptr maplesu_untag_va(uptr addr)
{
	/* ARM64 TBI / Hardware MTE (CONFIG_KASAN_HW_TAGS=y) tags kernel slab pointers
	 * in bits [63:56] (0xF0..0xFE) while bit 55 remains 1 for TTBR1 addresses. */
	if (addr & (1ULL << 55))
		return addr | (0xffULL << 56);
	return addr;
}

static inline int maplesu_is_kernel_va(uptr addr)
{
	return addr != 0 && maplesu_untag_va(addr) >= MAPLESU_KERNEL_VA_MIN;
}

#ifndef MAPLESU_L3_PRE_KCFI_ID
#error "MAPLESU_L3_PRE_KCFI_ID must be injected from the reference TU (build_root_module.py)"
#endif
#ifndef MAPLESU_L3_TRACE_ENTER_KCFI_ID
#error "MAPLESU_L3_TRACE_ENTER_KCFI_ID must be injected from the image (build_root_module.py)"
#endif
#ifndef MAPLESU_L3_NI_SCNO
#error "MAPLESU_L3_NI_SCNO must be injected from the image (build_root_module.py)"
#endif
#ifndef MAPLESU_TIF_SYSCALL_TP_MASK
#error "MAPLESU_TIF_SYSCALL_TP_MASK must be injected from the image (build_root_module.py)"
#endif
#ifndef MAPLESU_TP_FUNCS_OFF
#error "MAPLESU_TP_FUNCS_OFF must be injected from the image (build_root_module.py)"
#endif
#ifndef MAPLESU_TASK_TASKS_OFF
#error "MAPLESU_TASK_TASKS_OFF must be injected from the image (build_root_module.py)"
#endif
#ifndef MAPLESU_TASK_SIGNAL_OFF
#error "MAPLESU_TASK_SIGNAL_OFF must be injected from the image (build_root_module.py)"
#endif
#ifndef MAPLESU_SIGNAL_THREAD_HEAD_OFF
#error "MAPLESU_SIGNAL_THREAD_HEAD_OFF must be injected from the image (build_root_module.py)"
#endif
#ifndef MAPLESU_TASK_THREAD_NODE_OFF
#error "MAPLESU_TASK_THREAD_NODE_OFF must be injected from the image (build_root_module.py)"
#endif
#ifndef MAPLESU_L3_KPROBE_SIZE
#define MAPLESU_L3_KPROBE_SIZE 0x80
#endif
#ifndef MAPLESU_CRED_SOURCE
#error "MAPLESU_CRED_SOURCE must be injected from the image (build_root_module.py)"
#endif

#if MAPLESU_CRED_SOURCE != MAPLESU_CRED_NULL && \
	MAPLESU_CRED_SOURCE != MAPLESU_CRED_INIT_TASK
#error "MAPLESU_CRED_SOURCE is 0 (NULL) or 1 (init_task); nothing else is defined"
#endif

#if MAPLESU_CRED_SOURCE == MAPLESU_CRED_NULL
#define MAPLESU_CRED_SOURCE_UNRESOLVED(source)	0
#else
#define MAPLESU_CRED_SOURCE_UNRESOLVED(source)	((source) == 0)
#endif

/* ------------------------------------------------------------------------ */
/* Kernel callback types and struct kprobe shim.                             */
/* ------------------------------------------------------------------------ */

struct kprobe;
struct pt_regs;

typedef int (*maplesu_l3_pre_handler_fn)(struct kprobe *p, struct pt_regs *regs);

struct maplesu_l3_probe {
	u8 hlist[0x10];           /* +0x00 struct hlist_node */
	u8 list[0x10];            /* +0x10 struct list_head */
	uptr nmissed;             /* +0x20 unsigned long nmissed */
	uptr addr;                /* +0x28 kprobe_opcode_t *addr, set by the kernel */
	const char *symbol_name;  /* +0x30 const char *symbol_name */
	u32 offset;               /* +0x38 unsigned int offset */
	u32 pad_3c;               /* +0x3c */
	maplesu_l3_pre_handler_fn pre_handler;  /* +0x40 kprobe_pre_handler_t */
	u8 post_handler[8];       /* +0x48 kprobe_post_handler_t (NULL) */
	u8 tail[MAPLESU_L3_KPROBE_SIZE - 0x50]; /* +0x50 opcode/ainsn/flags */
};

_Static_assert(sizeof(struct maplesu_l3_probe) == MAPLESU_L3_KPROBE_SIZE,
	       "struct kprobe must be MAPLESU_L3_KPROBE_SIZE bytes");
_Static_assert(__builtin_offsetof(struct maplesu_l3_probe, addr) == 0x28,
	       "kprobe.addr must be at +0x28");
_Static_assert(__builtin_offsetof(struct maplesu_l3_probe, symbol_name) == 0x30,
	       "kprobe.symbol_name must be at +0x30");
_Static_assert(__builtin_offsetof(struct maplesu_l3_probe, pre_handler) == 0x40,
	       "kprobe.pre_handler must be at +0x40 (BTF)");

/* ------------------------------------------------------------------------ */
/* Kernel function types called through runtime-resolved addresses.          */
/* ------------------------------------------------------------------------ */

typedef unsigned long (*maplesu_kallsyms_lookup_name_fn)(const char *name);
typedef void *(*maplesu_prepare_kernel_cred_fn)(void *daemon);
typedef int (*maplesu_commit_creds_fn)(void *cred);
typedef void (*maplesu_put_cred_fn)(const void *cred);
typedef long (*maplesu_getuid_fn)(const struct maplesu_pt_regs *regs);
typedef long (*maplesu_syscall_fn)(const struct maplesu_pt_regs *regs);
typedef int (*maplesu_tp_reg_prio_fn)(void *tp, void *probe, void *data, int prio);
typedef int (*maplesu_tp_unreg_fn)(void *tp, void *probe, void *data);
typedef void (*maplesu_void_fn)(void);
typedef int (*maplesu_kp_toggle_fn)(struct maplesu_l3_probe *kp);

/* ------------------------------------------------------------------------ */
/* Resident .bss state.                                                      */
/* ------------------------------------------------------------------------ */

static maplesu_kallsyms_lookup_name_fn maplesu_lookup;
static maplesu_prepare_kernel_cred_fn maplesu_prepare;
static maplesu_commit_creds_fn maplesu_commit;
static maplesu_put_cred_fn maplesu_put;
static maplesu_put_cred_fn maplesu_put_final;
static maplesu_getuid_fn maplesu_getuid;
static maplesu_syscall_fn maplesu_orig_prctl;
static struct maplesu_selinux_state *maplesu_selinux;
static uptr maplesu_init_task;

/* Tracepoint & cold-path kprobe runtime pointers. */
static void *maplesu_tp_sys_enter;
static void *maplesu_tp_sys_exit;
static maplesu_tp_reg_prio_fn maplesu_tp_reg_prio;
static maplesu_tp_unreg_fn maplesu_tp_unreg;
static maplesu_void_fn maplesu_rcu_lock_fn;
static maplesu_void_fn maplesu_rcu_unlock_fn;
static maplesu_void_fn maplesu_rcu_barrier_fn;
static maplesu_kp_toggle_fn maplesu_disable_kp_fn;
static maplesu_kp_toggle_fn maplesu_enable_kp_fn;
static long (*maplesu_copy_from_kernel)(void *dst, const void *src, unsigned long size);
static uptr maplesu_tp_registered_fn;

/* Static .bss probe objects: aligned to 256 bytes so each 128-byte struct kprobe has
 * 128 bytes of zeroed tail padding against OEM struct kprobe growth while preserving
 * exact ELF symbol sizes for the ABI verification gate. */
static struct maplesu_l3_probe maplesu_ni_probe __attribute__((aligned(256)));
static struct maplesu_l3_probe maplesu_avc_probe __attribute__((aligned(256)));
static struct maplesu_l3_probe maplesu_tp_reg_probe __attribute__((aligned(256)));
static struct maplesu_l3_probe maplesu_tp_reg_exist_probe __attribute__((aligned(256)));
static struct maplesu_l3_probe maplesu_tp_unreg_probe __attribute__((aligned(256)));

static u32 maplesu_ni_registered;
static u32 maplesu_tp_enter_registered;
static u32 maplesu_tp_reg_registered;
static u32 maplesu_tp_reg_exist_registered;
static u32 maplesu_tp_unreg_registered;
static u32 maplesu_tp_shared_override;
static u32 maplesu_tp_recheck_needed;
static u32 maplesu_tp_layout_ok;

static u32 maplesu_avc_registered;
static u32 maplesu_avc_enabled;
static u32 maplesu_avc_enabling;
static u32 maplesu_avc_disabling;
static u32 maplesu_avc_disable_busy;

static uptr maplesu_groups;
static u32 maplesu_groups_base_refs;
static void *(*maplesu_groups_alloc)(int count);
static void (*maplesu_groups_free)(void *groups);
static void (*maplesu_set_groups)(void *cred, void *groups);
static u32 maplesu_registered;

static u32 maplesu_armed;
static u32 maplesu_ready;
static u64 maplesu_token;
static u32 maplesu_owner_uid;
static u32 maplesu_pool_count;
static u32 maplesu_pool_cursor;
static uptr maplesu_pool[MAPLESU_L3_POOL];
static uptr maplesu_cred_source;

static u32 maplesu_arm_denied;
static u32 maplesu_su_denied;
#ifdef MAPLESU_L3_BOOT_SDK
static u32 maplesu_origin_denied;
#endif

/* One-shot per-task redirect tokens for the __arm64_sys_ni_syscall carrier. */
#define MAPLESU_NI_SLOTS		32u
#define MAPLESU_NI_NONE			0u
#define MAPLESU_NI_POLICY_CONTROL	1u
#define MAPLESU_NI_SDK_EXECVE		2u
#define MAPLESU_NI_SDK_EXECVEAT		3u
#define MAPLESU_NI_SDK_SETRESUID	4u
#define MAPLESU_NI_AVC_SYNC_PRCTL	5u
#define MAPLESU_NI_AVC_SYNC_GETUID	6u

struct maplesu_ni_token {
	uptr task;
	u32 orig_scno;
	u32 kind;
};
static struct maplesu_ni_token maplesu_ni_tokens[MAPLESU_NI_SLOTS];
static u32 maplesu_ni_cursor;

#if MAPLESU_L3_IDENTITY_HIDE
typedef void (*maplesu_mutex_fn)(void *lock);
typedef void (*maplesu_kobject_del_fn)(void *kobj);
static void *maplesu_module_mutex;
static maplesu_mutex_fn maplesu_module_lock;
static maplesu_mutex_fn maplesu_module_unlock;
static maplesu_kobject_del_fn maplesu_kobject_del;
extern unsigned char __this_module[];
#endif

/* Global kernel-checked callbacks: keep prototypes exact so prefixes match. */
void maplesu_l3_sys_enter(void *data, struct pt_regs *regs, long id);
int maplesu_ni_pre(struct kprobe *p, struct pt_regs *regs);
int maplesu_avc_pre(struct kprobe *p, struct pt_regs *regs);
int maplesu_tp_reg_pre(struct kprobe *p, struct pt_regs *regs);
int maplesu_tp_unreg_pre(struct kprobe *p, struct pt_regs *regs);

/* Forward declarations. */
static void maplesu_avc_ensure_enabled(void);
static void maplesu_avc_sync(void);
void msu_l3_refresh_task_marks(void);

/* ------------------------------------------------------------------------ */
/* Runtime lookup and MAPLESU_NOCFI kernel call wrappers.                    */
/* ------------------------------------------------------------------------ */

static MAPLESU_NOCFI __attribute__((noinline)) uptr maplesu_sym(const char *name)
{
	if (maplesu_lookup == MAPLESU_NULL)
		return 0;
	return maplesu_lookup(name);
}

static MAPLESU_NOCFI __attribute__((noinline))
u32 maplesu_caller_uid(const struct maplesu_pt_regs *frame)
{
	maplesu_getuid_fn getuid = (maplesu_getuid_fn)(void *)maplesu_getuid;

	if (getuid == MAPLESU_NULL)
		return 0xffffffffu;
	return (u32)(getuid(frame) & 0xffffffffL);
}

static MAPLESU_NOCFI __attribute__((noinline))
long maplesu_call_orig_prctl(const struct maplesu_pt_regs *frame)
{
	maplesu_syscall_fn fn = (maplesu_syscall_fn)(void *)maplesu_orig_prctl;

	if (fn == MAPLESU_NULL)
		return -MAPLESU_ENOSYS;
	return fn(frame);
}

static MAPLESU_NOCFI __attribute__((noinline))
long maplesu_call_orig_getuid(const struct maplesu_pt_regs *frame)
{
	maplesu_getuid_fn fn = (maplesu_getuid_fn)(void *)maplesu_getuid;

	if (fn == MAPLESU_NULL)
		return -MAPLESU_ENOSYS;
	return fn(frame);
}

static MAPLESU_NOCFI __attribute__((noinline)) void maplesu_handover(uptr cred)
{
	maplesu_commit_creds_fn commit =
		(maplesu_commit_creds_fn)(void *)maplesu_commit;

	if (commit != MAPLESU_NULL && cred != 0)
		commit((void *)cred);
}

static MAPLESU_NOCFI __attribute__((noinline)) void maplesu_rcu_lock(void)
{
	if (maplesu_rcu_lock_fn != MAPLESU_NULL)
		maplesu_rcu_lock_fn();
}

static MAPLESU_NOCFI __attribute__((noinline)) void maplesu_rcu_unlock(void)
{
	if (maplesu_rcu_unlock_fn != MAPLESU_NULL)
		maplesu_rcu_unlock_fn();
}

static MAPLESU_NOCFI __attribute__((noinline)) void maplesu_rcu_barrier_wait(void)
{
	if (maplesu_rcu_barrier_fn != MAPLESU_NULL)
		maplesu_rcu_barrier_fn();
}

static MAPLESU_NOCFI __attribute__((noinline))
int maplesu_call_tp_reg_prio(void *tp, void *probe, void *data, int prio)
{
	if (maplesu_tp_reg_prio == MAPLESU_NULL)
		return -MAPLESU_ENOSYS;
	return maplesu_tp_reg_prio(tp, probe, data, prio);
}

static MAPLESU_NOCFI __attribute__((noinline))
int maplesu_call_tp_unreg(void *tp, void *probe, void *data)
{
	if (maplesu_tp_unreg == MAPLESU_NULL)
		return -MAPLESU_ENOSYS;
	return maplesu_tp_unreg(tp, probe, data);
}

static MAPLESU_NOCFI __attribute__((noinline))
int maplesu_kp_disable(struct maplesu_l3_probe *kp)
{
	if (maplesu_disable_kp_fn == MAPLESU_NULL)
		return -MAPLESU_ENOSYS;
	return maplesu_disable_kp_fn(kp);
}

static MAPLESU_NOCFI __attribute__((noinline))
int maplesu_kp_enable(struct maplesu_l3_probe *kp)
{
	if (maplesu_enable_kp_fn == MAPLESU_NULL)
		return -MAPLESU_ENOSYS;
	return maplesu_enable_kp_fn(kp);
}

static uptr maplesu_pool_take(void)
{
#if MAPLESU_CRED_USAGE_SIZE == 8
	typedef u64 maplesu_cred_ref_t;
#elif MAPLESU_CRED_USAGE_SIZE == 4
	typedef u32 maplesu_cred_ref_t;
#else
#error "cred.usage must be measured as a 32-bit or 64-bit atomic"
#endif
	u32 count = __atomic_load_n(&maplesu_pool_count, __ATOMIC_ACQUIRE);
	uptr cred;
	if (count == 0)
		return 0;
	cred = maplesu_pool[__atomic_fetch_add(&maplesu_pool_cursor, 1u,
					    __ATOMIC_RELAXED) % count];
	__atomic_add_fetch((maplesu_cred_ref_t *)(cred + MAPLESU_CRED_USAGE_OFF),
			   1u, __ATOMIC_RELAXED);
	return cred;
}

#ifdef MAPLESU_L3_LEGACY_PROVIDER
int msu_l3_provider_gate_ready(void)
{
	return __atomic_load_n(&maplesu_ready, __ATOMIC_ACQUIRE) &&
	       __atomic_load_n(&maplesu_armed, __ATOMIC_ACQUIRE);
}

unsigned long msu_l3_provider_take_root_cred(void)
{
	uptr cred = maplesu_pool_take();
	if (cred)
		maplesu_avc_ensure_enabled();
	return (unsigned long)cred;
}

int msu_l3_provider_commit_root_cred(unsigned long cred)
{
	maplesu_handover((uptr)cred);
	return 0;
}
#endif

#ifndef MAPLESU_LEGACY_CFI
static u32 maplesu_callback_prefix(const void *fn)
{
	const volatile u32 *slot =
		(const volatile u32 *)((const u8 *)fn - 4);

	return *slot;
}
#endif

static __attribute__((noinline)) int maplesu_deny(u32 *seen, u32 op, int err,
						  u32 uid)
{
	(void)op;
	(void)err;
	(void)uid;
	(void)__atomic_exchange_n(seen, 1u, __ATOMIC_RELAXED);
	return 0;
}

static uptr maplesu_current_task(void)
{
	uptr task;
	__asm__ volatile("mrs %0, sp_el0" : "=r"(task));
	return task;
}

static int maplesu_root_subject(uptr task)
{
	uptr cred;
	if (!__atomic_load_n(&maplesu_ready, __ATOMIC_ACQUIRE) ||
	    !maplesu_groups || !maplesu_is_kernel_va(task))
		return 0;
	cred = *(const volatile uptr *)(task + MAPLESU_TASK_CRED_OFF);
	if (!maplesu_is_kernel_va(cred))
		return 0;
	return *(const volatile u32 *)(cred + MAPLESU_CRED_UID_OFF) == 0 &&
	       *(const volatile u32 *)(cred + MAPLESU_CRED_EUID_OFF) == 0 &&
	       *(const volatile uptr *)(cred + MAPLESU_CRED_GROUPS_OFF) == maplesu_groups;
}

static void maplesu_root_seccomp_disable(void)
{
	uptr task = maplesu_current_task();
	if (!maplesu_root_subject(task))
		return;
	__atomic_store_n((u32 *)(task + MAPLESU_TASK_SECCOMP_MODE_OFF),
			 0u, __ATOMIC_RELAXED);
	__atomic_fetch_and((u64 *)(task + MAPLESU_TASK_THREAD_FLAGS_OFF),
			   ~((u64)MAPLESU_TIF_SECCOMP_MASK), __ATOMIC_RELEASE);
}

#ifdef MAPLESU_L3_BOOT_SDK
static void *(*maplesu_prepare_creds)(void);
static MAPLESU_NOCFI int maplesu_sdk_root_handover(void)
{
	uptr task = maplesu_current_task();
	uptr cred = *(const volatile uptr *)(task + MAPLESU_TASK_CRED_OFF);
	void *next;
	if (*(const volatile u32 *)(cred + MAPLESU_CRED_UID_OFF) != 0 ||
	    *(const volatile u32 *)(cred + MAPLESU_CRED_EUID_OFF) != 0)
		return 0;
	if (!__atomic_load_n(&maplesu_ready, __ATOMIC_ACQUIRE) || !maplesu_groups)
		return -MAPLESU_EPERM;
	if (!maplesu_root_subject(task)) {
		next = maplesu_prepare_creds();
		if (!next)
			return -MAPLESU_ENOMEM;
		maplesu_set_groups(next, (void *)maplesu_groups);
		maplesu_commit(next);
	}
	maplesu_avc_ensure_enabled();
	maplesu_root_seccomp_disable();
	return 0;
}

struct maplesu_l3_su_origin {
	uptr task;
	u32 uid;
	u32 used;
};
static struct maplesu_l3_su_origin maplesu_su_origins[MAPLESU_L3_ORIGIN_SLOTS];
static u32 maplesu_su_origin_cursor;
static long (*maplesu_copy_out)(void *, const void *, unsigned long);

static MAPLESU_NOCFI int maplesu_module_root_cred(uptr task)
{
	uptr cred;
	if (!maplesu_groups || !maplesu_is_kernel_va(task))
		return 0;
	cred = *(const volatile uptr *)(task + MAPLESU_TASK_CRED_OFF);
	if (!maplesu_is_kernel_va(cred))
		return 0;
	return *(const volatile u32 *)(cred + MAPLESU_CRED_UID_OFF) == 0 &&
	       *(const volatile u32 *)(cred + MAPLESU_CRED_EUID_OFF) == 0 &&
	       *(const volatile uptr *)(cred + MAPLESU_CRED_GROUPS_OFF) == maplesu_groups;
}

static void maplesu_escape_seccomp_disable(uptr task)
{
	if (!maplesu_module_root_cred(task))
		return;
	__atomic_store_n((u32 *)(task + MAPLESU_TASK_SECCOMP_MODE_OFF),
			 0u, __ATOMIC_RELAXED);
	__atomic_fetch_and((u64 *)(task + MAPLESU_TASK_THREAD_FLAGS_OFF),
			   ~((u64)MAPLESU_TIF_SECCOMP_MASK), __ATOMIC_RELEASE);
}

static void maplesu_su_origin_store(uptr task, u32 uid)
{
	u32 base = __atomic_fetch_add(&maplesu_su_origin_cursor, 1u,
				      __ATOMIC_RELAXED) % MAPLESU_L3_ORIGIN_SLOTS;
	u32 i, slot = base;
	for (i = 0; i < MAPLESU_L3_ORIGIN_SLOTS; ++i) {
		u32 cand = (base + i) % MAPLESU_L3_ORIGIN_SLOTS;
		if (__atomic_load_n(&maplesu_su_origins[cand].used,
				    __ATOMIC_ACQUIRE) == 0u) {
			slot = cand;
			break;
		}
	}
	__atomic_store_n(&maplesu_su_origins[slot].used, 0u, __ATOMIC_RELAXED);
	maplesu_su_origins[slot].task = task;
	maplesu_su_origins[slot].uid = uid;
	__atomic_store_n(&maplesu_su_origins[slot].used, 1u, __ATOMIC_RELEASE);
}

static void maplesu_su_origin_clear(uptr task)
{
	u32 slot;
	uptr target = maplesu_untag_va(task);
	if (!target)
		return;
	for (slot = 0; slot < MAPLESU_L3_ORIGIN_SLOTS; ++slot) {
		if (__atomic_load_n(&maplesu_su_origins[slot].used,
				    __ATOMIC_ACQUIRE) &&
		    maplesu_untag_va(maplesu_su_origins[slot].task) == target) {
			__atomic_store_n(&maplesu_su_origins[slot].used, 0u,
					 __ATOMIC_RELEASE);
			maplesu_su_origins[slot].task = 0;
			maplesu_su_origins[slot].uid = 0;
		}
	}
}

static int maplesu_su_origin_claim(uptr task, u32 *uid)
{
	u32 slot;
	uptr target = maplesu_untag_va(task);
	if (!target || !uid)
		return -1;
	for (slot = 0; slot < MAPLESU_L3_ORIGIN_SLOTS; ++slot) {
		if (!__atomic_load_n(&maplesu_su_origins[slot].used,
				     __ATOMIC_ACQUIRE))
			continue;
		if (maplesu_untag_va(maplesu_su_origins[slot].task) != target)
			continue;
		*uid = maplesu_su_origins[slot].uid;
		__atomic_store_n(&maplesu_su_origins[slot].used, 0u,
				 __ATOMIC_RELEASE);
		maplesu_su_origins[slot].task = 0;
		maplesu_su_origins[slot].uid = 0;
		return 0;
	}
	return -1;
}

static void maplesu_su_origin_retire(void)
{
	u32 slot;
	for (slot = 0; slot < MAPLESU_L3_ORIGIN_SLOTS; ++slot) {
		__atomic_store_n(&maplesu_su_origins[slot].used, 0u,
				 __ATOMIC_RELEASE);
		maplesu_su_origins[slot].task = 0;
		maplesu_su_origins[slot].uid = 0;
	}
}

int msu_l3_su_escape_begin(void)
{
	uptr task = maplesu_current_task();
	uptr cred;
	uptr root;
	u32 uid;

	if (!maplesu_is_kernel_va(task))
		return 0;
	cred = *(const volatile uptr *)(task + MAPLESU_TASK_CRED_OFF);
	if (!maplesu_is_kernel_va(cred))
		return 0;
	uid = *(const volatile u32 *)(cred + MAPLESU_CRED_UID_OFF);
	if (uid < MAPLESU_L3_OWNER_MIN || uid >= MAPLESU_L3_OWNER_MAX ||
	    !MAPLESU_L3_APPID_VALID(uid))
		return 0;
	root = maplesu_pool_take();
	if (!root)
		return 0;
	maplesu_avc_ensure_enabled();
	maplesu_handover(root);
	maplesu_escape_seccomp_disable(task);
	maplesu_su_origin_store(task, uid);
	return 1;
}

void msu_l3_su_escape_abort(void)
{
	maplesu_su_origin_clear(maplesu_current_task());
}

static MAPLESU_NOCFI __attribute__((noinline))
int maplesu_origin_uid_write(uptr destination, const u32 *uid)
{
	uptr untagged;
	if (!maplesu_copy_out || !destination)
		return -1;
	if (maplesu_copy_out((void *)destination, uid, sizeof *uid) == 0)
		return 0;
	untagged = (destination & (1ULL << 55)) ? destination : (destination & ~(0xffULL << 56));
	if (untagged != destination && untagged != 0)
		return maplesu_copy_out((void *)untagged, uid, sizeof *uid) ? -1 : 0;
	return -1;
}
#endif

/* ------------------------------------------------------------------------ */
/* Root-subject SELinux AVC return gate + on-demand kprobe toggle.           */
/* ------------------------------------------------------------------------ */

#ifdef MAPLESU_L3_BOOT_SDK
extern int msu_boot_sdk_avc_redirect(struct pt_regs *);
#endif
__attribute__((noinline))
int maplesu_avc_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct maplesu_pt_regs *result;
	(void)p;
	if (regs == MAPLESU_NULL)
		return 0;
	if (!maplesu_root_subject(maplesu_current_task())) {
#ifdef MAPLESU_L3_BOOT_SDK
		return msu_boot_sdk_avc_redirect(regs);
#else
		return 0;
#endif
	}
	result = (struct maplesu_pt_regs *)(void *)regs;
	result->regs[0] = 0;
	result->pc = result->regs[30];
	result->pstate &= ~0x00000c00ULL;
	return 1;
}

static MAPLESU_NOCFI void maplesu_groups_release(void)
{
	uptr groups = maplesu_groups;
	if (groups && __atomic_sub_fetch((u32 *)(groups + MAPLESU_GROUP_USAGE_OFF),
					1u, __ATOMIC_ACQ_REL) == 0)
		maplesu_groups_free((void *)groups);
	maplesu_groups = 0;
	maplesu_groups_base_refs = 0;
}

#include "maplesu_selinux_hide.h"
#include "maplesu_policy_control.h"

#ifndef MAPLESU_DIAG_NO_APP_SU
#ifdef MAPLESU_L3_BOOT_SDK
extern int msu_su_compat_uid_authorized(unsigned int uid);
#else
static int msu_su_compat_uid_authorized(unsigned int uid)
{
	(void)uid;
	return 0;
}
#endif
#endif /* !MAPLESU_DIAG_NO_APP_SU */

static int maplesu_any_root_cred_live(void)
{
#if MAPLESU_CRED_USAGE_SIZE == 8
	typedef u64 maplesu_cred_ref_t;
#elif MAPLESU_CRED_USAGE_SIZE == 4
	typedef u32 maplesu_cred_ref_t;
#endif
	u32 count = __atomic_load_n(&maplesu_pool_count, __ATOMIC_ACQUIRE);
	u32 idx;
	uptr groups = maplesu_groups;

	if (!__atomic_load_n(&maplesu_ready, __ATOMIC_ACQUIRE) ||
	    !groups || count == 0)
		return 0;
	if (__atomic_load_n((const u32 *)(groups + MAPLESU_GROUP_USAGE_OFF),
			    __ATOMIC_ACQUIRE) > maplesu_groups_base_refs)
		return 1;
	for (idx = 0; idx < count; ++idx) {
		uptr cred = maplesu_pool[idx];
		if (cred &&
		    __atomic_load_n((const maplesu_cred_ref_t *)(cred + MAPLESU_CRED_USAGE_OFF),
				    __ATOMIC_ACQUIRE) > 1u)
			return 1;
	}
	return 0;
}

static int maplesu_avc_should_enable(void)
{
	if (!maplesu_avc_registered)
		return 0;
	if (__atomic_load_n(&maplesu_avc_enabling, __ATOMIC_ACQUIRE))
		return 1;
	if (maplesu_any_root_cred_live())
		return 1;
#ifdef MAPLESU_L3_BOOT_SDK
	if (maplesu_sdk_available && msu_boot_sdk_avc_needed())
		return 1;
#endif
	return 0;
}

/* Process-context only: enable maplesu_avc_probe synchronously before root work. */
static void maplesu_avc_ensure_enabled(void)
{
	if (!maplesu_avc_registered)
		return;
	if (__atomic_load_n(&maplesu_avc_enabled, __ATOMIC_ACQUIRE) &&
	    !__atomic_load_n(&maplesu_avc_disabling, __ATOMIC_ACQUIRE))
		return;
	__atomic_add_fetch(&maplesu_avc_enabling, 1u, __ATOMIC_ACQ_REL);
	if (maplesu_kp_enable(&maplesu_avc_probe) == 0)
		__atomic_store_n(&maplesu_avc_enabled, 1u, __ATOMIC_RELEASE);
	__atomic_sub_fetch(&maplesu_avc_enabling, 1u, __ATOMIC_ACQ_REL);
}

/* Process-context only: reconcile maplesu_avc_probe with live root creds. */
static void maplesu_avc_sync(void)
{
	u32 expected = 0u;
	if (!maplesu_avc_registered)
		return;
	if (maplesu_avc_should_enable()) {
		maplesu_avc_ensure_enabled();
		return;
	}
	if (!__atomic_load_n(&maplesu_avc_enabled, __ATOMIC_ACQUIRE))
		return;
	if (!__atomic_compare_exchange_n(&maplesu_avc_disable_busy, &expected,
					 1u, 0, __ATOMIC_ACQ_REL,
					 __ATOMIC_RELAXED))
		return;
	__atomic_store_n(&maplesu_avc_disabling, 1u, __ATOMIC_SEQ_CST);
	if (!maplesu_avc_should_enable()) {
		if (maplesu_kp_disable(&maplesu_avc_probe) == 0)
			__atomic_store_n(&maplesu_avc_enabled, 0u,
					 __ATOMIC_RELEASE);
	}
	__atomic_store_n(&maplesu_avc_disabling, 0u, __ATOMIC_SEQ_CST);
	if (maplesu_avc_should_enable() &&
	    !__atomic_load_n(&maplesu_avc_enabled, __ATOMIC_ACQUIRE))
		maplesu_avc_ensure_enabled();
	__atomic_store_n(&maplesu_avc_disable_busy, 0u, __ATOMIC_RELEASE);
}

/* ------------------------------------------------------------------------ */
/* Per-task TIF_SYSCALL_TRACEPOINT marker & external tracer coexistence.     */
/* ------------------------------------------------------------------------ */

static int maplesu_uid_should_mark(u32 uid)
{
	if (uid == 0u || uid == 2000u)
		return 1;
	if (__atomic_load_n(&maplesu_ready, __ATOMIC_ACQUIRE) &&
	    uid == maplesu_owner_uid)
		return 1;
#ifndef MAPLESU_DIAG_NO_APP_SU
	if (msu_su_compat_uid_authorized(uid))
		return 1;
#endif
	return 0;
}

static MAPLESU_NOCFI int maplesu_read_uptr(uptr addr, uptr *out)
{
	uptr value = 0;
	if (!maplesu_is_kernel_va(addr) || !out)
		return -1;
	if (maplesu_copy_from_kernel) {
		if (maplesu_copy_from_kernel(&value, (const void *)addr, sizeof(value)) != 0)
			return -1;
		*out = value;
		return 0;
	}
	*out = __atomic_load_n((const uptr *)addr, __ATOMIC_ACQUIRE);
	return 0;
}

static MAPLESU_NOCFI int maplesu_read_u32(uptr addr, u32 *out)
{
	u32 value = 0;
	if (!maplesu_is_kernel_va(addr) || !out)
		return -1;
	if (maplesu_copy_from_kernel) {
		if (maplesu_copy_from_kernel(&value, (const void *)addr, sizeof(value)) != 0)
			return -1;
		*out = value;
		return 0;
	}
	*out = __atomic_load_n((const u32 *)addr, __ATOMIC_ACQUIRE);
	return 0;
}

/* Verify that the running kernel's task_struct / signal_struct / cred offsets agree
 * with our compiled constants before enabling task-list walking or unmarking tasks.
 * Any OEM shift safely degrades to shared tracepoint mode (no task walk, no panic). */
static MAPLESU_NOCFI u32 maplesu_validate_task_walk_layout(void)
{
	uptr init = maplesu_init_task;
	uptr cur = maplesu_current_task();
	uptr tasks_head;
	uptr next_tasks = 0, prev_tasks = 0;
	uptr next_prev = 0, prev_next = 0;
	uptr sig = 0, thead = 0, tnext = 0, tnext_prev = 0;
	uptr cred = 0;
	u32 uid = 0xffffffffu, euid = 0xffffffffu;

	if (!maplesu_is_kernel_va(init) || !maplesu_is_kernel_va(cur))
		return 0;
	/* 1. Verify init_task.tasks circular doubly-linked list invariant. */
	tasks_head = init + MAPLESU_TASK_TASKS_OFF;
	if (maplesu_read_uptr(tasks_head, &next_tasks) != 0 ||
	    maplesu_read_uptr(tasks_head + sizeof(uptr), &prev_tasks) != 0)
		return 0;
	if (!maplesu_is_kernel_va(next_tasks) || !maplesu_is_kernel_va(prev_tasks))
		return 0;
	if (maplesu_read_uptr(next_tasks + sizeof(uptr), &next_prev) != 0 ||
	    maplesu_read_uptr(prev_tasks, &prev_next) != 0)
		return 0;
	if (maplesu_untag_va(next_prev) != maplesu_untag_va(tasks_head) ||
	    maplesu_untag_va(prev_next) != maplesu_untag_va(tasks_head))
		return 0;
	/* 2. Verify init_task.signal->thread_head circular list invariant. */
	if (maplesu_read_uptr(init + MAPLESU_TASK_SIGNAL_OFF, &sig) != 0 ||
	    !maplesu_is_kernel_va(sig))
		return 0;
	thead = sig + MAPLESU_SIGNAL_THREAD_HEAD_OFF;
	if (maplesu_read_uptr(thead, &tnext) != 0 || !maplesu_is_kernel_va(tnext))
		return 0;
	if (maplesu_read_uptr(tnext + sizeof(uptr), &tnext_prev) != 0 ||
	    maplesu_untag_va(tnext_prev) != maplesu_untag_va(thead))
		return 0;
	/* 3. Verify current->cred matches uid=0 (init_module always runs as uid=0). */
	if (maplesu_read_uptr(cur + MAPLESU_TASK_CRED_OFF, &cred) != 0 ||
	    !maplesu_is_kernel_va(cred))
		return 0;
	if (maplesu_read_u32(cred + MAPLESU_CRED_UID_OFF, &uid) != 0 ||
	    maplesu_read_u32(cred + MAPLESU_CRED_EUID_OFF, &euid) != 0)
		return 0;
	if (uid != 0u || euid != 0u)
		return 0;
	return 1u;
}

static int maplesu_task_should_mark(uptr task)
{
	uptr cred = 0;
	uptr groups = 0;
	u32 uid = 0xffffffffu;
	u32 euid = 0xffffffffu;

	if (__atomic_load_n(&maplesu_tp_shared_override, __ATOMIC_ACQUIRE) ||
	    !__atomic_load_n(&maplesu_tp_layout_ok, __ATOMIC_ACQUIRE))
		return 1;
	if (!maplesu_is_kernel_va(task))
		return 0;
	if (maplesu_read_uptr(task + MAPLESU_TASK_CRED_OFF, &cred) != 0 ||
	    !maplesu_is_kernel_va(cred))
		return 0;
	if (maplesu_read_u32(cred + MAPLESU_CRED_UID_OFF, &uid) != 0 ||
	    maplesu_read_u32(cred + MAPLESU_CRED_EUID_OFF, &euid) != 0)
		return 0;
	if (maplesu_uid_should_mark(uid) || maplesu_uid_should_mark(euid))
		return 1;
	if (maplesu_groups &&
	    maplesu_read_uptr(cred + MAPLESU_CRED_GROUPS_OFF, &groups) == 0 &&
	    maplesu_untag_va(groups) == maplesu_untag_va(maplesu_groups))
		return 1;
	return 0;
}

static void maplesu_task_apply_tp_mark(uptr task, int mark)
{
	u64 *flags;
	if (!__atomic_load_n(&maplesu_tp_layout_ok, __ATOMIC_ACQUIRE))
		return;
	if (!maplesu_is_kernel_va(task))
		return;
	flags = (u64 *)(task + MAPLESU_TASK_THREAD_FLAGS_OFF);
	if (mark)
		__atomic_fetch_or(flags, (u64)MAPLESU_TIF_SYSCALL_TP_MASK,
				  __ATOMIC_RELAXED);
	else
		__atomic_fetch_and(flags, ~((u64)MAPLESU_TIF_SYSCALL_TP_MASK),
				   __ATOMIC_RELAXED);
}

/* RCU read lock must be held by caller (either __traceiter_sys_enter or explicit). */
static void maplesu_walk_tasks_rcu_held(int force_mode)
{
	uptr init = maplesu_init_task;
	uptr tasks_head;
	uptr tasks_head_untagged;
	uptr p;
	u32 outer;

	if (!__atomic_load_n(&maplesu_tp_layout_ok, __ATOMIC_ACQUIRE) ||
	    !maplesu_is_kernel_va(init))
		return;
	tasks_head = init + MAPLESU_TASK_TASKS_OFF;
	tasks_head_untagged = maplesu_untag_va(tasks_head);
	p = init;
	for (outer = 0; outer < 65536u; ++outer) {
		int want = force_mode > 0 ? 1 :
			   (force_mode < 0 ? 0 : maplesu_task_should_mark(p));
		uptr sig = 0;
		uptr next_tasks = 0;

		maplesu_task_apply_tp_mark(p, want);
		if (maplesu_read_uptr(p + MAPLESU_TASK_SIGNAL_OFF, &sig) == 0 &&
		    maplesu_is_kernel_va(sig)) {
			uptr thead = sig + MAPLESU_SIGNAL_THREAD_HEAD_OFF;
			uptr thead_untagged = maplesu_untag_va(thead);
			uptr tnode = 0;
			u32 inner;
			if (maplesu_read_uptr(thead, &tnode) == 0) {
				for (inner = 0; inner < 16384u; ++inner) {
					uptr t;
					uptr next_tnode = 0;
					int twant;
					if (!maplesu_is_kernel_va(tnode) ||
					    maplesu_untag_va(tnode) == thead_untagged)
						break;
					t = tnode - MAPLESU_TASK_THREAD_NODE_OFF;
					if (maplesu_is_kernel_va(t) &&
					    maplesu_untag_va(t) != maplesu_untag_va(p)) {
						twant = force_mode > 0 ? 1 :
							(force_mode < 0 ? 0 :
							 maplesu_task_should_mark(t));
						maplesu_task_apply_tp_mark(t, twant);
					}
					if (maplesu_read_uptr(tnode, &next_tnode) != 0)
						break;
					tnode = next_tnode;
				}
			}
		}
		if (maplesu_read_uptr(p + MAPLESU_TASK_TASKS_OFF, &next_tasks) != 0 ||
		    !maplesu_is_kernel_va(next_tasks) ||
		    maplesu_untag_va(next_tasks) == tasks_head_untagged)
			break;
		p = next_tasks - MAPLESU_TASK_TASKS_OFF;
	}
}

static int maplesu_is_sole_tp_listener_rcu_held(void)
{
	uptr enter_funcs = 0;
	uptr exit_funcs = 0;
	uptr fn0 = 0;
	uptr fn1 = 0;

	if (!maplesu_tp_sys_enter || !maplesu_tp_sys_exit ||
	    !maplesu_tp_registered_fn)
		return 0;
	if (maplesu_read_uptr((uptr)maplesu_tp_sys_enter + MAPLESU_TP_FUNCS_OFF,
			      &enter_funcs) != 0 ||
	    maplesu_read_uptr((uptr)maplesu_tp_sys_exit + MAPLESU_TP_FUNCS_OFF,
			      &exit_funcs) != 0)
		return 0;
	if (!maplesu_is_kernel_va(enter_funcs) || exit_funcs != 0)
		return 0;
	if (maplesu_read_uptr(enter_funcs + 0x00, &fn0) != 0 ||
	    maplesu_read_uptr(enter_funcs + 0x18, &fn1) != 0)
		return 0;
	return fn0 == maplesu_tp_registered_fn && fn1 == 0;
}

void msu_l3_refresh_task_marks(void)
{
	if (!maplesu_tp_enter_registered ||
	    !__atomic_load_n(&maplesu_tp_layout_ok, __ATOMIC_ACQUIRE))
		return;
	maplesu_rcu_lock();
	if (maplesu_is_sole_tp_listener_rcu_held()) {
		__atomic_store_n(&maplesu_tp_shared_override, 0u,
				 __ATOMIC_RELEASE);
		maplesu_walk_tasks_rcu_held(0);
	} else {
		__atomic_store_n(&maplesu_tp_shared_override, 1u,
				 __ATOMIC_RELEASE);
		maplesu_walk_tasks_rcu_held(1);
	}
	maplesu_rcu_unlock();
}

/* Cold-path pre-handler when an external tracer attaches to sys_enter/sys_exit.
 * Runs in BRK kprobe context (IRQs disabled): never acquire RCU locks or walk
 * task lists here; simply raise shared_override so maplesu_l3_sys_enter stops
 * clearing TIF_SYSCALL_TRACEPOINT while the kernel's own syscall_regfunc marks tasks. */
__attribute__((noinline))
int maplesu_tp_reg_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct maplesu_pt_regs *frame =
		(const struct maplesu_pt_regs *)(const void *)regs;
	uptr tp;
	uptr probe_fn;
	(void)p;
	if (!frame)
		return 0;
	tp = (uptr)frame->regs[0];
	probe_fn = (uptr)frame->regs[1];
	if ((tp == (uptr)maplesu_tp_sys_enter ||
	     tp == (uptr)maplesu_tp_sys_exit) &&
	    probe_fn != maplesu_tp_registered_fn) {
		__atomic_store_n(&maplesu_tp_shared_override, 1u,
				 __ATOMIC_RELEASE);
	}
	return 0;
}

/* Cold-path pre-handler when an external tracer detaches from sys_enter/sys_exit. */
__attribute__((noinline))
int maplesu_tp_unreg_pre(struct kprobe *p, struct pt_regs *regs)
{
	const struct maplesu_pt_regs *frame =
		(const struct maplesu_pt_regs *)(const void *)regs;
	uptr tp;
	uptr probe_fn;
	(void)p;
	if (!frame)
		return 0;
	tp = (uptr)frame->regs[0];
	probe_fn = (uptr)frame->regs[1];
	if ((tp == (uptr)maplesu_tp_sys_enter ||
	     tp == (uptr)maplesu_tp_sys_exit) &&
	    probe_fn != maplesu_tp_registered_fn) {
		__atomic_store_n(&maplesu_tp_recheck_needed, 1u,
				 __ATOMIC_RELEASE);
	}
	return 0;
}

/* ------------------------------------------------------------------------ */
/* The read-only prctl credential gate (L3-10 / L3-11).                      */
/* ------------------------------------------------------------------------ */

static __attribute__((noinline))
int maplesu_l3_gate(const struct maplesu_pt_regs *argp)
{
	u64 token;
	u32 option;
	u32 op;
	u32 uid;
	u32 owner;
	uptr cred;

	if (argp == MAPLESU_NULL || !maplesu_is_kernel_va((uptr)argp))
		return 0;

	option = (u32)argp->regs[0];
	if (option != MAPLESU_L3_OPTION)
		return 0;	/* not ours: observe nothing, change nothing */

	if (!MAPLESU_L3_MAGIC(argp->regs[2], argp->regs[3]))
		return 0;	/* a native PR_SET_DUMPABLE: observe nothing */

	op = (u32)argp->regs[1];
	if (op == MSU_POLICY_HOOK_OP && (u32)argp->regs[2] == MSU_POLICY_HOOK_TAG_LO &&
	    (u32)argp->regs[3] == MSU_POLICY_HOOK_TAG_HI)
		return 0;
	if (op == MSU_STATUS_OP && (u32)argp->regs[2] == MSU_STATUS_TAG_LO &&
	    (u32)argp->regs[3] == MSU_STATUS_TAG_HI)
		return 0;
#ifdef MAPLESU_L3_BOOT_SDK
	if (op == MSU_BOOT_SDK_OP && (u32)argp->regs[2] == MSU_BOOT_SDK_TAG_LO &&
	    (u32)argp->regs[3] == MSU_BOOT_SDK_TAG_HI)
		return 0;
#endif
	token = MAPLESU_L3_TOKEN(argp->regs[2], argp->regs[3]);

#ifndef MAPLESU_DIAG_NO_APP_SU
	if (op == MAPLESU_L3_OP_APP_SU &&
	    (u32)argp->regs[2] == MAPLESU_L3_APP_SU_TAG_LO &&
	    (u32)argp->regs[3] == MAPLESU_L3_APP_SU_TAG_HI) {
		uid = maplesu_caller_uid(argp);
		if (uid < MAPLESU_L3_OWNER_MIN || uid >= MAPLESU_L3_OWNER_MAX ||
		    !MAPLESU_L3_APPID_VALID(uid))
			return maplesu_deny(&maplesu_su_denied, op, MAPLESU_EPERM, uid);
		if (!msu_su_compat_uid_authorized(uid))
			return maplesu_deny(&maplesu_su_denied, op, MAPLESU_EPERM,
					    uid);
		cred = maplesu_pool_take();
		if (cred == 0)
			return maplesu_deny(&maplesu_su_denied, op, MAPLESU_ENOMEM,
					    uid);
		maplesu_handover(cred);
		maplesu_root_seccomp_disable();
		_printk(MAPLESU_TAG "sucompat granted uid=%u pool=%u\n",
			(unsigned)uid,
			(unsigned)__atomic_load_n(&maplesu_pool_count,
						  __ATOMIC_RELAXED));
		return 0;
	}
#endif /* !MAPLESU_DIAG_NO_APP_SU */

#ifdef MAPLESU_L3_BOOT_SDK
	if (op == MAPLESU_L3_OP_ORIGIN &&
	    (u32)argp->regs[2] == MAPLESU_L3_ORIGIN_TAG_LO &&
	    (u32)argp->regs[3] == MAPLESU_L3_ORIGIN_TAG_HI) {
		u32 origin_uid = 0;
		uptr origin_task = maplesu_current_task();
		if (!maplesu_module_root_cred(origin_task) ||
		    maplesu_su_origin_claim(origin_task, &origin_uid) ||
		    maplesu_origin_uid_write((uptr)argp->regs[4], &origin_uid))
			return maplesu_deny(&maplesu_origin_denied, op,
					    MAPLESU_EPERM, 0xffffffffu);
		return 0;
	}
#endif

	switch (op) {
	case MAPLESU_L3_OP_ARM:
		if (maplesu_selinux == MAPLESU_NULL ||
		    maplesu_selinux->enforcing != 0)
			return maplesu_deny(&maplesu_arm_denied, op, MAPLESU_EPERM,
					    0xffffffffu);
		uid = maplesu_caller_uid(argp);
		if (uid != 0)
			return maplesu_deny(&maplesu_arm_denied, op, MAPLESU_EPERM,
					    uid);
		owner = (u32)argp->regs[4];
		if (owner < MAPLESU_L3_OWNER_MIN || owner >= MAPLESU_L3_OWNER_MAX ||
		    !MAPLESU_L3_APPID_VALID(owner))
			return maplesu_deny(&maplesu_arm_denied, op, MAPLESU_EPERM,
					    uid);
		if (token == 0)
			return maplesu_deny(&maplesu_arm_denied, op, MAPLESU_EPERM,
					    uid);
		if (!__sync_bool_compare_and_swap(&maplesu_armed, 0u, 1u))
			return maplesu_deny(&maplesu_arm_denied, op, MAPLESU_EPERM,
					    uid);
		maplesu_owner_uid = owner;
		maplesu_token = token;
		__atomic_store_n(&maplesu_ready, 1u, __ATOMIC_RELEASE);
		_printk(MAPLESU_TAG "armed owner=%u pool=%u\n",
			(unsigned)owner,
			(unsigned)__atomic_load_n(&maplesu_pool_count,
						  __ATOMIC_RELAXED));
		return 0;

	case MAPLESU_L3_OP_SU:
		if (!__atomic_load_n(&maplesu_armed, __ATOMIC_ACQUIRE))
			return maplesu_deny(&maplesu_su_denied, op, MAPLESU_EPERM,
					    0xffffffffu);
		if (!__atomic_load_n(&maplesu_ready, __ATOMIC_ACQUIRE))
			return maplesu_deny(&maplesu_su_denied, op, MAPLESU_EPERM,
					    0xffffffffu);
		if (token != maplesu_token)
			return maplesu_deny(&maplesu_su_denied, op, MAPLESU_EPERM,
					    0xffffffffu);
		uid = maplesu_caller_uid(argp);
		if (uid != maplesu_owner_uid)
			return maplesu_deny(&maplesu_su_denied, op, MAPLESU_EPERM,
					    uid);
		cred = maplesu_pool_take();
		if (cred == 0)
			return maplesu_deny(&maplesu_su_denied, op, MAPLESU_ENOMEM,
					    uid);
		maplesu_handover(cred);
		maplesu_root_seccomp_disable();
		_printk(MAPLESU_TAG "su granted uid=%u pool=%u\n", (unsigned)uid,
			(unsigned)__atomic_load_n(&maplesu_pool_count,
						  __ATOMIC_RELAXED));
		return 0;

	default:
		return maplesu_deny(&maplesu_su_denied, op, MAPLESU_EPERM,
				    0xffffffffu);
	}
}

/* ------------------------------------------------------------------------ */
/* Cold-path __arm64_sys_ni_syscall carrier & process-context dispatchers.   */
/* ------------------------------------------------------------------------ */

static void maplesu_ni_schedule(uptr task, struct maplesu_pt_regs *user_regs,
				u32 orig_scno, u32 kind)
{
	u32 slot;
	if (!task || !user_regs || !maplesu_ni_registered)
		return;
	/* Reuse an existing slot for this task if present, else take one slot. */
	for (slot = 0; slot < MAPLESU_NI_SLOTS; ++slot) {
		if (__atomic_load_n(&maplesu_ni_tokens[slot].kind,
				    __ATOMIC_ACQUIRE) != MAPLESU_NI_NONE &&
		    maplesu_ni_tokens[slot].task == task) {
			__atomic_store_n(&maplesu_ni_tokens[slot].kind,
					 MAPLESU_NI_NONE, __ATOMIC_RELEASE);
			maplesu_ni_tokens[slot].orig_scno = orig_scno;
			__atomic_store_n(&maplesu_ni_tokens[slot].kind,
					 kind, __ATOMIC_RELEASE);
			user_regs->syscallno = (int)MAPLESU_L3_NI_SCNO;
			return;
		}
	}
	slot = __atomic_fetch_add(&maplesu_ni_cursor, 1u,
				  __ATOMIC_RELAXED) % MAPLESU_NI_SLOTS;
	__atomic_store_n(&maplesu_ni_tokens[slot].kind, MAPLESU_NI_NONE,
			 __ATOMIC_RELAXED);
	maplesu_ni_tokens[slot].task = task;
	maplesu_ni_tokens[slot].orig_scno = orig_scno;
	__atomic_store_n(&maplesu_ni_tokens[slot].kind, kind,
			 __ATOMIC_RELEASE);
	user_regs->syscallno = (int)MAPLESU_L3_NI_SCNO;
}

static int maplesu_ni_consume(uptr task, u32 *orig_scno, u32 *kind)
{
	u32 slot;
	if (!task || !orig_scno || !kind)
		return 0;
	for (slot = 0; slot < MAPLESU_NI_SLOTS; ++slot) {
		u32 k = __atomic_load_n(&maplesu_ni_tokens[slot].kind,
					__ATOMIC_ACQUIRE);
		if (k == MAPLESU_NI_NONE || maplesu_ni_tokens[slot].task != task)
			continue;
		if (!__atomic_compare_exchange_n(&maplesu_ni_tokens[slot].kind,
						 &k, MAPLESU_NI_NONE, 0,
						 __ATOMIC_ACQ_REL,
						 __ATOMIC_RELAXED))
			continue;
		*orig_scno = maplesu_ni_tokens[slot].orig_scno;
		*kind = k;
		maplesu_ni_tokens[slot].task = 0;
		maplesu_ni_tokens[slot].orig_scno = 0;
		return 1;
	}
	return 0;
}

static void maplesu_ni_retire_all(void)
{
	u32 slot;
	for (slot = 0; slot < MAPLESU_NI_SLOTS; ++slot) {
		__atomic_store_n(&maplesu_ni_tokens[slot].kind,
				 MAPLESU_NI_NONE, __ATOMIC_RELEASE);
		maplesu_ni_tokens[slot].task = 0;
		maplesu_ni_tokens[slot].orig_scno = 0;
	}
}

static MAPLESU_NOCFI __attribute__((noinline))
long maplesu_ni_policy_entry(const struct maplesu_pt_regs *user_regs)
{
#ifdef MAPLESU_L3_POLICY_BRIDGE
	long rc = maplesu_policy_control(user_regs);
	maplesu_avc_sync();
	return rc;
#else
	(void)user_regs;
	return -1;
#endif
}

#ifdef MAPLESU_L3_BOOT_SDK
static MAPLESU_NOCFI __attribute__((noinline))
long maplesu_ni_sdk_execve(const struct maplesu_pt_regs *user_regs)
{
	long rc = msu_boot_sdk_ni_execve((const void *)user_regs);
	maplesu_avc_sync();
	return rc;
}

static MAPLESU_NOCFI __attribute__((noinline))
long maplesu_ni_sdk_execveat(const struct maplesu_pt_regs *user_regs)
{
	long rc = msu_boot_sdk_ni_execveat((const void *)user_regs);
	maplesu_avc_sync();
	return rc;
}

static MAPLESU_NOCFI __attribute__((noinline))
long maplesu_ni_sdk_setresuid(const struct maplesu_pt_regs *user_regs)
{
	long rc = msu_boot_sdk_ni_setresuid((const void *)user_regs);
	uptr task = maplesu_current_task();
	if (rc == 0 && !maplesu_task_should_mark(task))
		maplesu_task_apply_tp_mark(task, 0);
	maplesu_avc_sync();
	return rc;
}
#endif

static MAPLESU_NOCFI __attribute__((noinline))
long maplesu_ni_avc_sync_prctl(const struct maplesu_pt_regs *user_regs)
{
	maplesu_avc_sync();
	return maplesu_call_orig_prctl(user_regs);
}

static MAPLESU_NOCFI __attribute__((noinline))
long maplesu_ni_avc_sync_getuid(const struct maplesu_pt_regs *user_regs)
{
	maplesu_avc_sync();
	return maplesu_call_orig_getuid(user_regs);
}

__attribute__((noinline))
int maplesu_ni_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct maplesu_pt_regs *frame = (struct maplesu_pt_regs *)(void *)regs;
	struct maplesu_pt_regs *user_regs;
	uptr task = maplesu_current_task();
	u32 orig_scno = 0;
	u32 kind = 0;
	uptr target = 0;

	(void)p;
	if (!frame)
		return 0;
	user_regs = (struct maplesu_pt_regs *)(uptr)frame->regs[0];
	if (!maplesu_is_kernel_va((uptr)user_regs))
		return 0;
	/* Unredirected direct syscall(295) calls find no token and get -ENOSYS. */
	if (!maplesu_ni_consume(task, &orig_scno, &kind))
		return 0;
	user_regs->syscallno = (int)orig_scno;

	switch (kind) {
#ifdef MAPLESU_L3_POLICY_BRIDGE
	case MAPLESU_NI_POLICY_CONTROL:
		if (msu_policy_embedded_retain())
			return 0;
		target = (uptr)maplesu_ni_policy_entry;
		break;
#endif
#ifdef MAPLESU_L3_BOOT_SDK
	case MAPLESU_NI_SDK_EXECVE:
		target = (uptr)maplesu_ni_sdk_execve;
		break;
	case MAPLESU_NI_SDK_EXECVEAT:
		target = (uptr)maplesu_ni_sdk_execveat;
		break;
	case MAPLESU_NI_SDK_SETRESUID:
		target = (uptr)maplesu_ni_sdk_setresuid;
		break;
#endif
	case MAPLESU_NI_AVC_SYNC_PRCTL:
		target = (uptr)maplesu_ni_avc_sync_prctl;
		break;
	case MAPLESU_NI_AVC_SYNC_GETUID:
		target = (uptr)maplesu_ni_avc_sync_getuid;
		break;
	default:
		return 0;
	}
	if (!target)
		return 0;
	frame->pc = target;
	frame->pstate &= ~(uptr)0x00000c00ULL;
	return 1;
}

/* ------------------------------------------------------------------------ */
/* __tracepoint_sys_enter callback (entered ONLY for marked tasks).          */
/* ------------------------------------------------------------------------ */

__attribute__((noinline))
void maplesu_l3_sys_enter(void *data, struct pt_regs *regs, long id)
{
	struct maplesu_pt_regs *user_regs =
		(struct maplesu_pt_regs *)(void *)regs;
	const struct maplesu_pt_regs *const_regs =
		(const struct maplesu_pt_regs *)(const void *)regs;
	uptr task = maplesu_current_task();

	(void)data;
	if (!maplesu_is_kernel_va((uptr)user_regs) || !maplesu_is_kernel_va(task))
		return;

	/* Reconcile sole-listener mode after an external tracer detaches.
	 * __traceiter_sys_enter already holds rcu_read_lock(). */
	if (__atomic_load_n(&maplesu_tp_recheck_needed, __ATOMIC_ACQUIRE)) {
		if (maplesu_is_sole_tp_listener_rcu_held()) {
			__atomic_store_n(&maplesu_tp_recheck_needed, 0u,
					 __ATOMIC_RELEASE);
			__atomic_store_n(&maplesu_tp_shared_override, 0u,
					 __ATOMIC_RELEASE);
			maplesu_walk_tasks_rcu_held(0);
		}
	}

	/* Zygote child self-unmark: after setresuid drops to an unprivileged app
	 * UID, clear TIF_SYSCALL_TRACEPOINT immediately so the app runs at 0.0 ns. */
	if (!maplesu_task_should_mark(task)) {
		maplesu_task_apply_tp_mark(task, 0);
		return;
	}

	if (id == MAPLESU_NR_PRCTL) {
		u32 was_ready;
#ifdef MAPLESU_L3_POLICY_BRIDGE
		if (maplesu_policy_request_matches(const_regs)) {
			maplesu_ni_schedule(task, user_regs,
					    (u32)MAPLESU_NR_PRCTL,
					    MAPLESU_NI_POLICY_CONTROL);
			return;
		}
#endif
		was_ready = __atomic_load_n(&maplesu_ready, __ATOMIC_ACQUIRE);
		(void)maplesu_l3_gate(const_regs);
		if (!was_ready &&
		    __atomic_load_n(&maplesu_ready, __ATOMIC_ACQUIRE))
			maplesu_walk_tasks_rcu_held(0);
		if ((u32)maplesu_avc_should_enable() !=
		    __atomic_load_n(&maplesu_avc_enabled, __ATOMIC_ACQUIRE)) {
			maplesu_ni_schedule(task, user_regs,
					    (u32)MAPLESU_NR_PRCTL,
					    MAPLESU_NI_AVC_SYNC_PRCTL);
		}
		return;
	}

#ifdef MAPLESU_L3_BOOT_SDK
	if (id == MAPLESU_NR_EXECVE && maplesu_sdk_available &&
	    msu_boot_sdk_tp_want_execve()) {
		maplesu_ni_schedule(task, user_regs, (u32)MAPLESU_NR_EXECVE,
				    MAPLESU_NI_SDK_EXECVE);
		return;
	}
	if (id == MAPLESU_NR_EXECVEAT && maplesu_sdk_available &&
	    msu_boot_sdk_tp_want_execveat((const void *)const_regs)) {
		maplesu_ni_schedule(task, user_regs, (u32)MAPLESU_NR_EXECVEAT,
				    MAPLESU_NI_SDK_EXECVEAT);
		return;
	}
	if (id == MAPLESU_NR_SETRESUID && maplesu_sdk_available &&
	    msu_boot_sdk_tp_want_setresuid()) {
		maplesu_ni_schedule(task, user_regs, (u32)MAPLESU_NR_SETRESUID,
				    MAPLESU_NI_SDK_SETRESUID);
		return;
	}
#endif

	if (id == MAPLESU_NR_GETUID &&
	    __atomic_load_n(&maplesu_avc_enabled, __ATOMIC_ACQUIRE) &&
	    !maplesu_avc_should_enable()) {
		maplesu_ni_schedule(task, user_regs, (u32)MAPLESU_NR_GETUID,
				    MAPLESU_NI_AVC_SYNC_GETUID);
	}
}

/* ------------------------------------------------------------------------ */
/* Module entry points.                                                      */
/* ------------------------------------------------------------------------ */

static int maplesu_valid_entry_landing(uptr entry, uptr landed)
{
	uptr canon_entry = ((entry & (1ULL << 55)) && ((entry >> 56) >= 0xf0ULL))
		? (entry | (0xffULL << 56)) : entry;
	uptr canon_landed = ((landed & (1ULL << 55)) && ((landed >> 56) >= 0xf0ULL))
		? (landed | (0xffULL << 56)) : landed;
	uptr cur;

	if (!canon_entry || !canon_landed || canon_landed < canon_entry ||
	    ((canon_landed - canon_entry) & 3UL) ||
	    (canon_landed - canon_entry) > 16UL)
		return 0;
	for (cur = canon_entry; cur < canon_landed; cur += 4UL) {
		u32 word = *(const u32 *)cur;
		if (word != 0xd503201fU && (word & 0xffffff3fU) != 0xd503241fU)
			return 0;
	}
	return 1;
}

static MAPLESU_NOCFI __attribute__((noinline))
void maplesu_pool_release(const char *why, u32 held)
{
	maplesu_put_cred_fn put = (maplesu_put_cred_fn)(void *)maplesu_put;
	maplesu_put_cred_fn put_final =
		(maplesu_put_cred_fn)(void *)maplesu_put_final;
#if MAPLESU_CRED_USAGE_SIZE == 8
	typedef u64 maplesu_cred_ref_t;
#elif MAPLESU_CRED_USAGE_SIZE == 4
	typedef u32 maplesu_cred_ref_t;
#else
#error "cred.usage must be measured as a 32-bit or 64-bit atomic"
#endif
	u32 index;

	for (index = 0; index < held; ++index) {
		uptr cred = maplesu_pool[index];
		if (cred != 0) {
			if (put != MAPLESU_NULL)
				put((const void *)cred);
			else if (__atomic_sub_fetch(
				(maplesu_cred_ref_t *)(cred + MAPLESU_CRED_USAGE_OFF),
				1u, __ATOMIC_ACQ_REL) == 0)
				put_final((const void *)cred);
		}
		maplesu_pool[index] = 0;
	}
	__atomic_store_n(&maplesu_pool_count, 0u, __ATOMIC_RELEASE);
	_printk(MAPLESU_TAG "%s: released pool=%u\n", why, (unsigned)held);
	maplesu_groups_release();
}

#if MAPLESU_L3_IDENTITY_HIDE
static MAPLESU_NOCFI __attribute__((noinline)) u32 maplesu_identity_hide(void)
{
	unsigned char *module = (unsigned char *)(void *)__this_module;
	unsigned char *kobj = module + MAPLESU_L3_MODULE_MKOBJ_OFF +
			      MAPLESU_L3_MKOBJ_KOBJ_OFF;
	struct maplesu_list_head *entry =
		(struct maplesu_list_head *)(void *)(module +
						    MAPLESU_L3_MODULE_LIST_OFF);
	struct maplesu_list_head *next;
	struct maplesu_list_head *prev;

	if (!maplesu_module_mutex || !maplesu_module_lock ||
	    !maplesu_module_unlock || !maplesu_kobject_del)
		return 0;

	__atomic_store_n((void *volatile *)(void *)(kobj +
						   MAPLESU_L3_KOBJ_NAME_OFF),
			 MAPLESU_NULL, __ATOMIC_RELEASE);

	maplesu_module_lock(maplesu_module_mutex);
	next = (struct maplesu_list_head *)__atomic_load_n(&entry->next,
							   __ATOMIC_ACQUIRE);
	prev = (struct maplesu_list_head *)__atomic_load_n(&entry->prev,
							   __ATOMIC_ACQUIRE);
	__atomic_store_n(&prev->next, (void *)next, __ATOMIC_RELEASE);
	__atomic_store_n(&next->prev, (void *)prev, __ATOMIC_RELEASE);
	entry->prev = (void *)0xdead000000000122UL;
	maplesu_module_unlock(maplesu_module_mutex);

	maplesu_kobject_del((void *)kobj);
	{
		unsigned long *taint =
			(unsigned long *)(void *)maplesu_sym("tainted_mask");
		if (taint)
			__atomic_fetch_and(taint, ~0x3000UL, __ATOMIC_RELAXED);
	}
	return 1;
}
#endif /* MAPLESU_L3_IDENTITY_HIDE */

MAPLESU_NOCFI __attribute__((section(".init.text"))) __attribute__((noinline))
int init_module(void)
{
	struct {
		struct maplesu_l3_probe kp;
		u64 oem_pad[16];
	} lookup_slot;
	u8 *raw = (u8 *)&lookup_slot;
	uptr cred;
	uptr source;
	uptr ni_entry;
	uptr avc_entry;
	uptr tp_reg_entry;
	uptr tp_reg_exist_entry;
	uptr tp_unreg_entry;
	u32 got = 0;
	u32 index;
	u32 enforcing = 0xffffffffu;
	int rc;

	_printk(MAPLESU_TAG "init stage=entry\n");
	/* 1. kallsyms_lookup_name, through a kprobe on its own name. */
	for (index = 0; index < (u32)sizeof(lookup_slot); ++index)
		raw[index] = 0;
	lookup_slot.kp.symbol_name = "kallsyms_lookup_name";
	if (register_kprobe(&lookup_slot.kp) < 0) {
		_printk(MAPLESU_TAG "kallsyms_lookup_name not found\n");
		return -MAPLESU_ENOSYS;
	}
	maplesu_lookup = (maplesu_kallsyms_lookup_name_fn)lookup_slot.kp.addr;
	unregister_kprobe(&lookup_slot.kp);
	if (maplesu_lookup == MAPLESU_NULL) {
		_printk(MAPLESU_TAG "kprobe resolved no address\n");
		return -MAPLESU_ENOSYS;
	}
	_printk(MAPLESU_TAG "init stage=lookup-ready\n");

	/* 2. Resolve kernel objects by name (no per-KMI address). */
	maplesu_prepare =
		(maplesu_prepare_kernel_cred_fn)maplesu_sym("prepare_kernel_cred");
	maplesu_commit = (maplesu_commit_creds_fn)maplesu_sym("commit_creds");
	maplesu_put = (maplesu_put_cred_fn)maplesu_sym("put_cred");
	if (maplesu_put == MAPLESU_NULL)
		maplesu_put_final = (maplesu_put_cred_fn)maplesu_sym("__put_cred");
	maplesu_getuid = (maplesu_getuid_fn)maplesu_sym("__arm64_sys_getuid");
	maplesu_orig_prctl = (maplesu_syscall_fn)maplesu_sym(MAPLESU_L3_SYMBOL);
	maplesu_copy_from_kernel = (long (*)(void *, const void *, unsigned long))
		(void *)maplesu_sym("copy_from_kernel_nofault");
	if (!maplesu_copy_from_kernel)
		maplesu_copy_from_kernel = (long (*)(void *, const void *, unsigned long))
			(void *)maplesu_sym("probe_kernel_read");
#ifdef MAPLESU_L3_BOOT_SDK
	maplesu_copy_out = (long (*)(void *, const void *, unsigned long))
		(void *)maplesu_sym("copy_to_user_nofault");
#endif
	maplesu_selinux =
		(struct maplesu_selinux_state *)maplesu_sym("selinux_state");
	maplesu_init_task = maplesu_sym("init_task");
	/* Always pass &init_task to prepare_kernel_cred(): works on 5.10-6.18 and avoids
	 * WARN_ON(!daemon) panics on OEM 6.1 kernels that backported the Linux 6.2 check. */
	source = maplesu_init_task;
	maplesu_tp_sys_enter = (void *)maplesu_sym("__tracepoint_sys_enter");
	maplesu_tp_sys_exit = (void *)maplesu_sym("__tracepoint_sys_exit");
	maplesu_tp_reg_prio = (maplesu_tp_reg_prio_fn)
		maplesu_sym("tracepoint_probe_register_prio");
	maplesu_tp_unreg = (maplesu_tp_unreg_fn)
		maplesu_sym("tracepoint_probe_unregister");
	maplesu_rcu_lock_fn = (maplesu_void_fn)maplesu_sym("__rcu_read_lock");
	maplesu_rcu_unlock_fn = (maplesu_void_fn)maplesu_sym("__rcu_read_unlock");
	maplesu_rcu_barrier_fn = (maplesu_void_fn)maplesu_sym("rcu_barrier");
	maplesu_disable_kp_fn = (maplesu_kp_toggle_fn)maplesu_sym("disable_kprobe");
	maplesu_enable_kp_fn = (maplesu_kp_toggle_fn)maplesu_sym("enable_kprobe");
	ni_entry = maplesu_sym(MAPLESU_L3_CARRIER_SYMBOL);
	avc_entry = maplesu_sym("avc_denied");
	tp_reg_entry = (uptr)(void *)maplesu_tp_reg_prio;
	tp_reg_exist_entry = maplesu_sym("tracepoint_probe_register_prio_may_exist");
	tp_unreg_entry = (uptr)(void *)maplesu_tp_unreg;

	if (maplesu_prepare == MAPLESU_NULL || maplesu_commit == MAPLESU_NULL ||
	    (maplesu_put == MAPLESU_NULL && maplesu_put_final == MAPLESU_NULL) ||
	    maplesu_getuid == MAPLESU_NULL || maplesu_orig_prctl == MAPLESU_NULL ||
	    maplesu_selinux == MAPLESU_NULL || maplesu_init_task == 0 ||
	    maplesu_tp_sys_enter == MAPLESU_NULL ||
	    maplesu_tp_sys_exit == MAPLESU_NULL ||
	    maplesu_tp_reg_prio == MAPLESU_NULL ||
	    maplesu_tp_unreg == MAPLESU_NULL ||
	    maplesu_rcu_lock_fn == MAPLESU_NULL ||
	    maplesu_rcu_unlock_fn == MAPLESU_NULL ||
	    maplesu_rcu_barrier_fn == MAPLESU_NULL ||
	    maplesu_disable_kp_fn == MAPLESU_NULL ||
	    maplesu_enable_kp_fn == MAPLESU_NULL || ni_entry == 0 ||
	    MAPLESU_CRED_SOURCE_UNRESOLVED(source)) {
		_printk(MAPLESU_TAG "lookup failed prepare=%px commit=%px "
			"getuid=%px selinux=%px source=%px\n",
			(void *)maplesu_prepare, (void *)maplesu_commit,
			(void *)maplesu_getuid, (void *)maplesu_selinux,
			(void *)source);
		return -MAPLESU_ENOENT;
	}
	maplesu_groups_alloc = (void *(*)(int))maplesu_sym("groups_alloc");
	maplesu_groups_free = (void (*)(void *))maplesu_sym("groups_free");
	maplesu_set_groups = (void (*)(void *, void *))maplesu_sym("set_groups");
	if (!maplesu_groups_alloc || !maplesu_groups_free || !maplesu_set_groups)
		return -MAPLESU_ENOENT;
	_printk(MAPLESU_TAG "init stage=symbols-ready\n");
	maplesu_groups = (uptr)maplesu_groups_alloc(0);
	if (!maplesu_groups)
		return -MAPLESU_ENOMEM;
	_printk(MAPLESU_TAG "init stage=groups-ready\n");
	maplesu_cred_source = source;
	enforcing = (u32)maplesu_selinux->enforcing;

	/* 3. Build the pre-allocated root credential pool. */
	while (got < MAPLESU_L3_POOL) {
		cred = (uptr)maplesu_prepare((void *)maplesu_cred_source);
		if (cred == 0)
			break;
		maplesu_set_groups((void *)cred, (void *)maplesu_groups);
		maplesu_pool[got] = cred;
		got++;
	}
	if (got == 0) {
		_printk(MAPLESU_TAG "prepare_kernel_cred(source=%u) returned NULL; "
			"no root cred can be built\n", (unsigned)MAPLESU_CRED_SOURCE);
		maplesu_pool_release("empty pool", 0);
		return -MAPLESU_ENOMEM;
	}
	maplesu_groups_base_refs =
		*(const volatile u32 *)(maplesu_groups + MAPLESU_GROUP_USAGE_OFF);
	__atomic_store_n(&maplesu_pool_count, got, __ATOMIC_RELEASE);
	_printk(MAPLESU_TAG "init stage=pool-ready\n");

	/* 4. Self-check all kernel-dispatched CFI prefixes before registering. */
#ifdef MAPLESU_LEGACY_CFI
	{
		extern void __cfi_check(u64 type, void *target, void *diag);

		__cfi_check((u64)MAPLESU_L3_PRE_KCFI_ID,
			    (void *)&maplesu_ni_pre, MAPLESU_NULL);
		__cfi_check((u64)MAPLESU_L3_PRE_KCFI_ID,
			    (void *)&maplesu_avc_pre, MAPLESU_NULL);
		__cfi_check((u64)MAPLESU_L3_PRE_KCFI_ID,
			    (void *)&maplesu_tp_reg_pre, MAPLESU_NULL);
		__cfi_check((u64)MAPLESU_L3_PRE_KCFI_ID,
			    (void *)&maplesu_tp_unreg_pre, MAPLESU_NULL);
	}
#else
	{
		u32 ni_prefix = maplesu_callback_prefix((const void *)&maplesu_ni_pre);
		u32 avc_prefix = maplesu_callback_prefix((const void *)&maplesu_avc_pre);
		u32 reg_prefix = maplesu_callback_prefix((const void *)&maplesu_tp_reg_pre);
		u32 unreg_prefix = maplesu_callback_prefix((const void *)&maplesu_tp_unreg_pre);
		u32 tp_prefix = maplesu_callback_prefix((const void *)&maplesu_l3_sys_enter);

		if (ni_prefix != (u32)MAPLESU_L3_PRE_KCFI_ID ||
		    avc_prefix != (u32)MAPLESU_L3_PRE_KCFI_ID ||
		    reg_prefix != (u32)MAPLESU_L3_PRE_KCFI_ID ||
		    unreg_prefix != (u32)MAPLESU_L3_PRE_KCFI_ID ||
		    tp_prefix != (u32)MAPLESU_L3_TRACE_ENTER_KCFI_ID) {
			_printk(MAPLESU_TAG "handler KCFI prefix 0x%08x/0x%08x != "
				"0x%08x/0x%08x; nothing registered\n",
				(unsigned)ni_prefix, (unsigned)tp_prefix,
				(unsigned)MAPLESU_L3_PRE_KCFI_ID,
				(unsigned)MAPLESU_L3_TRACE_ENTER_KCFI_ID);
			maplesu_pool_release("prefix mismatch", got);
			return -MAPLESU_EIO;
		}
	}
#endif
	_printk(MAPLESU_TAG "init stage=callbacks-ready\n");

	/* 5. Register avc_denied and immediately disable it (0 BRK while idle). */
	for (index = 0; index < (u32)sizeof(maplesu_avc_probe); ++index)
		((u8 *)&maplesu_avc_probe)[index] = 0;
	maplesu_avc_probe.symbol_name = "avc_denied";
	maplesu_avc_probe.pre_handler = maplesu_avc_pre;
	rc = register_kprobe(&maplesu_avc_probe);
	if (rc < 0) {
		maplesu_pool_release("avc registration failed", got);
		return rc;
	}
	if (avc_entry && !maplesu_valid_entry_landing(avc_entry, maplesu_avc_probe.addr)) {
		unregister_kprobe(&maplesu_avc_probe);
		maplesu_pool_release("avc landing invalid", got);
		return -MAPLESU_ENOENT;
	}
	maplesu_avc_registered = 1;
	if (maplesu_kp_disable(&maplesu_avc_probe) == 0)
		maplesu_avc_enabled = 0;
	else
		maplesu_avc_enabled = 1;
	_printk(MAPLESU_TAG "init stage=avc-ready\n");

	/* 6. Register cold-path __arm64_sys_ni_syscall process-context carrier. */
	for (index = 0; index < (u32)sizeof(maplesu_ni_probe); ++index)
		((u8 *)&maplesu_ni_probe)[index] = 0;
	maplesu_ni_probe.symbol_name = MAPLESU_L3_CARRIER_SYMBOL;
	maplesu_ni_probe.pre_handler = maplesu_ni_pre;
	rc = register_kprobe(&maplesu_ni_probe);
	if (rc < 0) {
		unregister_kprobe(&maplesu_avc_probe);
		maplesu_avc_registered = 0;
		maplesu_avc_enabled = 0;
		maplesu_pool_release("carrier registration failed", got);
		return rc;
	}
	if (!maplesu_valid_entry_landing(ni_entry, maplesu_ni_probe.addr)) {
		unregister_kprobe(&maplesu_ni_probe);
		unregister_kprobe(&maplesu_avc_probe);
		maplesu_avc_registered = 0;
		maplesu_avc_enabled = 0;
		maplesu_pool_release("carrier landing invalid", got);
		return -MAPLESU_ENOENT;
	}
	maplesu_ni_registered = 1;

	/* 7. Register cold-path external tracepoint listener trackers (best-effort;
	 *    if absent/refused, shared override stays 1 so external tracers remain safe). */
	maplesu_tp_registered_fn = (uptr)(void *)&maplesu_l3_sys_enter;
	for (index = 0; index < (u32)sizeof(maplesu_tp_reg_probe); ++index) {
		((u8 *)&maplesu_tp_reg_probe)[index] = 0;
		((u8 *)&maplesu_tp_reg_exist_probe)[index] = 0;
		((u8 *)&maplesu_tp_unreg_probe)[index] = 0;
	}
	maplesu_tp_reg_probe.symbol_name = "tracepoint_probe_register_prio";
	maplesu_tp_reg_probe.pre_handler = maplesu_tp_reg_pre;
	if (register_kprobe(&maplesu_tp_reg_probe) == 0) {
		if (!tp_reg_entry || maplesu_valid_entry_landing(tp_reg_entry, maplesu_tp_reg_probe.addr))
			maplesu_tp_reg_registered = 1;
		else
			unregister_kprobe(&maplesu_tp_reg_probe);
	}
	if (tp_reg_exist_entry != 0) {
		maplesu_tp_reg_exist_probe.symbol_name =
			"tracepoint_probe_register_prio_may_exist";
		maplesu_tp_reg_exist_probe.pre_handler = maplesu_tp_reg_pre;
		if (register_kprobe(&maplesu_tp_reg_exist_probe) == 0) {
			if (maplesu_valid_entry_landing(tp_reg_exist_entry, maplesu_tp_reg_exist_probe.addr))
				maplesu_tp_reg_exist_registered = 1;
			else
				unregister_kprobe(&maplesu_tp_reg_exist_probe);
		}
	}
	maplesu_tp_unreg_probe.symbol_name = "tracepoint_probe_unregister";
	maplesu_tp_unreg_probe.pre_handler = maplesu_tp_unreg_pre;
	if (register_kprobe(&maplesu_tp_unreg_probe) == 0) {
		if (!tp_unreg_entry || maplesu_valid_entry_landing(tp_unreg_entry, maplesu_tp_unreg_probe.addr))
			maplesu_tp_unreg_registered = 1;
		else
			unregister_kprobe(&maplesu_tp_unreg_probe);
	}

	/* Verify task_struct / signal_struct / cred offsets BEFORE enabling __tracepoint_sys_enter.
	 * On OEM kernels with shifted task_struct fields, skip task walking and keep shared_override=1
	 * so init_module never dereferences shifted offsets or corrupts thread_info flags. */
	__atomic_store_n(&maplesu_tp_layout_ok, maplesu_validate_task_walk_layout(), __ATOMIC_RELEASE);
	if (!__atomic_load_n(&maplesu_tp_layout_ok, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&maplesu_tp_shared_override, 1u, __ATOMIC_RELEASE);
		_printk(MAPLESU_TAG "tp layout mismatch; falling back to shared tracepoint mode\n");
	}

	/* 8. Register __tracepoint_sys_enter and prune TIF_SYSCALL_TRACEPOINT off
	 *    every unprivileged task so third-party apps run at 0.0 ns overhead. */
	rc = maplesu_call_tp_reg_prio(maplesu_tp_sys_enter,
				      (void *)maplesu_tp_registered_fn,
				      MAPLESU_NULL, MAPLESU_TP_PRIO_MIN);
	if (rc < 0) {
		if (maplesu_tp_unreg_registered)
			unregister_kprobe(&maplesu_tp_unreg_probe);
		if (maplesu_tp_reg_exist_registered)
			unregister_kprobe(&maplesu_tp_reg_exist_probe);
		if (maplesu_tp_reg_registered)
			unregister_kprobe(&maplesu_tp_reg_probe);
		maplesu_tp_unreg_registered = 0;
		maplesu_tp_reg_exist_registered = 0;
		maplesu_tp_reg_registered = 0;
		unregister_kprobe(&maplesu_ni_probe);
		maplesu_ni_registered = 0;
		unregister_kprobe(&maplesu_avc_probe);
		maplesu_avc_registered = 0;
		maplesu_avc_enabled = 0;
		maplesu_pool_release("sys_enter registration failed", got);
		return rc;
	}
	maplesu_tp_enter_registered = 1;
	if (maplesu_tp_reg_registered && maplesu_tp_unreg_registered &&
	    __atomic_load_n(&maplesu_tp_layout_ok, __ATOMIC_ACQUIRE)) {
		msu_l3_refresh_task_marks();
	} else {
		__atomic_store_n(&maplesu_tp_shared_override, 1u,
				 __ATOMIC_RELEASE);
	}
	maplesu_registered = 1;
	_printk(MAPLESU_TAG "init stage=prctl-ready\n");

#if defined(MAPLESU_DIAG_NO_APP_SU) || defined(MAPLESU_DIAG_NO_SU_COMPAT) || \
	defined(MSU_DIAG_SU_TRACE)
	_printk(MAPLESU_TAG "init diag app_su=%d su_compat=%d su_trace=%d\n",
#ifdef MAPLESU_DIAG_NO_APP_SU
		(int)0,
#else
		(int)1,
#endif
#ifdef MAPLESU_DIAG_NO_SU_COMPAT
		(int)0,
#else
		(int)1,
#endif
#ifdef MSU_DIAG_SU_TRACE
		(int)1);
#else
		(int)0);
#endif
#endif
	maplesu_status_init();
	maplesu_policy_init();

#ifdef MAPLESU_LEGACY_CFI
	_printk(MAPLESU_TAG "tracepoint target=%s carrier=%s pool=%u cfi=0x%08x%08x "
		"credSource=%u enforcing=%u\n", MAPLESU_L3_SYMBOL,
		MAPLESU_L3_CARRIER_SYMBOL, (unsigned)got,
		(unsigned)((u64)MAPLESU_L3_PRE_KCFI_ID >> 32),
		(unsigned)MAPLESU_L3_PRE_KCFI_ID,
		(unsigned)MAPLESU_CRED_SOURCE, (unsigned)enforcing);
#else
	_printk(MAPLESU_TAG "tracepoint target=%s carrier=%s pool=%u pre=0x%08x tp=0x%08x "
		"credSource=%u enforcing=%u\n", MAPLESU_L3_SYMBOL,
		MAPLESU_L3_CARRIER_SYMBOL, (unsigned)got,
		(unsigned)MAPLESU_L3_PRE_KCFI_ID,
		(unsigned)MAPLESU_L3_TRACE_ENTER_KCFI_ID,
		(unsigned)MAPLESU_CRED_SOURCE, (unsigned)enforcing);
#endif

#if MAPLESU_L3_IDENTITY_HIDE
	maplesu_module_mutex = (void *)maplesu_sym("module_mutex");
	maplesu_module_lock =
		(maplesu_mutex_fn)(void *)maplesu_sym("mutex_lock");
	maplesu_module_unlock =
		(maplesu_mutex_fn)(void *)maplesu_sym("mutex_unlock");
	maplesu_kobject_del =
		(maplesu_kobject_del_fn)(void *)maplesu_sym("kobject_del");
	if (maplesu_identity_hide())
		_printk(MAPLESU_TAG "identity hidden (module list, sysfs)\n");
	else
		_printk(MAPLESU_TAG "identity hide unavailable\n");
#else
	_printk(MAPLESU_TAG "identity hide disabled (diagnostic build)\n");
#endif
	return 0;
}

MAPLESU_NOCFI void cleanup_module(void)
{
	u32 held;

	if (!maplesu_registered) {
		_printk(MAPLESU_TAG "cleanup skipped (not registered)\n");
		return;
	}
	maplesu_status_cleanup();
	maplesu_policy_cleanup();
	if (maplesu_tp_enter_registered) {
		maplesu_rcu_lock();
		if (!maplesu_is_sole_tp_listener_rcu_held())
			maplesu_walk_tasks_rcu_held(1);
		maplesu_rcu_unlock();
		(void)maplesu_call_tp_unreg(maplesu_tp_sys_enter,
					    (void *)maplesu_tp_registered_fn,
					    MAPLESU_NULL);
		maplesu_rcu_barrier_wait();
		maplesu_tp_enter_registered = 0;
	}
	if (maplesu_tp_unreg_registered) {
		unregister_kprobe(&maplesu_tp_unreg_probe);
		maplesu_tp_unreg_registered = 0;
	}
	if (maplesu_tp_reg_exist_registered) {
		unregister_kprobe(&maplesu_tp_reg_exist_probe);
		maplesu_tp_reg_exist_registered = 0;
	}
	if (maplesu_tp_reg_registered) {
		unregister_kprobe(&maplesu_tp_reg_probe);
		maplesu_tp_reg_registered = 0;
	}
	if (maplesu_ni_registered) {
		unregister_kprobe(&maplesu_ni_probe);
		maplesu_ni_registered = 0;
	}
	maplesu_ni_retire_all();
	maplesu_registered = 0;
	__atomic_store_n(&maplesu_ready, 0u, __ATOMIC_RELEASE);
	if (maplesu_avc_registered) {
		unregister_kprobe(&maplesu_avc_probe);
		maplesu_avc_registered = 0;
		maplesu_avc_enabled = 0;
	}
	held = __atomic_load_n(&maplesu_pool_count, __ATOMIC_ACQUIRE);
	_printk(MAPLESU_TAG "cleanup symbol=%s unregistered=1 armed=%u pool=%u\n",
		MAPLESU_L3_SYMBOL,
		(unsigned)__atomic_load_n(&maplesu_armed, __ATOMIC_RELAXED),
		(unsigned)held);
#ifdef MAPLESU_L3_BOOT_SDK
	maplesu_su_origin_retire();
#endif
	maplesu_pool_release("module exit", held);
}
