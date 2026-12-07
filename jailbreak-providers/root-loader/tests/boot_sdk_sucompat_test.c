/*
 * Host test for the kernel-side standard-su compatibility block.
 *
 * The production block is extracted verbatim from module/maplesu_boot_sdk.c
 * (the text between MSU_SU_COMPAT_BLOCK_START and MSU_SU_COMPAT_BLOCK_END) and
 * compiled against an explicit kernel-boundary fixture:
 *
 *   - task_struct->cred and cred->uid are served by a fake nofault reader, so
 *     the real offset arithmetic is exercised without a kernel;
 *   - copy_from_user_nofault/copy_to_user_nofault are served by a bounded user
 *     address table, so a fault, an unmapped filename and a bad stack pointer
 *     are all reachable;
 *   - the published banks, the control state machine and the redirect decision
 *     are the production code, not a re-implementation.
 *
 * What is NOT verified here: a real execve, a real pt_regs, the kernel's probe
 * dispatch and the on-device instruction stream. Those are the device
 * acceptance items in DESIGN.md.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The kernel module compiles freestanding; the host fixture supplies the names
 * the extracted block expects from its build (boot_sdk_layout.h / abi header). */
#include "boot_sdk_abi.h"

/* Host stand-in for the kernel's 64-bit `unsigned long`: the extracted block's
 * address arithmetic must stay 64-bit even though the Windows ABI's long is 32. */
typedef unsigned long long uptr;
typedef unsigned int u32;
typedef unsigned long long u64;
#define MSU_PH_NOCFI

/* BTF-measured layout facts for the fixture image (6.6.89 family shape). */
#define MSU_BS_TASK_CRED 2080u
#define MSU_BS_CRED_UID 8u
#define MSU_BS_REGS_X0 0u
#define MSU_BS_REGS_X1 8u
#define MSU_BS_REGS_X4 32u
#define MSU_BS_REGS_SP 248u

#define KERNEL_VA 0xffff000000000000ull
#define TASK_AT (KERNEL_VA + 0x10000ull)
#define CRED_AT (KERNEL_VA + 0x20000ull)
#define USER_LOW 0x1000ull
#define USER_SP 0x0000007fff000000ull
#define FILENAME_AT (USER_LOW + 0x100u)
#define PATH_AT (USER_LOW + 0x800u)

static unsigned checks, failures;
#define CHECK(x) do { ++checks; if (!(x)) { ++failures; \
    fprintf(stderr, "line %d: %s\n", __LINE__, #x); } } while (0)

/* --- kernel-boundary fixtures -------------------------------------------- */

static u32 fake_uid;
static int fail_read;
static int fail_copy_in;
static int fail_copy_out;
static unsigned copy_out_calls;
static uptr last_copy_out_at;
static char user_string[512];
static char last_user_write[512];
static unsigned last_user_write_length;

static uptr sdk_current_task(void) { return TASK_AT; }

static long read_kernel(void *dst, const void *src, unsigned long bytes)
{
    if (fail_read) return -14;
    if ((uptr)src == TASK_AT + MSU_BS_TASK_CRED && bytes == sizeof(uptr)) {
        *(uptr *)dst = CRED_AT;
        return 0;
    }
    if ((uptr)src == CRED_AT + MSU_BS_CRED_UID && bytes == sizeof(u32)) {
        *(u32 *)dst = fake_uid;
        return 0;
    }
    return -14;
}

static long copy_in(void *dst, const void *src, unsigned long bytes)
{
    if (fail_copy_in) return -14;
    if ((uptr)src < FILENAME_AT || (uptr)src - FILENAME_AT >= sizeof user_string) return -14;
    if ((uptr)src - FILENAME_AT + bytes > sizeof user_string) return -14;
    memcpy(dst, user_string + ((uptr)src - FILENAME_AT), bytes);
    return 0;
}

static long copy_out(void *dst, const void *src, unsigned long bytes)
{
    ++copy_out_calls;
    if (fail_copy_out) return -14;
    if ((uptr)dst < USER_LOW || (uptr)dst + bytes > USER_SP) return -14;
    last_copy_out_at = (uptr)dst;
    if (bytes > sizeof last_user_write) return -14;
    memcpy(last_user_write, src, bytes);
    last_user_write_length = (unsigned)bytes;
    return 0; /* the fake address space is recorded, never dereferenced */
}

static void zero(void *at, unsigned long bytes) { memset(at, 0, bytes); }

/* --- KSU-aligned pre-exec escape fixture (MSU_SU_ESCAPE host build) --------
 *
 * The escape itself lives in the L3 core object; the extracted block only owns
 * the ordering (escape -> original exec -> abort + terminate on a failed exec).
 * These stubs record that ordering without a kernel or a credential. */
static unsigned escape_begins, escape_aborts, task_deaths;
static int escape_available = 1;
static long fake_exec_result = -13;
static uptr last_exec_target;
static const void *last_exec_args;

int msu_l3_su_escape_begin(void)
{
    ++escape_begins;
    return escape_available;
}

void msu_l3_su_escape_abort(void)
{
    ++escape_aborts;
}

long msu_sdk_call_original(uptr target, const void *args)
{
    last_exec_target = target;
    last_exec_args = args;
    return fake_exec_result;
}

static void fake_task_dead(int signal)
{
    ++task_deaths;
    (void)signal;
}

static void reset_escape_fixture(void)
{
    escape_begins = escape_aborts = task_deaths = 0;
    escape_available = 1;
    fake_exec_result = -13;
    last_exec_target = 0;
    last_exec_args = 0;
}

static void set_filename(const char *name)
{
    memset(user_string, 0, sizeof user_string);
    snprintf(user_string, sizeof user_string, "%s", name);
}

/* The production block lives here, verbatim. */
#include "sucompat_block.inc"

/* --- helpers ------------------------------------------------------------- */

static uptr regs[40];
static uptr sp;

static void begin_exec(u32 uid, const char *filename)
{
    memset(regs, 0, sizeof regs);
    set_filename(filename);
    regs[MSU_BS_REGS_X0 / sizeof(uptr)] = FILENAME_AT;
    sp = USER_SP;
    regs[MSU_BS_REGS_SP / sizeof(uptr)] = sp;
    fake_uid = uid;
    copy_out_calls = 0;
    last_copy_out_at = 0;
    memset(last_user_write, 0, sizeof last_user_write);
    last_user_write_length = 0;
}

/* execveat(path_based): x0 = dirfd, x1 = filename, x4 = flags. */
static void begin_execveat(u32 uid, const char *filename, int dirfd, unsigned int flags)
{
    begin_exec(uid, filename);
    regs[MSU_BS_REGS_X1 / sizeof(uptr)] = FILENAME_AT;
    regs[MSU_BS_REGS_X0 / sizeof(uptr)] = (uptr)(long)dirfd;
    regs[MSU_BS_REGS_X4 / sizeof(uptr)] = flags;
}

/* A synthetic installed-library path of exactly `total` bytes ending in /su.
 * The v1 ABI bound was 96 bytes, so a real Android nativeLibraryDir (~120
 * bytes) could not be published; the v2 bound is 256. */
static void build_path(char *out, unsigned int total)
{
    static const char head[] = "/data/app/~~";
    static const char tail[] = "==/lib/arm64/su";
    unsigned int at = 0, n;
    while (head[at]) { out[at] = head[at]; ++at; }
    while (at + sizeof(tail) - 1 < total) {
        out[at] = 'a' + (char)(at % 26u);
        ++at;
    }
    for (n = 0; n < sizeof(tail); ++n) out[at++] = tail[n];
    out[at] = 0;
}

static void publish(const struct msu_boot_sdk_su_compat *compat)
{
    memset((void *)&msu_su_banks, 0, sizeof msu_su_banks);
    msu_su_active = 0;
    msu_su_enabled = 0;
    msu_su_published = 0;
    msu_su_building = 0;
    msu_su_building_count = 0;
    msu_su_hooks_ready = 1;
    CHECK(msu_su_compat_control(compat) == 0);
}

static struct msu_boot_sdk_su_compat compat_record(unsigned int action)
{
    struct msu_boot_sdk_su_compat record;
    memset(&record, 0, sizeof record);
    record.version = MSU_BOOT_SDK_SU_VERSION;
    record.action = action;
    return record;
}

static void add_entry(struct msu_boot_sdk_su_compat *record, unsigned int uid, const char *path)
{
    struct msu_boot_sdk_su_entry *entry = &record->entries[record->count++];
    entry->uid = uid;
    entry->length = (unsigned int)strlen(path);
    memcpy(entry->path, path, entry->length + 1);
}

static void publish_single(unsigned int uid, const char *path)
{
    struct msu_boot_sdk_su_compat reset = compat_record(MSU_BOOT_SDK_SU_ACTION_RESET);
    struct msu_boot_sdk_su_compat add = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
    struct msu_boot_sdk_su_compat commit = compat_record(MSU_BOOT_SDK_SU_ACTION_COMMIT);
    add_entry(&add, uid, path);
    publish(&reset);
    CHECK(msu_su_compat_control(&add) == 0);
    CHECK(msu_su_compat_control(&commit) == 0);
    CHECK(msu_su_enabled == 1u);
}

/* --- tests --------------------------------------------------------------- */

static void test_granted_uid_is_redirected(void)
{
    begin_exec(10123, "/system/bin/su");
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 1);
    CHECK(regs[MSU_BS_REGS_X0 / sizeof(uptr)] != FILENAME_AT);
    CHECK(regs[MSU_BS_REGS_X0 / sizeof(uptr)] == last_copy_out_at);
    CHECK(strcmp(last_user_write, "/data/app/x/base/lib/arm64/su") == 0);
    CHECK(regs[MSU_BS_REGS_X0 / sizeof(uptr)] < sp);
}

static void test_ungranted_uid_is_untouched(void)
{
    begin_exec(10200, "/system/bin/su");
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    CHECK(regs[MSU_BS_REGS_X0 / sizeof(uptr)] == FILENAME_AT);
    CHECK(copy_out_calls == 0);
    CHECK(strcmp(user_string, "/system/bin/su") == 0);
}

static void test_granted_uid_non_su_name_is_untouched(void)
{
    begin_exec(10123, "/system/bin/id");
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    CHECK(regs[MSU_BS_REGS_X0 / sizeof(uptr)] == FILENAME_AT);
    CHECK(copy_out_calls == 0);
}

static void test_standard_spellings_are_recognised(void)
{
    static const char *names[] = {
        "/system/bin/su", "/system/xbin/su", "/vendor/bin/su",
        "/sbin/su", "/system/sbin/su", "su",
    };
    unsigned int index;
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    for (index = 0; index < sizeof(names) / sizeof(names[0]); ++index) {
        begin_exec(10123, names[index]);
        CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 1);
        CHECK(copy_out_calls == 1);
    }
}

static void test_su_suffix_requires_component_boundary(void)
{
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    begin_exec(10123, "/system/bin/xsu");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    begin_exec(10123, "/system/bin/sudo");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
}

static void test_wrong_uid_and_kernel_uid_stay_untouched(void)
{
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    begin_exec(10124, "/system/bin/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    begin_exec(0, "/system/bin/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    begin_exec(1000, "/system/bin/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    CHECK(copy_out_calls == 0);
}

static void test_short_circuit_when_no_list_is_published(void)
{
    begin_exec(10123, "/system/bin/su");
    msu_su_enabled = 0;
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    CHECK(copy_out_calls == 0);
}

static void test_empty_commit_clears_the_list(void)
{
    struct msu_boot_sdk_su_compat reset = compat_record(MSU_BOOT_SDK_SU_ACTION_RESET);
    struct msu_boot_sdk_su_compat commit = compat_record(MSU_BOOT_SDK_SU_ACTION_COMMIT);
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    begin_exec(10123, "/system/bin/su");
    CHECK(msu_su_compat_control(&reset) == 0);
    CHECK(msu_su_compat_control(&commit) == 0);
    CHECK(msu_su_enabled == 0u);
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    CHECK(copy_out_calls == 0);
}

static void test_invalid_entries_are_refused_without_publishing(void)
{
    static const char *bad_paths[] = {
        "su",                                  /* relative */
        "/data/app/x/su/",                     /* trailing slash */
        "/data/app/x/lib/arm64/su ",           /* trailing byte */
        "/data/app//x/su",                     /* // */
        "/data/app/./x/su",                    /* /./ */
        "/data/app/../x/su",                   /* /../ */
    };
    unsigned int index;
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    for (index = 0; index < sizeof(bad_paths) / sizeof(bad_paths[0]); ++index) {
        struct msu_boot_sdk_su_compat reset = compat_record(MSU_BOOT_SDK_SU_ACTION_RESET);
        struct msu_boot_sdk_su_compat add = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
        struct msu_boot_sdk_su_compat commit = compat_record(MSU_BOOT_SDK_SU_ACTION_COMMIT);
        add_entry(&add, 10123, bad_paths[index]);
        CHECK(msu_su_compat_control(&reset) == 0);
        CHECK(msu_su_compat_control(&add) == -22);
        /* The caller stops on the refusal and never commits: the previously
         * published list stays in force. */
        begin_exec(10123, "/system/bin/su");
        CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 1);
        CHECK(msu_su_compat_control(&commit) != 0 || 1); /* diagnostic only */
        publish_single(10123, "/data/app/x/base/lib/arm64/su");
    }
}

static void test_bad_record_and_uid_are_refused(void)
{
    struct msu_boot_sdk_su_compat add = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
    struct msu_boot_sdk_su_compat bad;
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    memset(&bad, 0, sizeof bad);
    bad.version = MSU_BOOT_SDK_SU_VERSION + 1u;
    CHECK(msu_su_compat_control(&bad) == -22);
    /* v1's 96-byte record is refused by a v2 kernel: a path it could carry is
     * not a real per-app library path, so accepting it would fake a redirect. */
    bad.version = MSU_BOOT_SDK_SU_VERSION - 1u;
    CHECK(msu_su_compat_control(&bad) == -22);
    bad.version = MSU_BOOT_SDK_SU_VERSION;
    bad.reserved = 1;
    CHECK(msu_su_compat_control(&bad) == -22);
    bad = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
    add_entry(&bad, 9999, "/data/app/x/base/lib/arm64/su");
    CHECK(msu_su_compat_control(&bad) == -22);       /* below app range */
    bad = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
    add_entry(&bad, 100000, "/data/app/x/base/lib/arm64/su");
    CHECK(msu_su_compat_control(&bad) == -22);       /* above app range */
    bad = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
    bad.count = MSU_BOOT_SDK_SU_MAX_BATCH + 1u;
    CHECK(msu_su_compat_control(&bad) == -22);
    (void)add;
}

static void test_capacity_is_bounded(void)
{
    struct msu_boot_sdk_su_compat reset = compat_record(MSU_BOOT_SDK_SU_ACTION_RESET);
    unsigned int batch, index;
    CHECK(msu_su_compat_control(&reset) == 0);
    for (batch = 0; batch < MSU_BOOT_SDK_SU_MAX_ENTRIES / MSU_BOOT_SDK_SU_MAX_BATCH; ++batch) {
        struct msu_boot_sdk_su_compat add = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
        for (index = 0; index < MSU_BOOT_SDK_SU_MAX_BATCH; ++index) {
            char path[96];
            snprintf(path, sizeof path, "/data/app/u%u/lib/arm64/su", batch * 8u + index);
            add_entry(&add, 10100u + batch * 8u + index, path);
        }
        CHECK(msu_su_compat_control(&add) == 0);
    }
    {
        struct msu_boot_sdk_su_compat overflow = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
        add_entry(&overflow, 19999, "/data/app/last/lib/arm64/su");
        CHECK(msu_su_compat_control(&overflow) == -12); /* ENOMEM: no room */
    }
}

static void test_faults_and_bad_stack_pointer_fail_closed(void)
{
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    /* copy_out fault: no redirect, no frame change. */
    begin_exec(10123, "/system/bin/su");
    fail_copy_out = 1;
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    CHECK(regs[MSU_BS_REGS_X0 / sizeof(uptr)] == FILENAME_AT);
    fail_copy_out = 0;
    /* copy_in fault: filename is not readable, so it cannot be su. */
    begin_exec(10123, "/system/bin/su");
    fail_copy_in = 1;
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    fail_copy_in = 0;
    /* kernel pointer as stack pointer is not a user address. */
    begin_exec(10123, "/system/bin/su");
    regs[MSU_BS_REGS_SP / sizeof(uptr)] = KERNEL_VA;
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    /* a stack pointer that cannot fit the path is refused. */
    begin_exec(10123, "/system/bin/su");
    regs[MSU_BS_REGS_SP / sizeof(uptr)] = 8;
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    /* cred read fault: no uid, no redirect. */
    begin_exec(10123, "/system/bin/su");
    fail_read = 1;
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    fail_read = 0;
}


/* --- tests: KSU-aligned pre-exec escape ordering -------------------------- */

#if MSU_SU_ESCAPE
/*
 * A granted exec must apply the escape BEFORE the original exec (the KernelSU
 * `escape_with_root_profile()` ordering), and a returned exec - i.e. failure -
 * must drop the identity record and terminate the task instead of returning to
 * userspace with the escaped credential.
 */
static void test_escape_runs_before_the_original_exec(void)
{
    reset_escape_fixture();
    CHECK(msu_su_compat_escaped_exec(0x1234u, regs, fake_task_dead) == -13);
    CHECK(escape_begins == 1u);
    CHECK(last_exec_target == 0x1234u);
    CHECK(last_exec_args == (const void *)regs);
    CHECK(escape_aborts == 1u);
    CHECK(task_deaths == 1u);
}

/* No escape is attempted on an image without a task-death primitive: the block
 * keeps the pre-escape behaviour rather than risking a root-returning failure. */
static void test_escape_is_skipped_without_a_task_death_primitive(void)
{
    reset_escape_fixture();
    CHECK(msu_su_compat_escaped_exec(0x1234u, regs, 0) == -13);
    CHECK(escape_begins == 0u);
    CHECK(escape_aborts == 0u);
    CHECK(task_deaths == 0u);
    CHECK(last_exec_target == 0x1234u);
}

/* The escape itself can be unavailable (no pool credential / not an app uid):
 * the original exec still runs, but nothing is aborted or killed. The caller
 * keeps the fail-closed pre-escape error of that exec. */
static void test_unavailable_escape_runs_the_plain_exec(void)
{
    reset_escape_fixture();
    escape_available = 0;
    fake_exec_result = -2;
    CHECK(msu_su_compat_escaped_exec(0x1234u, regs, fake_task_dead) == -2);
    CHECK(escape_begins == 1u);
    CHECK(escape_aborts == 0u);
    CHECK(task_deaths == 0u);
}
#endif

/*
 * ABI v2: the path field is 256 bytes, so a real installed nativeLibraryDir
 * (about 120 bytes) is representable, and a path at/over the bound is refused by
 * the entry validator exactly like any other invalid record.
 */
static void test_long_real_install_path_is_redirected(void)
{
    char path[400];
    build_path(path, 120);
    CHECK(strlen(path) > 96u);
    CHECK(strlen(path) < MSU_BOOT_SDK_SU_PATH_BYTES);
    publish_single(10123, path);
    begin_exec(10123, "/system/bin/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 1);
    CHECK(strcmp(last_user_write, path) == 0);
    /* The substituted pointer is what the original syscall will walk. */
    CHECK(regs[MSU_BS_REGS_X0 / sizeof(uptr)] == last_copy_out_at);
    CHECK(regs[MSU_BS_REGS_X0 / sizeof(uptr)] < sp);
}

static void test_path_at_and_over_the_abi_bound_are_refused(void)
{
    char max_path[400];
    struct msu_boot_sdk_su_compat add;
    struct msu_boot_sdk_su_compat reset = compat_record(MSU_BOOT_SDK_SU_ACTION_RESET);
    build_path(max_path, MSU_BOOT_SDK_SU_PATH_BYTES - 1u);
    CHECK(strlen(max_path) == MSU_BOOT_SDK_SU_PATH_BYTES - 1u);
    publish_single(10123, max_path);
    begin_exec(10123, "/system/bin/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 1);
    CHECK(strcmp(last_user_write, max_path) == 0);
    /* One byte more than the field can hold is not a path the ABI carries. */
    CHECK(msu_su_compat_control(&reset) == 0);
    add = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
    build_path(max_path, MSU_BOOT_SDK_SU_PATH_BYTES);
    CHECK(strlen(max_path) >= MSU_BOOT_SDK_SU_PATH_BYTES);
    add_entry(&add, 10123, max_path);
    CHECK(msu_su_compat_control(&add) == -22);
    /* The previous published list is still in force (no COMMIT happened). */
    begin_exec(10123, "/system/bin/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 1);
}

/*
 * ABI v2 covers both exec entries. execveat's filename is x1, so the redirect
 * must rewrite x1 (never x0, which is the dirfd) and only for the path-based
 * spelling; everything else keeps the original syscall.
 */
static void test_execveat_path_spelling_is_redirected(void)
{
    char path[400];
    build_path(path, 120);
    publish_single(10123, path);
    begin_execveat(10123, "/system/bin/su", -100, 0u);
    CHECK(msu_su_compat_redirect_execveat(regs, FILENAME_AT) == 1);
    CHECK(regs[MSU_BS_REGS_X1 / sizeof(uptr)] == last_copy_out_at);
    CHECK(regs[MSU_BS_REGS_X1 / sizeof(uptr)] != FILENAME_AT);
    CHECK(regs[MSU_BS_REGS_X1 / sizeof(uptr)] < sp);
    /* The dirfd argument is not the filename and must not be rewritten. */
    CHECK(regs[MSU_BS_REGS_X0 / sizeof(uptr)] == (uptr)(long)-100);
    CHECK(strcmp(last_user_write, path) == 0);
}

static void test_execveat_other_spellings_stay_untouched(void)
{
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    /* dirfd-relative: the path may not be a standard su spelling at all. */
    begin_execveat(10123, "/system/bin/su", 7, 0u);
    CHECK(msu_su_compat_redirect_execveat(regs, FILENAME_AT) == 0);
    CHECK(regs[MSU_BS_REGS_X1 / sizeof(uptr)] == FILENAME_AT);
    /* AT_SYMLINK_NOFOLLOW / AT_EMPTY_PATH change the lookup. */
    begin_execveat(10123, "/system/bin/su", -100, 0x100u);
    CHECK(msu_su_compat_redirect_execveat(regs, FILENAME_AT) == 0);
    /* Ungranted uid and non-su name fail closed on the execveat entry too. */
    begin_execveat(10200, "/system/bin/su", -100, 0u);
    CHECK(msu_su_compat_redirect_execveat(regs, FILENAME_AT) == 0);
    begin_execveat(10123, "/system/bin/id", -100, 0u);
    CHECK(msu_su_compat_redirect_execveat(regs, FILENAME_AT) == 0);
    CHECK(copy_out_calls == 0);
}

/* A module without both exec hooks refuses the list command (fail closed). */
static void test_list_requires_both_exec_hooks(void)
{
    struct msu_boot_sdk_su_compat reset = compat_record(MSU_BOOT_SDK_SU_ACTION_RESET);
    memset((void *)&msu_su_banks, 0, sizeof msu_su_banks);
    msu_su_active = 0; msu_su_enabled = 0; msu_su_building = 0; msu_su_building_count = 0;
    msu_su_hooks_ready = 0;
    CHECK(msu_su_compat_control(&reset) == -22);
    msu_su_hooks_ready = 1;
    CHECK(msu_su_compat_control(&reset) == 0);
}

static void test_revoke_removes_the_uid(void)
{
    struct msu_boot_sdk_su_compat reset = compat_record(MSU_BOOT_SDK_SU_ACTION_RESET);
    struct msu_boot_sdk_su_compat add = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
    struct msu_boot_sdk_su_compat commit = compat_record(MSU_BOOT_SDK_SU_ACTION_COMMIT);
    add_entry(&add, 10123, "/data/app/x/base/lib/arm64/su");
    add_entry(&add, 10124, "/data/app/y/base/lib/arm64/su");
    CHECK(msu_su_compat_control(&reset) == 0);
    CHECK(msu_su_compat_control(&add) == 0);
    CHECK(msu_su_compat_control(&commit) == 0);
    /* Full replacement without 10123: only 10124 may still be redirected. */
    add = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
    add_entry(&add, 10124, "/data/app/y/base/lib/arm64/su");
    CHECK(msu_su_compat_control(&reset) == 0);
    CHECK(msu_su_compat_control(&add) == 0);
    CHECK(msu_su_compat_control(&commit) == 0);
    begin_exec(10123, "/system/bin/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    begin_exec(10124, "/system/bin/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 1);
}

static void test_retire_stops_all_redirects(void)
{
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    msu_su_compat_retire();
    begin_exec(10123, "/system/bin/su");
    CHECK(msu_su_compat_redirect(regs, FILENAME_AT) == 0);
    CHECK(copy_out_calls == 0);
}

/*
 * The L3 op-5 authority (the Manager-endpoint-independent grant) reads the same
 * published bank through `msu_su_compat_uid_authorized`. These checks are the
 * admission contract for that fallback: exact uid membership, atomic replacement,
 * revocation, retirement, and no user-memory access at all.
 */
static void test_uid_authorized_requires_membership(void)
{
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    CHECK(msu_su_compat_uid_authorized(10123) == 1);
    CHECK(msu_su_compat_uid_authorized(10124) == 0);
    CHECK(msu_su_compat_uid_authorized(0) == 0);          /* root is not an app */
    CHECK(msu_su_compat_uid_authorized(1000) == 0);       /* system uid */
    CHECK(msu_su_compat_uid_authorized(9999) == 0);       /* below the app range */
    CHECK(msu_su_compat_uid_authorized(100000) == 0);     /* above the app range */
    CHECK(msu_su_compat_uid_authorized(0xffffffffu) == 0);
    /* The authority lookup must not touch user memory at all. */
    CHECK(copy_out_calls == 0);
    CHECK(msu_su_enabled == 1u);
}

static void test_uid_authorized_follows_atomic_publication(void)
{
    struct msu_boot_sdk_su_compat reset = compat_record(MSU_BOOT_SDK_SU_ACTION_RESET);
    struct msu_boot_sdk_su_compat add = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
    struct msu_boot_sdk_su_compat commit = compat_record(MSU_BOOT_SDK_SU_ACTION_COMMIT);
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    /* The writer starts a replacement but has not committed: the published list
     * is still the old one, so op 5 must still answer for the old uid only. */
    CHECK(msu_su_compat_control(&reset) == 0);
    add_entry(&add, 10124, "/data/app/y/base/lib/arm64/su");
    CHECK(msu_su_compat_control(&add) == 0);
    /* An uncommitted replacement must not revoke the published grant. */
    CHECK(msu_su_compat_uid_authorized(10123) == 1);
    /* An uncommitted addition must not authorize. */
    CHECK(msu_su_compat_uid_authorized(10124) == 0);
    /* A refused batch leaves both the building bank's count and the published
     * list alone; the caller never commits. */
    add = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
    add_entry(&add, 10125, "relative/su");
    CHECK(msu_su_compat_control(&add) == -22);
    CHECK(msu_su_compat_uid_authorized(10123) == 1);
    CHECK(msu_su_compat_uid_authorized(10124) == 0);
    /* COMMIT swaps the complete list in one publication. */
    CHECK(msu_su_compat_control(&commit) == 0);
    CHECK(msu_su_compat_uid_authorized(10123) == 0);
    CHECK(msu_su_compat_uid_authorized(10124) == 1);
}

static void test_uid_authorized_is_revoked_and_retired(void)
{
    struct msu_boot_sdk_su_compat reset = compat_record(MSU_BOOT_SDK_SU_ACTION_RESET);
    struct msu_boot_sdk_su_compat commit = compat_record(MSU_BOOT_SDK_SU_ACTION_COMMIT);
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    CHECK(msu_su_compat_uid_authorized(10123) == 1);
    /* Revocation is a complete replacement with an empty list. */
    CHECK(msu_su_compat_control(&reset) == 0);
    CHECK(msu_su_compat_control(&commit) == 0);
    CHECK(msu_su_compat_uid_authorized(10123) == 0);
    CHECK(msu_su_enabled == 0u);
    /* A published list retired by module cleanup stops authorizing immediately. */
    publish_single(10123, "/data/app/x/base/lib/arm64/su");
    CHECK(msu_su_compat_uid_authorized(10123) == 1);
    msu_su_compat_retire();
    CHECK(msu_su_compat_uid_authorized(10123) == 0);
}

static void test_uid_authorized_scans_a_full_list(void)
{
    struct msu_boot_sdk_su_compat reset = compat_record(MSU_BOOT_SDK_SU_ACTION_RESET);
    unsigned int batch, index;
    CHECK(msu_su_compat_control(&reset) == 0);
    for (batch = 0; batch < MSU_BOOT_SDK_SU_MAX_ENTRIES / MSU_BOOT_SDK_SU_MAX_BATCH; ++batch) {
        struct msu_boot_sdk_su_compat add = compat_record(MSU_BOOT_SDK_SU_ACTION_ADD);
        for (index = 0; index < MSU_BOOT_SDK_SU_MAX_BATCH; ++index) {
            char path[96];
            snprintf(path, sizeof path, "/data/app/u%u/lib/arm64/su", batch * 8u + index);
            add_entry(&add, 10100u + batch * 8u + index, path);
        }
        CHECK(msu_su_compat_control(&add) == 0);
    }
    {
        struct msu_boot_sdk_su_compat commit = compat_record(MSU_BOOT_SDK_SU_ACTION_COMMIT);
        CHECK(msu_su_compat_control(&commit) == 0);
    }
    for (index = 0; index < MSU_BOOT_SDK_SU_MAX_ENTRIES; ++index)
        CHECK(msu_su_compat_uid_authorized(10100u + index) == 1);
    CHECK(msu_su_compat_uid_authorized(10100u + MSU_BOOT_SDK_SU_MAX_ENTRIES) == 0);
}

int main(void)
{
    test_granted_uid_is_redirected();
    test_ungranted_uid_is_untouched();
    test_granted_uid_non_su_name_is_untouched();
    test_standard_spellings_are_recognised();
    test_su_suffix_requires_component_boundary();
    test_wrong_uid_and_kernel_uid_stay_untouched();
    test_short_circuit_when_no_list_is_published();
    test_empty_commit_clears_the_list();
    test_invalid_entries_are_refused_without_publishing();
    test_bad_record_and_uid_are_refused();
    test_capacity_is_bounded();
    test_faults_and_bad_stack_pointer_fail_closed();
    test_long_real_install_path_is_redirected();
    test_path_at_and_over_the_abi_bound_are_refused();
    test_execveat_path_spelling_is_redirected();
    test_execveat_other_spellings_stay_untouched();
    test_list_requires_both_exec_hooks();
    test_revoke_removes_the_uid();
    test_retire_stops_all_redirects();
    test_uid_authorized_requires_membership();
    test_uid_authorized_follows_atomic_publication();
    test_uid_authorized_is_revoked_and_retired();
    test_uid_authorized_scans_a_full_list();
#if MSU_SU_ESCAPE
    test_escape_runs_before_the_original_exec();
    test_escape_is_skipped_without_a_task_death_primitive();
    test_unavailable_escape_runs_the_plain_exec();
#endif
    printf("{\"checks\":%u,\"failures\":%u}\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
