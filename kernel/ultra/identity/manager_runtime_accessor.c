// SPDX-License-Identifier: GPL-3.0-only
#include <linux/compiler.h>
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "manager_runtime_accessor.h"
#include "native_lookup.h"
#ifdef MODULE
#include <linux/binfmts.h>
#include <linux/jump_label.h>
#include <linux/tracepoint.h>
#include <asm/ptrace.h>
#include "manager_dynamic_layout.h"
#include "manager_su_runtime_target_profile.h"
#endif

#define MSU_ACCESSOR_WORDS 128U
#define MSU_ACCESSOR_MAX_FACTS 64U
struct msu_accessor_value { u32 kind, field, offset; };
struct msu_accessor_fact {
    const char *owner, *member;
    struct msu_runtime_btf_field field;
};
static struct msu_accessor_fact accessor_facts[MSU_ACCESSOR_MAX_FACTS];
static struct msu_accessor_fact accessor_staging[MSU_ACCESSOR_MAX_FACTS];
static u32 accessor_count;
static bool accessor_ready;

static inline u64 accessor_untag_va(u64 addr)
{
    return ((addr & (1ULL << 55)) && ((addr >> 56) >= 0xf0ULL))
        ? (addr | (0xffULL << 56)) : addr;
}

static inline bool accessor_is_kva(u64 addr)
{
    return (addr & (1ULL << 55)) != 0 &&
        accessor_untag_va(addr) >= 0xffff000000000000ULL;
}

static void accessor_add(u32 *count, const char *owner, const char *member,
    u32 offset, u32 bytes, u32 owner_bytes, u32 kind)
{
    u32 i;
    for (i = 0; i < *count; ++i) {
        if (!strcmp(accessor_staging[i].owner, owner) &&
            !strcmp(accessor_staging[i].member, member)) {
            accessor_staging[i].field = (struct msu_runtime_btf_field){
                .offset = offset, .bytes = bytes,
                .owner_bytes = owner_bytes, .kind = kind,
            };
            return;
        }
    }
    if (*count < MSU_ACCESSOR_MAX_FACTS) {
        accessor_staging[(*count)++] = (struct msu_accessor_fact){
            .owner = owner, .member = member,
            .field = { .offset = offset, .bytes = bytes,
                .owner_bytes = owner_bytes, .kind = kind },
        };
    }
}

static bool accessor_staging_has(u32 count, const char *owner, const char *member, u32 *out_off)
{
    u32 i;
    for (i = 0; i < count; ++i) {
        if (!strcmp(accessor_staging[i].owner, owner) &&
            !strcmp(accessor_staging[i].member, member)) {
            if (out_off) *out_off = accessor_staging[i].field.offset;
            return true;
        }
    }
    return false;
}

static int accessor_find_u64(unsigned long base, u32 limit, u64 target, u32 *out_off)
{
    u32 off, matches = 0, found = 0;
    u64 want = accessor_untag_va(target);
    if (!base || !target || limit < sizeof(u64)) return -ENOENT;
    for (off = 0; off + sizeof(u64) <= limit; off += sizeof(u64)) {
        u64 val = 0;
        if (copy_from_kernel_nofault(&val, (const void *)(base + off), sizeof(val)))
            break;
        if (accessor_untag_va(val) == want) {
            found = off;
            matches++;
            if (matches > 1) return -ENOTUNIQ;
        }
    }
    if (matches != 1) return -ENOENT;
    *out_off = found;
    return 0;
}

static int accessor_find_u64_pair(unsigned long base, u32 limit, u64 first, u64 second, u32 *out_off)
{
    u32 off, matches = 0, found = 0;
    u64 want_a = accessor_untag_va(first), want_b = accessor_untag_va(second);
    if (!base || limit < 2 * sizeof(u64)) return -ENOENT;
    for (off = 0; off + 2 * sizeof(u64) <= limit; off += sizeof(u64)) {
        u64 pair[2] = {0, 0};
        if (copy_from_kernel_nofault(pair, (const void *)(base + off), sizeof(pair)))
            break;
        if (accessor_untag_va(pair[0]) == want_a && accessor_untag_va(pair[1]) == want_b) {
            found = off;
            matches++;
            if (matches > 1) return -ENOTUNIQ;
        }
    }
    if (matches != 1) return -ENOENT;
    *out_off = found;
    return 0;
}

static int accessor_find_comm(unsigned long init_task_addr, u32 task_bytes, u32 *out_off)
{
    u32 off, matches = 0, found = 0;
    if (!init_task_addr || task_bytes < 16U) return -ENOENT;
    for (off = 0; off + 16U <= task_bytes; off += 4U) {
        char buf[16];
        if (copy_from_kernel_nofault(buf, (const void *)(init_task_addr + off), sizeof(buf)))
            break;
        if ((!memcmp(buf, "swapper/0", 10) || !memcmp(buf, "swapper\0", 8)) && buf[15] == '\0') {
            found = off;
            matches++;
            if (matches > 1) return -ENOTUNIQ;
        }
    }
    if (matches != 1) return -ENOENT;
    *out_off = found;
    return 0;
}

static int accessor_find_cred_uid_from_caps(unsigned long init_cred_addr, u32 scan_limit, u32 *out_off)
{
    static const u32 candidates[] = { 4U, 8U, 0x18U, 0x20U };
    u32 i;
    if (!init_cred_addr) return -ENOENT;
    for (i = 0; i < ARRAY_SIZE(candidates); ++i) {
        u32 base = candidates[i], ids[9], k;
        u64 caps[5];
        bool zero_ids = true;
        if (base + 36U + sizeof(caps) > scan_limit) continue;
        if (copy_from_kernel_nofault(ids, (const void *)(init_cred_addr + base), sizeof(ids)))
            continue;
        for (k = 0; k < 9; ++k) {
            if (ids[k] != 0U) { zero_ids = false; break; }
        }
        if (!zero_ids) continue;
        if (copy_from_kernel_nofault(caps, (const void *)(init_cred_addr + base + 36U), sizeof(caps)))
            continue;
        /* cap_inheritable == 0, cap_permitted != 0, cap_effective == cap_permitted,
         * cap_bset == cap_permitted, cap_ambient == 0 on live init_cred. */
        if (caps[0] == 0ULL && caps[1] != 0ULL && caps[2] == caps[1] &&
            caps[3] == caps[1] && caps[4] == 0ULL) {
            *out_off = base;
            return 0;
        }
    }
    return -ENOENT;
}

static noinline unsigned int accessor_cache_size_prototype(struct kmem_cache *cache)
{
    (void)cache;
    return 0;
}
_Static_assert(__builtin_types_compatible_p(typeof(&accessor_cache_size_prototype),
    typeof(&kmem_cache_size)), "native slab object size prototype");

static int accessor_owner(unsigned long (*lookup)(const char *),
    unsigned int (*size_of)(struct kmem_cache *), const char *symbol, u32 *bytes)
{
    unsigned long slot = lookup(symbol);
    struct kmem_cache *cache;
    unsigned int size;
    if (!slot || (slot & (sizeof(cache) - 1))) return -ENOENT;
    if (copy_from_kernel_nofault(&cache, (const void *)slot, sizeof(cache))) return -EFAULT;
    if (!cache || ((unsigned long)cache & (sizeof(void *) - 1))) return -EINVAL;
    /* The native accessor reads its own private slab layout. Object size is
     * allocation evidence; neither symbol spacing nor a compiled sizeof is used. */
    size = size_of(cache);
    if (!size || size > (1U << 20)) return -EOPNOTSUPP;
    *bytes = size;
    return 0;
}

int msu_runtime_facts_cache_extent(const char *cache_symbol, u32 *output)
{
    unsigned int (*size_of)(struct kmem_cache *);
    unsigned long function;
    int error;
    if (!cache_symbol || !*cache_symbol || !output) return -EINVAL;
    error = msu_init_bridge_resolve_cfi("kmem_cache_size", (void *)accessor_cache_size_prototype, &function);
    if (error) return error;
    size_of = (typeof(size_of))function;
    return accessor_owner(msu_init_bridge_lookup, size_of, cache_symbol, output);
}

static bool accessor_hint(u32 word)
{
    return word == 0xd503201fU || word == 0xd503233fU || word == 0xd50323bfU ||
        word == 0xd503211fU || word == 0xd503219fU ||
        (word & 0xffffff3fU) == 0xd503241fU;
}

static bool accessor_prologue_or_skip(u32 word)
{
    /* PAC/BTI/NOP hints */
    if (accessor_hint(word)) return true;
    /* SCS push/pop: STR X30, [X18], #8 / LDR X30, [X18, #-8]! */
    if (word == 0xf800865eU || word == 0xf85f8e5eU) return true;
    /* SUB/ADD SP, SP, #imm or ADD X29, SP, #imm */
    if ((word & 0xffc003ffU) == 0xd10003ffU || (word & 0xffc003ffU) == 0x910003ffU ||
        (word & 0xffc003ffU) == 0x910003fdU) return true;
    /* STP/LDP onto SP (frame/callee-save save/restore) */
    if ((word & 0x3bc003e0U) == 0x290003e0U || (word & 0x3bc003e0U) == 0x298003e0U ||
        (word & 0x3bc003e0U) == 0x288003e0U) return true;
    return false;
}

/* Witness target-text accessors (supports PAC/BTI/SCS/frame prologues,
 * CONFIG_USER_NS=y from_kuid_munged, LDRSW for seccomp.mode, and
 * CONFIG_THREAD_INFO_IN_TASK=n SP_EL0 -> +0x10 task dereference). */
static int accessor_getter(const char *name, bool task_scalar,
    struct msu_accessor_value *output)
{
    struct msu_accessor_value values[32] = {0};
    struct msu_accessor_value witnessed = {0};
    unsigned long address, bytes, at;
    bool has_witness = false;
    int error = msu_init_bridge_lookup_size(name, &address, &bytes);
    if (error) return error;
    if (bytes < 4 || (bytes & 3)) return -EOPNOTSUPP;
    if (bytes > MSU_ACCESSOR_WORDS * 4) bytes = MSU_ACCESSOR_WORDS * 4;
    for (at = 0; at < bytes; at += 4) {
        u32 word, rd, rn, rm;
        if (copy_from_kernel_nofault(&word, (const void *)(address + at), sizeof(word))) return -EFAULT;
        rd = word & 31; rn = word >> 5 & 31; rm = word >> 16 & 31;
        if (accessor_prologue_or_skip(word)) continue;
        if (word == 0xd65f03c0U) {
            if ((!task_scalar && values[0].kind == 3 && !(values[0].field & 7) &&
                 !(values[0].offset & 3)) ||
                (task_scalar && values[0].kind == 4 && !(values[0].offset & 3))) {
                *output = values[0];
                return 0;
            }
            if (has_witness) {
                *output = witnessed;
                return 0;
            }
            return -EOPNOTSUPP;
        }
        /* BL/B to from_kuid_munged after loading cred->uid (CONFIG_USER_NS=y): accept witnessed value. */
        if ((word & 0x7c000000U) == 0x14000000U) {
            if (has_witness) {
                *output = witnessed;
                return 0;
            }
            return -EOPNOTSUPP;
        }
        if ((word & 0xffffffe0U) == 0xd5384100U) {
            values[rd] = (struct msu_accessor_value){ .kind = 1 }; /* SP_EL0 current or thread_info */
        } else if ((word & 0x7fe0ffe0U) == 0x2a0003e0U) {
            values[rd] = (word & 0x80000000U) || values[rm].kind == 3 || values[rm].kind == 4 ?
                values[rm] : (struct msu_accessor_value){0};
        } else if ((word & 0x3b000000U) == 0x39000000U && !(word & (1U << 26))) {
            u32 width = 1U << (word >> 30), operation = word >> 22 & 3;
            u32 offset = (word >> 10 & 4095) * width;
            struct msu_accessor_value base = values[rn], next = {0};
            /* Accept LDR (op=1) and LDRSW (op=2, width=4, e.g. prctl_get_seccomp). */
            if (operation != 1 && !(operation == 2 && width == 4)) {
                values[rd] = next;
                values[31] = (struct msu_accessor_value){0};
                continue;
            }
            if (base.kind == 1 && width == 8 && !task_scalar) {
                /* On THREAD_INFO_IN_TASK=n (4.4/4.9), SP_EL0 + 0x10 is thread_info->task. */
                next = (struct msu_accessor_value){ .kind = 2, .field = offset };
            } else if (base.kind == 2 && width == 8 && !task_scalar && base.field == 0x10U) {
                /* Second 8-byte hop from SP_EL0 + 0x10 -> task->cred. */
                next = (struct msu_accessor_value){ .kind = 2, .field = offset };
            } else if (base.kind == 2 && width == 4 && !task_scalar) {
                next = (struct msu_accessor_value){ .kind = 3, .field = base.field, .offset = offset };
                if (!(next.field & 7) && !(next.offset & 3)) {
                    witnessed = next;
                    has_witness = true;
                }
            } else if (base.kind == 1 && width == 8 && task_scalar && offset == 0x10U) {
                /* THREAD_INFO_IN_TASK=n: thread_info->task. */
                next = (struct msu_accessor_value){ .kind = 1 };
            } else if (base.kind == 1 && width == 4 && task_scalar) {
                next = (struct msu_accessor_value){ .kind = 4, .offset = offset };
                if (!(next.offset & 3)) {
                    witnessed = next;
                    has_witness = true;
                }
            }
            values[rd] = next;
        } else if ((word & 0x9f000000U) == 0x90000000U || (word & 0x7f800000U) == 0x11000000U ||
                   (word & 0x7f800000U) == 0x31000000U || (word & 0x7f800000U) == 0x51000000U ||
                   (word & 0x7f800000U) == 0x71000000U) {
            /* ADRP/ADD/ADDS/SUB/SUBS (e.g. loading &init_user_ns or CMP before from_kuid_munged):
             * clear destination reg tracking and continue scanning. */
            if (rd < 31) values[rd] = (struct msu_accessor_value){0};
        } else {
            if (has_witness) {
                *output = witnessed;
                return 0;
            }
            return -EOPNOTSUPP;
        }
        values[31] = (struct msu_accessor_value){0};
    }
    if (has_witness) {
        *output = witnessed;
        return 0;
    }
    return -EOPNOTSUPP;
}

static int accessor_id(const char *first, const char *second, struct msu_accessor_value *output)
{
    struct msu_accessor_value selected = {0}, candidate;
    const char *names[2] = {first, second};
    unsigned int i, matches = 0;
    for (i = 0; i < 2; ++i) {
        int error = accessor_getter(names[i], false, &candidate);
        if (error == -ENOENT) continue;
        if (error) return error;
        if (matches && memcmp(&selected, &candidate, sizeof(candidate))) return -ENOTUNIQ;
        selected = candidate; matches++;
    }
    if (!matches) return -ENOENT;
    *output = selected;
    return 0;
}

noinline __used __visible int msu_runtime_accessor_init(unsigned long (*lookup)(const char *),
    int (*resolve_cfi)(const char *, const void *, unsigned long *))
{
    struct msu_accessor_value uid = {0}, euid = {0}, seccomp = {0};
    unsigned int (*size_of)(struct kmem_cache *) = NULL;
    unsigned long function = 0;
    unsigned long init_task_addr, init_cred_addr, init_mm_addr, init_fs_addr;
    unsigned long init_files_addr, init_nsproxy_addr, init_signals_addr, init_sighand_addr;
    unsigned long init_user_ns_addr, init_groups_addr, root_user_addr, init_stack_addr;
    u32 task_bytes = 0, cred_bytes = 0, count = 0;
    u32 cred_off = ~0U, uid_off = ~0U, euid_off = ~0U, off = 0;
    int error, uid_err, euid_err;

    WRITE_ONCE(accessor_ready, false);
    if (!lookup || !resolve_cfi) return -EINVAL;
    memset(accessor_staging, 0, sizeof(accessor_staging));

    if (!resolve_cfi("kmem_cache_size", (void *)accessor_cache_size_prototype, &function)) {
        size_of = (typeof(size_of))function;
        (void)accessor_owner(lookup, size_of, "task_struct_cachep", &task_bytes);
        (void)accessor_owner(lookup, size_of, "cred_jar", &cred_bytes);
    }

    init_task_addr = lookup("init_task");
    init_cred_addr = lookup("init_cred");
    if (!task_bytes && init_task_addr) task_bytes = 16384U;
    if (!cred_bytes && init_cred_addr) cred_bytes = 256U;
    if (!task_bytes || !cred_bytes) return -ENOENT;

    /* 1. Live singleton probing on untagged .data init_task & init_cred (100% MTE-safe,
     *    works across 4.4..6.18 regardless of CONFIG_DEBUG_INFO_BTF / USER_NS / CFI / LTO). */
    if (init_task_addr && init_cred_addr &&
        !accessor_find_u64_pair(init_task_addr, task_bytes, init_cred_addr, init_cred_addr, &off)) {
        accessor_add(&count, "task_struct", "real_cred", off, 8, task_bytes, 2);
        accessor_add(&count, "task_struct", "cred", off + 8U, 8, task_bytes, 2);
        cred_off = off + 8U;
    }
    if (init_task_addr) {
        if (!accessor_find_comm(init_task_addr, task_bytes, &off))
            accessor_add(&count, "task_struct", "comm", off, 16, task_bytes, 3);
        init_mm_addr = lookup("init_mm");
        if (init_mm_addr && !accessor_find_u64_pair(init_task_addr, task_bytes, 0ULL, init_mm_addr, &off))
            accessor_add(&count, "task_struct", "mm", off, 8, task_bytes, 2);
        init_fs_addr = lookup("init_fs");
        if (init_fs_addr && !accessor_find_u64(init_task_addr, task_bytes, init_fs_addr, &off))
            accessor_add(&count, "task_struct", "fs", off, 8, task_bytes, 2);
        init_files_addr = lookup("init_files");
        if (init_files_addr && !accessor_find_u64(init_task_addr, task_bytes, init_files_addr, &off))
            accessor_add(&count, "task_struct", "files", off, 8, task_bytes, 2);
        init_nsproxy_addr = lookup("init_nsproxy");
        if (init_nsproxy_addr && !accessor_find_u64(init_task_addr, task_bytes, init_nsproxy_addr, &off))
            accessor_add(&count, "task_struct", "nsproxy", off, 8, task_bytes, 2);
        init_signals_addr = lookup("init_signals");
        if (init_signals_addr && !accessor_find_u64(init_task_addr, task_bytes, init_signals_addr, &off))
            accessor_add(&count, "task_struct", "signal", off, 8, task_bytes, 2);
        init_sighand_addr = lookup("init_sighand");
        if (init_sighand_addr && !accessor_find_u64(init_task_addr, task_bytes, init_sighand_addr, &off))
            accessor_add(&count, "task_struct", "sighand", off, 8, task_bytes, 2);
        if (!accessor_find_u64_pair(init_task_addr, task_bytes, init_task_addr, init_task_addr, &off))
            accessor_add(&count, "task_struct", "real_parent", off, 8, task_bytes, 2);
        init_stack_addr = lookup("init_thread_union");
        if (!init_stack_addr) init_stack_addr = lookup("init_stack");
        if (init_stack_addr && !accessor_find_u64(init_task_addr, task_bytes, init_stack_addr, &off))
            accessor_add(&count, "task_struct", "stack", off, 8, task_bytes, 2);
    }

    /* 2. Cross-check / obtain task_struct.cred + cred.{uid,euid} from text accessors. */
    uid_err = accessor_id("__arm64_sys_getuid", "sys_getuid", &uid);
    euid_err = accessor_id("__arm64_sys_geteuid", "sys_geteuid", &euid);
    if (!uid_err && !euid_err && uid.field == euid.field &&
        uid.field <= task_bytes - 8 && uid.offset <= cred_bytes - 4 &&
        euid.offset <= cred_bytes - 4 && uid.offset != euid.offset) {
        if (cred_off != ~0U && cred_off != uid.field)
            return -EOPNOTSUPP;
        cred_off = uid.field;
        uid_off = uid.offset;
        euid_off = euid.offset;
        accessor_add(&count, "task_struct", "cred", cred_off, 8, task_bytes, 2);
        accessor_add(&count, "cred", "uid", uid_off, 4, cred_bytes, 0);
        accessor_add(&count, "cred", "euid", euid_off, 4, cred_bytes, 0);
    }

    /* 3. Probe untagged .data init_cred for uid..cap_ambient, user, user_ns, group_info, security. */
    if (init_cred_addr) {
        u32 scan_limit = cred_bytes > 256U ? 256U : cred_bytes;
        u32 cap_uid_off = ~0U, user_off = ~0U;
        if (!accessor_find_cred_uid_from_caps(init_cred_addr, scan_limit, &cap_uid_off)) {
            if (uid_off == ~0U || uid_off == cap_uid_off) {
                uid_off = cap_uid_off;
                euid_off = cap_uid_off + 16U;
                accessor_add(&count, "cred", "uid", uid_off + 0U, 4, cred_bytes, 0);
                accessor_add(&count, "cred", "gid", uid_off + 4U, 4, cred_bytes, 0);
                accessor_add(&count, "cred", "suid", uid_off + 8U, 4, cred_bytes, 0);
                accessor_add(&count, "cred", "sgid", uid_off + 12U, 4, cred_bytes, 0);
                accessor_add(&count, "cred", "euid", uid_off + 16U, 4, cred_bytes, 0);
                accessor_add(&count, "cred", "egid", uid_off + 20U, 4, cred_bytes, 0);
                accessor_add(&count, "cred", "fsuid", uid_off + 24U, 4, cred_bytes, 0);
                accessor_add(&count, "cred", "fsgid", uid_off + 28U, 4, cred_bytes, 0);
                accessor_add(&count, "cred", "securebits", uid_off + 32U, 4, cred_bytes, 0);
                accessor_add(&count, "cred", "cap_inheritable", uid_off + 36U, 8, cred_bytes, 0);
                accessor_add(&count, "cred", "cap_permitted", uid_off + 44U, 8, cred_bytes, 0);
                accessor_add(&count, "cred", "cap_effective", uid_off + 52U, 8, cred_bytes, 0);
                accessor_add(&count, "cred", "cap_bset", uid_off + 60U, 8, cred_bytes, 0);
                accessor_add(&count, "cred", "cap_ambient", uid_off + 68U, 8, cred_bytes, 0);
            }
        }
        root_user_addr = lookup("root_user");
        if (root_user_addr && !accessor_find_u64(init_cred_addr, scan_limit, root_user_addr, &user_off))
            accessor_add(&count, "cred", "user", user_off, 8, cred_bytes, 2);
        init_user_ns_addr = lookup("init_user_ns");
        if (init_user_ns_addr && !accessor_find_u64(init_cred_addr, scan_limit, init_user_ns_addr, &off))
            accessor_add(&count, "cred", "user_ns", off, 8, cred_bytes, 2);
        init_groups_addr = lookup("init_groups");
        if (init_groups_addr && !accessor_find_u64(init_cred_addr, scan_limit, init_groups_addr, &off))
            accessor_add(&count, "cred", "group_info", off, 8, cred_bytes, 2);
        if (uid_off != ~0U && user_off != ~0U && user_off >= uid_off + 76U + 8U) {
            /* cred->security sits between cap_ambient (+76) and cred->user on CONFIG_SECURITY=y. */
            u32 sec_start = (uid_off + 76U + 7U) & ~7U;
            u32 sec_matches = 0, sec_found = 0, pos;
            for (pos = sec_start; pos < user_off; pos += 8U) {
                u64 ptr = 0;
                if (copy_from_kernel_nofault(&ptr, (const void *)(init_cred_addr + pos), sizeof(ptr)))
                    break;
                if (accessor_is_kva(ptr)) {
                    sec_found = pos;
                    sec_matches++;
                }
            }
            if (sec_matches == 1)
                accessor_add(&count, "cred", "security", sec_found, 8, cred_bytes, 2);
        }
    }

    /* 4. Probe init_files (files_struct.fdt) and init_nsproxy (nsproxy.mnt_ns). */
    init_files_addr = lookup("init_files");
    if (init_files_addr) {
        u32 pos, matches = 0, found = 0;
        for (pos = 8U; pos < 128U; pos += 8U) {
            u64 ptr = 0;
            if (copy_from_kernel_nofault(&ptr, (const void *)(init_files_addr + pos), sizeof(ptr)))
                break;
            ptr = accessor_untag_va(ptr);
            if (ptr > init_files_addr + pos && ptr < init_files_addr + 512UL) {
                found = pos;
                matches++;
            }
        }
        if (matches == 1)
            accessor_add(&count, "files_struct", "fdt", found, 8, 512U, 2);
    }
    init_nsproxy_addr = lookup("init_nsproxy");
    if (init_nsproxy_addr) {
        unsigned long ipc_addr = lookup("init_ipc_ns");
        unsigned long pid_addr = lookup("init_pid_ns");
        u32 ipc_off = 0, pid_off = 0;
        if (ipc_addr && pid_addr &&
            !accessor_find_u64(init_nsproxy_addr, 64U, ipc_addr, &ipc_off) &&
            !accessor_find_u64(init_nsproxy_addr, 64U, pid_addr, &pid_off) &&
            pid_off == ipc_off + 16U) {
            accessor_add(&count, "nsproxy", "mnt_ns", ipc_off + 8U, 8, 64U, 2);
        }
    }

    /* 5. Probe task_struct.seccomp.mode via prctl_get_seccomp / seccomp_mode (supports LDRSW). */
    error = accessor_getter("prctl_get_seccomp", true, &seccomp);
    if (error == -ENOENT) error = accessor_getter("seccomp_mode", true, &seccomp);
    if (!error && seccomp.offset <= task_bytes - 4)
        accessor_add(&count, "task_struct", "seccomp.mode", seccomp.offset, 4, task_bytes, 1);

    if (!accessor_staging_has(count, "task_struct", "cred", NULL) ||
        !accessor_staging_has(count, "cred", "uid", NULL) ||
        !accessor_staging_has(count, "cred", "euid", NULL))
        return -EOPNOTSUPP;

    memcpy(accessor_facts, accessor_staging, sizeof(accessor_facts));
    accessor_count = count;
    smp_store_release(&accessor_ready, true);
    return 0;
}

int msu_runtime_accessor_field(const char *owner, const char *member,
    struct msu_runtime_btf_field *output)
{
    u32 i;
    if (!owner || !*owner || !member || !*member || !output) return -EINVAL;
    if (!smp_load_acquire(&accessor_ready)) return -EAGAIN;
    for (i = 0; i < accessor_count; ++i) {
        if (strcmp(owner, accessor_facts[i].owner) || strcmp(member, accessor_facts[i].member)) continue;
        *output = accessor_facts[i].field;
        return 0;
    }
    return -ENOENT;
}

#ifdef MODULE
/* A native KMI module uses its selected DDK ABI when the kernel has no BTF,
 * as pinned KernelSU does. These are compiled facts, never invented BTF IDs.
 * Present BTF continues to own every query, including its actual failures. */
static int module_compiled_field(const char *owner, const char *member,
    struct msu_runtime_btf_field *output)
{
    extern const char msu_runtime_layout_names[];
    const char *name = msu_runtime_layout_names;
    size_t length = strlen(owner);
    u32 i, kind;
#define NATIVE_FIELD(type, field, value_kind) do { \
    if (!strcmp(owner, #type) && !strcmp(member, #field)) { \
        *output = (struct msu_runtime_btf_field){ \
            .offset = offsetof(struct type, field), .bytes = sizeof(((struct type *)0)->field), \
            .owner_bytes = sizeof(struct type), .kind = value_kind }; \
        return 0; \
    } \
} while (0)
    NATIVE_FIELD(filename, name, 2);
    NATIVE_FIELD(pt_regs, regs, 3);
    NATIVE_FIELD(user_arg_ptr, ptr.native, 2);
#ifdef CONFIG_COMPAT
    NATIVE_FIELD(user_arg_ptr, is_compat, 1);
#endif
#ifdef CONFIG_SECCOMP
    NATIVE_FIELD(task_struct, seccomp.mode, 1);
#endif
    NATIVE_FIELD(task_struct, tasks, 4);
    NATIVE_FIELD(tracepoint, funcs, 2);
    NATIVE_FIELD(tracepoint_func, func, 2);
    NATIVE_FIELD(tracepoint_func, data, 2);
    NATIVE_FIELD(jump_entry, code, 1);
    NATIVE_FIELD(jump_entry, target, 1);
#undef NATIVE_FIELD
    for (i = 0; i < MSU_RUNTIME_LAYOUT_FIELD_COUNT; ++i) {
        const char *dot = strchr(name, '.');
        const struct msu_runtime_layout_field *field = &msu_runtime_layout.values[i];
        if (dot && (size_t)(dot - name) == length && !memcmp(owner, name, length) &&
            !strcmp(member, dot + 1)) {
            if (field->offset == ~0U) return -ENOENT;
            kind = !strcmp(owner, "thread_info") &&
                (!strcmp(member, "flags") || !strcmp(member, "syscall_work")) ? 1 :
                !strcmp(owner, "task_struct") && !strcmp(member, "thread_info") ? 4 :
                !strcmp(owner, "task_struct") && !strcmp(member, "stack") ? 2 : 0;
            *output = (struct msu_runtime_btf_field){ .offset = field->offset,
                .bytes = field->bytes, .owner_bytes = field->owner_bytes, .kind = kind };
            return 0;
        }
        name += strlen(name) + 1;
    }
    return -ENOENT;
}
#endif

int msu_runtime_facts_field(const char *owner, const char *member,
    struct msu_runtime_btf_field *output)
{
    int error = -ENOENT, fallback;
    if (!owner || !*owner || !member || !*member || !output) return -EINVAL;
    if (msu_runtime_btf_available()) {
        error = msu_runtime_btf_field(owner, member, output);
        if (error != -ENOENT && error != -ENOTUNIQ) return error;
    }
    if (!strcmp(owner, "filename") && !strcmp(member, "name")) {
        extern int msu_su_runtime_filename_field(struct msu_runtime_btf_field *);
        fallback = msu_su_runtime_filename_field(output);
        if (!fallback) return 0;
#ifdef MODULE
        if (!msu_runtime_btf_available()) return module_compiled_field(owner, member, output);
#endif
        return fallback;
    }
    fallback = msu_runtime_accessor_field(owner, member, output);
    if (!fallback) return 0;
#ifdef MODULE
    if (!msu_runtime_btf_available() && (fallback == -ENOENT || fallback == -EAGAIN))
        return module_compiled_field(owner, member, output);
#endif
    return fallback == -EAGAIN ? error : fallback;
}

int msu_runtime_facts_type_size(const char *owner, u32 *output)
{
    if (!owner || !*owner || !output) return -EINVAL;
#ifdef MODULE
    if (!msu_runtime_btf_available()) {
        if (!strcmp(owner, "pt_regs")) { *output = sizeof(struct pt_regs); return 0; }
        if (!strcmp(owner, "jump_entry")) { *output = sizeof(struct jump_entry); return 0; }
        return -ENOENT;
    }
#endif
    /* Cache allocation extent is not evidence for an exact by-value ABI size. */
    return msu_runtime_btf_type_size(owner, output);
}
