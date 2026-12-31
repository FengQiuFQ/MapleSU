// SPDX-License-Identifier: GPL-3.0-only
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/elf.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/user_namespace.h>
#include <asm/ptrace.h>
#include "manager_dynamic_layout.h"
#include "native_lookup.h"
#include "vr_filter.h"

#ifndef CONFIG_ARM64
#error "Ultra init bridge vr filter requires ARM64 calling convention"
#endif

#ifndef MODULE_INIT_COMPRESSED_FILE
#define MODULE_INIT_COMPRESSED_FILE 4
#endif

#define MSU_VR_MAX_SECTIONS 512U
#define MSU_VR_MAX_SHSTRTAB (64U * 1024U)
#define MSU_VR_MAX_MODINFO  (16U * 1024U)
#define MSU_VR_PASSTHROUGH_SLOTS 32

extern asmlinkage long __arm64_sys_init_module(const struct pt_regs *regs);
extern asmlinkage long __arm64_sys_finit_module(const struct pt_regs *regs);

static int vr_kprobe_pre(struct kprobe *probe, struct pt_regs *regs);

static struct {
    struct kprobe init_kp;
    unsigned long init_kp_oem_pad[16];
    struct kprobe finit_kp;
    unsigned long finit_kp_oem_pad[16];
    struct task_struct *passthrough[MSU_VR_PASSTHROUGH_SLOTS];
    struct task_struct *overflow_task;
    atomic_t active_calls;
    bool init_registered;
    bool finit_registered;
    bool started;
} vr_state = {
    .init_kp = { .symbol_name = "__arm64_sys_init_module", .pre_handler = vr_kprobe_pre },
    .finit_kp = { .symbol_name = "__arm64_sys_finit_module", .pre_handler = vr_kprobe_pre },
    .active_calls = ATOMIC_INIT(0),
};

static DEFINE_MUTEX(vr_lifecycle);
static DEFINE_MUTEX(vr_overflow_lock);

_Static_assert(__builtin_types_compatible_p(typeof(&vr_kprobe_pre),
    typeof(((struct kprobe *)0)->pre_handler)), "native kprobe pre-handler");

struct msu_vr_elf_reader {
    const char __user *umod;
    unsigned long umod_len;
    struct file *file;
    loff_t file_size;
};

static int vr_reader_read(struct msu_vr_elf_reader *r, loff_t offset, void *buf, size_t len)
{
    loff_t total = r->umod ? (loff_t)r->umod_len : r->file_size;
    loff_t pos;
    ssize_t n;

    if (!len)
        return -EINVAL;
    if (offset < 0 || (loff_t)len > total || offset > total - (loff_t)len)
        return -ERANGE;

    if (r->umod)
        return msu_copy_from_user_sleepable(buf, (u64)(unsigned long)(r->umod + offset), len);

    pos = offset;
    n = kernel_read(r->file, buf, len, &pos);
    if (n < 0 || (size_t)n != len)
        return -EIO;
    return 0;
}

static bool vr_elf_is_vr(struct msu_vr_elf_reader *r)
{
    Elf64_Ehdr ehdr;
    Elf64_Shdr *shdrs = NULL;
    char *shstrtab = NULL;
    char *modinfo = NULL;
    Elf64_Shdr *shstr_sh;
    Elf64_Shdr *modinfo_sh = NULL;
    unsigned int shnum, i;
    size_t shtab_bytes;
    bool is_vr = false;

    if (vr_reader_read(r, 0, &ehdr, sizeof(ehdr)))
        return false;
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0)
        return false;
    if (ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr.e_machine != EM_AARCH64 ||
        ehdr.e_type != ET_REL ||
        ehdr.e_shentsize != sizeof(Elf64_Shdr))
        return false;

    shnum = ehdr.e_shnum;
    if (!shnum || shnum > MSU_VR_MAX_SECTIONS || ehdr.e_shstrndx >= shnum)
        return false;

    shtab_bytes = (size_t)shnum * sizeof(Elf64_Shdr);
    shdrs = kvmalloc(shtab_bytes, GFP_KERNEL);
    if (!shdrs)
        return false;
    if (vr_reader_read(r, (loff_t)ehdr.e_shoff, shdrs, shtab_bytes))
        goto out;

    shstr_sh = &shdrs[ehdr.e_shstrndx];
    if (!shstr_sh->sh_size || shstr_sh->sh_size > MSU_VR_MAX_SHSTRTAB)
        goto out;
    shstrtab = kvmalloc((size_t)shstr_sh->sh_size, GFP_KERNEL);
    if (!shstrtab)
        goto out;
    if (vr_reader_read(r, (loff_t)shstr_sh->sh_offset, shstrtab, (size_t)shstr_sh->sh_size))
        goto out;

    for (i = 0; i < shnum; i++) {
        Elf64_Shdr *sh = &shdrs[i];
        const char *name;
        size_t remaining;

        if (sh->sh_name >= shstr_sh->sh_size)
            continue;
        name = shstrtab + sh->sh_name;
        remaining = (size_t)(shstr_sh->sh_size - sh->sh_name);
        if (strnlen(name, remaining) >= remaining)
            continue;
        if (!strcmp(name, ".modinfo")) {
            modinfo_sh = sh;
            break;
        }
    }
    if (!modinfo_sh || !modinfo_sh->sh_size || modinfo_sh->sh_size > MSU_VR_MAX_MODINFO)
        goto out;

    modinfo = kvmalloc((size_t)modinfo_sh->sh_size, GFP_KERNEL);
    if (!modinfo)
        goto out;
    if (vr_reader_read(r, (loff_t)modinfo_sh->sh_offset, modinfo, (size_t)modinfo_sh->sh_size))
        goto out;

    {
        const char *p = modinfo;
        const char *end = modinfo + modinfo_sh->sh_size;

        while (p < end) {
            const char *nul = memchr(p, '\0', (size_t)(end - p));
            size_t entlen;

            if (!nul)
                break;
            entlen = (size_t)(nul - p);
            if (entlen > 5 && !memcmp(p, "name=", 5)) {
                if (entlen == 7 && p[5] == 'v' && p[6] == 'r')
                    is_vr = true;
                break;
            }
            p = nul + 1;
        }
    }

out:
    kvfree(modinfo);
    kvfree(shstrtab);
    kvfree(shdrs);
    return is_vr;
}

static bool vr_basename_is_vr(const char *base, bool allow_plain_ko)
{
    if (!base)
        return false;
    if (allow_plain_ko && !strcmp(base, "vr.ko"))
        return true;
    return !strcmp(base, "vr.ko.gz") ||
           !strcmp(base, "vr.ko.xz") ||
           !strcmp(base, "vr.ko.zst") ||
           !strcmp(base, "vr.ko.lz4");
}

static bool vr_file_is_compressed_vr(struct file *file, int flags)
{
    char path_buf[256];
    char *resolved;
    const char *base;

    resolved = d_path(&MSU_DYN_FIELD(file, file, f_path), path_buf, sizeof(path_buf));
    if (IS_ERR(resolved))
        return false;
    base = strrchr(resolved, '/');
    base = base ? base + 1 : resolved;
    return vr_basename_is_vr(base, (flags & MODULE_INIT_COMPRESSED_FILE) != 0);
}

static long vr_call_passthrough(long (*fn)(const struct pt_regs *), const struct pt_regs *regs)
{
    int slot;
    long ret;

    for (slot = 0; slot < MSU_VR_PASSTHROUGH_SLOTS; slot++) {
        if (cmpxchg(&vr_state.passthrough[slot], NULL, current) == NULL) {
            ret = fn(regs);
            smp_store_release(&vr_state.passthrough[slot], NULL);
            return ret;
        }
    }
    mutex_lock(&vr_overflow_lock);
    WRITE_ONCE(vr_state.overflow_task, current);
    ret = fn(regs);
    smp_store_release(&vr_state.overflow_task, NULL);
    mutex_unlock(&vr_overflow_lock);
    return ret;
}

static long msu_vr_sys_init_module(const struct pt_regs *regs)
{
    unsigned long untagged_umod = (unsigned long)untagged_addr(regs->regs[0]);
    struct msu_vr_elf_reader reader = {
        .umod = (untagged_umod && !(untagged_umod & (1UL << 55)))
                    ? (const char __user *)regs->regs[0]
                    : NULL,
        .umod_len = (unsigned long)regs->regs[1],
        .file = NULL,
        .file_size = 0,
    };
    long ret;

    atomic_inc(&vr_state.active_calls);
    if (reader.umod && reader.umod_len >= sizeof(Elf64_Ehdr) && vr_elf_is_vr(&reader)) {
        pr_info("MapleSU vr_filter: blocked vr (init_module)\n");
        ret = 0;
        goto out;
    }
    ret = vr_call_passthrough(__arm64_sys_init_module, regs);
out:
    atomic_dec(&vr_state.active_calls);
    return ret;
}

static long msu_vr_sys_finit_module(const struct pt_regs *regs)
{
    int fd = (int)regs->regs[0];
    int flags = (int)regs->regs[2];
    struct file *file;
    bool is_vr = false;
    long ret;

    atomic_inc(&vr_state.active_calls);
    file = fget((unsigned int)fd);
    if (file) {
        struct inode *inode = msu_dynamic_file_inode(file);
        loff_t size = inode ? READ_ONCE(MSU_DYN_FIELD(inode, inode, i_size)) : 0;

        if (vr_file_is_compressed_vr(file, flags)) {
            is_vr = true;
        } else if (size >= (loff_t)sizeof(Elf64_Ehdr)) {
            struct msu_vr_elf_reader reader = {
                .umod = NULL,
                .umod_len = 0,
                .file = file,
                .file_size = size,
            };
            is_vr = vr_elf_is_vr(&reader);
        }
        fput(file);
    }
    if (is_vr) {
        pr_info("MapleSU vr_filter: blocked vr (finit_module)\n");
        ret = 0;
        goto out;
    }
    ret = vr_call_passthrough(__arm64_sys_finit_module, regs);
out:
    atomic_dec(&vr_state.active_calls);
    return ret;
}

static int vr_kprobe_pre(struct kprobe *probe, struct pt_regs *regs)
{
    const struct cred *cred;
    int i;

    if (!msu_runtime_layout_ready())
        return 0;
    /* Stealth gate: unprivileged processes never trigger user-memory reads,
     * fget(), or PC redirect, preserving native -EPERM timing and semantics. */
    cred = msu_dynamic_current_cred();
    if (!cred || MSU_DYN_FIELD(cred, cred, user_ns) != &init_user_ns ||
        !cap_raised(MSU_DYN_FIELD(cred, cred, cap_effective), CAP_SYS_MODULE))
        return 0;

    for (i = 0; i < MSU_VR_PASSTHROUGH_SLOTS; i++) {
        if (READ_ONCE(vr_state.passthrough[i]) == current)
            return 0;
    }
    if (READ_ONCE(vr_state.overflow_task) == current)
        return 0;

    regs->pstate &= ~0x00000c00ULL;
    regs->pc = (unsigned long)(probe == &vr_state.init_kp ?
        msu_vr_sys_init_module : msu_vr_sys_finit_module);
    return 1;
}

static void vr_reset_kprobe(struct kprobe *kp, size_t total_bytes, const char *symbol)
{
    memset(kp, 0, total_bytes);
    kp->symbol_name = symbol;
    kp->pre_handler = vr_kprobe_pre;
}

static bool vr_valid_entry_landing(const struct kprobe *kp, unsigned long entry)
{
    unsigned long landed = (unsigned long)kp->addr;
    unsigned long cur;

    if (!entry || !landed)
        return false;
    entry = msu_untag_kernel_va(entry);
    landed = msu_untag_kernel_va(landed);
    if (landed < entry || ((landed - entry) & 3UL) || (landed - entry) > 16UL)
        return false;
    for (cur = entry; cur < landed; cur += 4UL) {
        u32 word = 0;
        if (copy_from_kernel_nofault(&word, (const void *)cur, sizeof(word)))
            return false;
        if (word != 0xd503201fU && (word & 0xffffff3fU) != 0xd503241fU)
            return false;
    }
    return true;
}

static int vr_register_one(struct kprobe *kp, size_t total_bytes, const char *symbol)
{
    unsigned long entry = msu_init_bridge_lookup(symbol);
    int error;

    vr_reset_kprobe(kp, total_bytes, symbol);
    error = register_kprobe(kp);
    if ((error == -ENOENT || error == -EINVAL) && entry) {
        memset(kp, 0, total_bytes);
        kp->addr = (kprobe_opcode_t *)entry;
        kp->pre_handler = vr_kprobe_pre;
        error = register_kprobe(kp);
    }
    if (error) {
        vr_reset_kprobe(kp, total_bytes, symbol);
        return error;
    }
    if (!vr_valid_entry_landing(kp, entry)) {
        unregister_kprobe(kp);
        vr_reset_kprobe(kp, total_bytes, symbol);
        return -EOPNOTSUPP;
    }
    return 0;
}

int msu_vr_filter_start(void)
{
    int error;

    if (!in_task() || in_atomic() || irqs_disabled())
        return -EWOULDBLOCK;
    if (!msu_runtime_layout_ready())
        return -EPROTO;

    mutex_lock(&vr_lifecycle);
    if (vr_state.started) {
        error = 0;
        goto out;
    }
    error = vr_register_one(&vr_state.init_kp,
        sizeof(vr_state.init_kp) + sizeof(vr_state.init_kp_oem_pad),
        "__arm64_sys_init_module");
    if (error)
        goto out;
    vr_state.init_registered = true;

    error = vr_register_one(&vr_state.finit_kp,
        sizeof(vr_state.finit_kp) + sizeof(vr_state.finit_kp_oem_pad),
        "__arm64_sys_finit_module");
    if (error) {
        unregister_kprobe(&vr_state.init_kp);
        vr_reset_kprobe(&vr_state.init_kp,
            sizeof(vr_state.init_kp) + sizeof(vr_state.init_kp_oem_pad),
            "__arm64_sys_init_module");
        vr_state.init_registered = false;
        goto out;
    }
    vr_state.finit_registered = true;
    vr_state.started = true;
    error = 0;
out:
    mutex_unlock(&vr_lifecycle);
    return error;
}

int msu_vr_filter_stop(void)
{
    int error = 0;

    if (!in_task() || in_atomic() || irqs_disabled())
        return -EWOULDBLOCK;

    mutex_lock(&vr_lifecycle);
    if (vr_state.finit_registered) {
        unregister_kprobe(&vr_state.finit_kp);
        vr_state.finit_registered = false;
    }
    if (vr_state.init_registered) {
        unregister_kprobe(&vr_state.init_kp);
        vr_state.init_registered = false;
    }
    vr_state.started = false;
    if (atomic_read(&vr_state.active_calls) != 0)
        error = -EBUSY;
    mutex_unlock(&vr_lifecycle);
    return error;
}
