#include <linux/anon_inodes.h>
#include <linux/err.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/unistd.h>

#include "uapi/supercall.h"
#include "supercall/internal.h"
#include "hook/syscall_hook.h"
#include "manager/manager_identity.h"
#include "manager/throne_tracker.h"
#include "policy/allowlist.h"
#include "arch.h"
#include "util.h"
#include "klog.h" // IWYU pragma: keep

#define KSU_DRIVER_PERMISSION_SU_SESSION (1UL << 0)

struct ksu_driver_context {
    unsigned long permissions;
};

struct ksu_install_fd_tw {
    struct callback_head cb;
    int __user *outp;
};

static int anon_ksu_release(struct inode *inode, struct file *filp)
{
    kfree(filp->private_data);
    pr_info("ksu fd released\n");
    return 0;
}

static long anon_ksu_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    return ksu_supercall_handle_ioctl(filp, cmd, (void __user *)arg);
}

static const struct file_operations anon_ksu_fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = anon_ksu_ioctl,
    .compat_ioctl = anon_ksu_ioctl,
    .release = anon_ksu_release,
};

static int ksu_install_fd_with_permissions(unsigned int fd_flags, unsigned long permissions)
{
    struct ksu_driver_context *context;
    struct file *filp;
    const char *name;
    int fd;

    context = kzalloc(sizeof(*context), GFP_KERNEL);
    if (!context)
        return -ENOMEM;

    context->permissions = permissions;
    name = permissions & KSU_DRIVER_PERMISSION_SU_SESSION ? "[ksu_driver_su]" : "[ksu_driver]";

    fd = get_unused_fd_flags(fd_flags);
    if (fd < 0) {
        pr_err("ksu_install_fd: failed to get unused fd\n");
        kfree(context);
        return fd;
    }

    filp = anon_inode_getfile(name, &anon_ksu_fops, context, O_RDWR);
    if (IS_ERR(filp)) {
        pr_err("ksu_install_fd: failed to create anon inode file\n");
        put_unused_fd(fd);
        kfree(context);
        return PTR_ERR(filp);
    }

    fd_install(fd, filp);
    pr_info("ksu fd installed: %d for pid %d\n", fd, current->pid);
    return fd;
}

int ksu_install_fd(void)
{
    return ksu_install_fd_with_permissions(O_CLOEXEC, 0);
}

int ksu_install_su_fd(void)
{
    // This descriptor must be installed after the exec into ksud.
    return ksu_install_fd_with_permissions(O_CLOEXEC, KSU_DRIVER_PERMISSION_SU_SESSION);
}

bool ksu_is_su_session_fd(const struct file *filp)
{
    const struct ksu_driver_context *context = filp->private_data;

    return context && (context->permissions & KSU_DRIVER_PERMISSION_SU_SESSION);
}

static void ksu_install_fd_tw_func(struct callback_head *cb)
{
    struct ksu_install_fd_tw *tw = container_of(cb, struct ksu_install_fd_tw, cb);
    int fd;

    if (current->flags & PF_EXITING) {
        kfree(tw);
        return;
    }

    if (!ksu_is_manager_appid_valid() && ksu_throne_need_lazy_scan())
        track_throne(false);

    if (!allowed_for_su_authed()) {
        kfree(tw);
        return;
    }

    fd = ksu_install_fd();
    if (fd < 0) {
        kfree(tw);
        return;
    }

    pr_info("[%d] install ksu fd: %d\n", current->pid, fd);
    if (copy_to_user(tw->outp, &fd, sizeof(fd))) {
        pr_err("install ksu fd reply err\n");
        ksu_close_fd(fd);
    }

    kfree(tw);
}

static void ksu_queue_install_fd_tw(unsigned long arg4)
{
    struct ksu_install_fd_tw *tw;

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw)
        return;

    tw->outp = (int __user *)arg4;
    tw->cb.func = ksu_install_fd_tw_func;

    if (task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        pr_warn("install fd add task_work failed\n");
    }
}

static void ksu_maybe_handle_reboot_supercall(const struct pt_regs *real_regs)
{
    int magic1 = (int)PT_REGS_SYSCALL_PARM1(real_regs);
    int magic2 = (int)PT_REGS_PARM2(real_regs);

    if (unlikely(magic1 == KSU_INSTALL_MAGIC1 && magic2 == KSU_INSTALL_MAGIC2)) {
        if (!allowed_for_su_authed()) {
            uid_t uid = current_uid().val;
            uid_t appid = uid % PER_USER_RANGE;
            if (ksu_is_manager_appid_valid() || !ksu_throne_need_lazy_scan() ||
                appid < 10000 || appid > 19999)
                return;
        }
        ksu_queue_install_fd_tw((unsigned long)PT_REGS_SYSCALL_PARM4(real_regs));
    }
}

static syscall_fn_t orig_sys_reboot;
static bool reboot_table_hooked;
static bool reboot_kprobe_hooked;

static long ksu_sys_reboot(const struct pt_regs *regs)
{
    ksu_maybe_handle_reboot_supercall(regs);
    return orig_sys_reboot(regs);
}

static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *real_regs = PT_REAL_REGS(regs);

    ksu_maybe_handle_reboot_supercall(real_regs);
    return 0;
}

static struct kprobe reboot_kp = {
    .symbol_name = REBOOT_SYMBOL,
    .pre_handler = reboot_handler_pre,
};

void __init ksu_supercalls_init(void)
{
    int rc;

    ksu_supercall_dump_commands();

    if (ksu_syscall_table) {
        ksu_syscall_table_hook(__NR_reboot, ksu_sys_reboot, &orig_sys_reboot);
        if (READ_ONCE(ksu_syscall_table[__NR_reboot]) == ksu_sys_reboot && orig_sys_reboot) {
            reboot_table_hooked = true;
#ifdef MODULE
            __module_get(THIS_MODULE);
#endif
            pr_info("reboot syscall table hook registered\n");
            return;
        }
        ksu_syscall_table_unhook(__NR_reboot);
    }

    rc = register_kprobe(&reboot_kp);
    if (rc) {
        pr_err("reboot kprobe failed: %d\n", rc);
    } else {
        reboot_kprobe_hooked = true;
        pr_info("reboot kprobe registered successfully\n");
    }
}

void __exit ksu_supercalls_exit(void)
{
    if (reboot_table_hooked) {
        ksu_syscall_table_unhook(__NR_reboot);
        reboot_table_hooked = false;
    }
    if (reboot_kprobe_hooked) {
        unregister_kprobe(&reboot_kp);
        reboot_kprobe_hooked = false;
    }
    ksu_supercall_cleanup_state();
}
