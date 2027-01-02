// SPDX-License-Identifier: GPL-3.0-only
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
#include <linux/panic.h>
#endif
#include "manager_dynamic_layout.h"
#include "manager_credential_domain.h"
#if defined(MSU_INIT_BRIDGE_RUNTIME_FACTS) && MSU_INIT_BRIDGE_RUNTIME_FACTS
#include "manager_runtime_btf.h"
#include "manager_runtime_accessor.h"
#endif
#include "manager_resident_host.h"
#include "boot_events.h"
#include "preinit.h"
#include "vr_filter.h"
#include "native_imports.h"
#include "native_layout.h"
#include "native_lookup.h"
#include "native_sdk.h"

static char deployment_namespace[17];
module_param_string(deployment_namespace, deployment_namespace, 17, 0);

static int bridge_first_error;
static bool host_attempted;

#ifdef MODULE
static void bridge_hide_module_identity(void)
{
    unsigned long addr;

    addr = msu_init_bridge_lookup("module_mutex");
    if (addr && !(addr % __alignof__(struct mutex))) {
        struct mutex *mod_lock = (struct mutex *)addr;
        (void)xchg(&THIS_MODULE->mkobj.kobj.name, NULL);
        mutex_lock(mod_lock);
        list_del_rcu(&THIS_MODULE->list);
        mutex_unlock(mod_lock);
        kobject_del(&THIS_MODULE->mkobj.kobj);
    }
    addr = msu_init_bridge_lookup("tainted_mask");
    if (addr && !(addr % __alignof__(unsigned long))) {
        unsigned long *mask = (unsigned long *)addr;
        clear_bit(TAINT_OOT_MODULE, mask);
        clear_bit(TAINT_UNSIGNED_MODULE, mask);
    }
}
#endif

static int bridge_deployment_record(struct msu_deployment_namespace_record *record)
{
    memset(record, 0, sizeof(*record));
    if (!deployment_namespace[0]) return 0;
    if (strnlen(deployment_namespace, sizeof deployment_namespace) != MSU_DEPLOYMENT_NAMESPACE_BYTES)
        return -EINVAL;
    record->magic = MSU_DEPLOYMENT_NAMESPACE_MAGIC;
    record->schema = MSU_DEPLOYMENT_NAMESPACE_SCHEMA;
    record->bytes = sizeof(*record);
    memcpy(record->name, deployment_namespace, sizeof record->name);
    return msu_deployment_namespace_valid(record) ? 0 : -EINVAL;
}

int msu_init_bridge_deployment_namespace(char output[16])
{
    struct msu_deployment_namespace_record deployment;
    int error;

    if (!output) return -EINVAL;
    if (!deployment_namespace[0]) return -EOPNOTSUPP;
    error = bridge_deployment_record(&deployment);
    if (!error) memcpy(output, deployment.name, sizeof deployment.name);
    memzero_explicit(&deployment, sizeof deployment);
    return error;
}

int msu_init_bridge_host_start(unsigned long image, const void *append,
    unsigned int bytes)
{
    struct msu_deployment_namespace_record deployment;
    int error = bridge_deployment_record(&deployment);

    if (error) goto clear;
    host_attempted = true;
    /* The selected host synchronously retains its own record copy. */
    if (deployment_namespace[0]) {
        struct msu_resident_config_v2 config = {
            .version = 2, .config_bytes = sizeof(config), .append_bytes = bytes,
            .namespace_record_bytes = sizeof(deployment), .image = (void *)image,
            .append = append, .credential = NULL, .namespace_record = &deployment,
        };

        error = msu_manager_resident_init((const struct msu_resident_config *)&config);
    } else {
        struct msu_resident_config config = {
            .version = 1, .append_bytes = bytes,
            .image = (void *)image, .append = append, .credential = NULL,
        };

        error = msu_manager_resident_init(&config);
    }
clear:
    memzero_explicit(&deployment, sizeof deployment);
    return error;
}

int msu_init_bridge_host_abort(void)
{
    int error;

    if (!host_attempted) return 0;
    error = msu_manager_resident_discard();
    if (!error) host_attempted = false;
    return error;
}

static int __init msu_init_bridge_start(void)
{
    struct msu_boot_sdk_layout layout;
    struct msu_deployment_namespace_record deployment;
    unsigned int allocator_flags = 0;
#if __has_include(<linux/execmem.h>)
    unsigned int execmem_free = 1;
#else
    unsigned int execmem_free = 0;
#endif
    int error, events_cleanup = 0, native_cleanup = 0, vr_cleanup = 0;
    bool events_attempted = false, native_attempted = false, vr_attempted = false;

#if !defined(MSU_INIT_BRIDGE_RUNTIME_FACTS) || !MSU_INIT_BRIDGE_RUNTIME_FACTS
    if (!msu_runtime_layout_ready()) { error = -EPROTO; goto clear; }
    if (READ_ONCE(MSU_DYN_FIELD(current, task_struct, pid)) != 1) { error = -EPERM; goto clear; }
#endif
    error = bridge_deployment_record(&deployment);
    if (error) goto clear;
    error = msu_init_bridge_lookup_init();
    if (error) {
        pr_err("MapleSU init bridge msu_init_bridge_lookup_init: %d\n", error);
        goto clear;
    }
    error = msu_init_bridge_imports_init();
    if (error) {
        pr_err("MapleSU init bridge msu_init_bridge_imports_init: %d\n", error);
        goto clear;
    }
#if defined(MSU_INIT_BRIDGE_RUNTIME_FACTS) && MSU_INIT_BRIDGE_RUNTIME_FACTS
    /* Publish complete layouts before any consumer runs. Native modules use
     * their selected DDK ABI on kernels that do not supply BTF. */
    error = msu_runtime_btf_init(msu_init_bridge_lookup);
    if (error) {
        if (error != -ENOENT) {
            pr_warn("MapleSU runtime BTF initialization fallback (%d)\n", error);
            msu_runtime_btf_release();
        }
        error = msu_runtime_accessor_init(msu_init_bridge_lookup, msu_init_bridge_resolve_cfi);
#ifdef MODULE
        if (error) {
            pr_warn("MapleSU runtime native accessor fallback to DDK layout: %d\n", error);
            error = 0;
        }
#else
        if (error) pr_err("MapleSU runtime native accessor initialization: %d\n", error);
#endif
    }
    if (error) goto clear;
    {
#ifdef MODULE
        struct msu_runtime_layout_table *saved_ddk_layout =
            kmemdup(&msu_runtime_layout, sizeof(msu_runtime_layout), GFP_KERNEL);
#endif
        error = msu_runtime_layout_init(msu_runtime_facts_field);
        if (!error)
            error = msu_init_bridge_native_layout_init(msu_runtime_facts_field);
#ifdef MODULE
        if (error && msu_runtime_btf_available()) {
            pr_warn("MapleSU runtime BTF layout fallback to live accessor + DDK layout (%d)\n", error);
            if (saved_ddk_layout)
                memcpy(&msu_runtime_layout, saved_ddk_layout, sizeof(msu_runtime_layout));
            msu_runtime_btf_release();
            (void)msu_runtime_accessor_init(msu_init_bridge_lookup, msu_init_bridge_resolve_cfi);
            error = msu_runtime_layout_init(msu_runtime_facts_field);
            if (!error)
                error = msu_init_bridge_native_layout_init(msu_runtime_facts_field);
        }
        kfree(saved_ddk_layout);
#endif
    }
    if (error) goto clear;
    if (!msu_runtime_layout_ready()) { error = -EPROTO; goto clear; }
    if (READ_ONCE(MSU_DYN_FIELD(current, task_struct, pid)) != 1) { error = -EPERM; goto clear; }
    error = msu_credential_domain_init();
    if (error) pr_warn("MapleSU credential domain initialization: %d\n", error);
#endif
    if (!msu_init_bridge_checked_lookup("vmalloc")) allocator_flags = MSU_BOOT_SDK_ALLOCATOR_NOPROF;
    if (msu_init_bridge_checked_lookup((allocator_flags & MSU_BOOT_SDK_ALLOCATOR_NOPROF) ?
            "vmalloc_user_noprof" : "vmalloc_user"))
        allocator_flags |= MSU_BOOT_SDK_ALLOCATOR_USER_SAMPLE;
    if (!(allocator_flags & MSU_BOOT_SDK_ALLOCATOR_NOPROF) &&
        msu_init_bridge_checked_lookup("__vmalloc_init_range"))
        allocator_flags |= MSU_BOOT_SDK_ALLOCATOR_INNER | MSU_BOOT_SDK_ALLOCATOR_SEGMENTED |
            MSU_BOOT_SDK_ALLOCATOR_INIT_RANGE;
    else if (!msu_init_bridge_checked_lookup("__vmalloc_node_range") &&
        !msu_init_bridge_checked_lookup("__vmalloc_node_range_noprof"))
        allocator_flags |= MSU_BOOT_SDK_ALLOCATOR_INNER | MSU_BOOT_SDK_ALLOCATOR_SEGMENTED;
    error = msu_init_bridge_native_layout(allocator_flags, execmem_free, &layout);
    if (error) goto clear;
    /* Preserve the native producer's environment facts in the SDK append.
     * Publishing those fields grants no helper or application authority. */
    if (deployment_namespace[0]) {
        error = msu_preinit_start();
        if (error) pr_warn("MapleSU preinit staging skipped: %d\n", error);
        /* Optional preinit/boot-event hook failure must not kill the resident channel. */
        error = msu_boot_events_start(&deployment);
        if (!error) events_attempted = true;
        else pr_warn("MapleSU boot events skipped (%d); continuing resident channel\n", error);
    }
    vr_attempted = true;
    error = msu_vr_filter_start();
    if (error) pr_warn("MapleSU init bridge vr filter skipped: %d\n", error);
    native_attempted = true;
    error = msu_boot_sdk_native_start(&layout);
    memzero_explicit(deployment_namespace, sizeof deployment_namespace);
    if (error) goto failed;
    /* Same host's published callbacks and event proxy are boot-owned. */
    __module_get(THIS_MODULE);
#ifdef MODULE
    bridge_hide_module_identity();
#endif
    pr_info("MapleSU init bridge channel initialized; environment=%u\n", layout.environment);
    error = 0;
    goto clear;
failed:
    bridge_first_error = error;
    msu_preinit_release();
    if (vr_attempted) vr_cleanup = msu_vr_filter_stop();
    if (events_attempted) events_cleanup = msu_boot_events_stop();
    if (native_attempted) native_cleanup = msu_boot_sdk_native_abort();
    if (events_cleanup || native_cleanup || vr_cleanup) {
        /* Every cleanup is consumed even if another retained live callbacks.
         * A failed init would free module text, so quarantine keeps its pin. */
        __module_get(THIS_MODULE);
#ifdef MODULE
        bridge_hide_module_identity();
#endif
        pr_err("MapleSU init bridge quarantined: first=%d events=%d sdk=%d; SDK not ready\n",
            error, events_cleanup, native_cleanup);
        error = 0;
    }
clear:
#if defined(MSU_INIT_BRIDGE_RUNTIME_FACTS) && MSU_INIT_BRIDGE_RUNTIME_FACTS
    /* A quarantined module retains its live facts with its callbacks. */
    if (error) msu_runtime_btf_release();
#endif
    memzero_explicit(&deployment, sizeof deployment);
    memzero_explicit(deployment_namespace, sizeof deployment_namespace);
    return error;
}

static void __exit msu_init_bridge_exit(void)
{
    /* A forced unload is outside the supported boot-live host contract. */
    WARN_ON_ONCE(host_attempted || bridge_first_error);
}

module_init(msu_init_bridge_start);
module_exit(msu_init_bridge_exit);
MODULE_LICENSE("GPL");
#if defined(MSU_INIT_BRIDGE_RUNTIME_FACTS) && MSU_INIT_BRIDGE_RUNTIME_FACTS
MODULE_INFO(maplesu_runtime_facts, "1");
#endif
MODULE_DESCRIPTION("MapleSU native init_boot SDK/owner-host bridge candidate");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
MODULE_IMPORT_NS(ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
