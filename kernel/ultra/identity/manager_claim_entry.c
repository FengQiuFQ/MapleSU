// SPDX-License-Identifier: GPL-3.0-only
#include <linux/version.h>
#include <linux/errno.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0)
#include <crypto/sha.h>
#else
#include <crypto/sha2.h>
#endif
#include "manager_apk_identity.h"
#include "manager_claim_entry.h"
#include "protected_install_kernel.h"
#include "manager_owner.h"
#include "manager_owner_claim.h"
#include "manager_owner_watch.h"
#include "manager_dynamic_layout.h"
#include "manager_ksu_compat.h"

static int msu_manager_sha256(const void *bytes, size_t length, u8 digest[32])
{
    if (length > (u32)~0U) return -EINVAL;
    sha256(bytes, (unsigned int)length, digest);
    return 0;
}

static const struct msu_internal_manager_policy msu_manager_policy = {
    .manager_package = "dev.maplesu.manager",
    .pin = {
        .certificate_size = 772,
        .certificate_sha256 = {
            0x30, 0xba, 0xfb, 0x57, 0xe3, 0x60, 0x4a, 0xfe,
            0x93, 0xda, 0x13, 0xa1, 0x28, 0x55, 0x16, 0xe0,
            0x43, 0xfe, 0xb8, 0x2b, 0x56, 0xa8, 0x61, 0xa1,
            0x57, 0xb5, 0x3c, 0xca, 0xa2, 0x7c, 0x35, 0x06,
        },
        .minimum_generation = 2,
    },
    .sha256 = msu_manager_sha256,
};

int msu_manager_claim_entry(const struct msu_manager_claim_boot_policy *boot,
                            const char *name)
{
    msu_claim_address address;
    u32 generation;
    size_t i;
    char credential[MSU_MANAGER_CLAIM_KEY_BYTES];
    int delivered;

    if (!boot || !name || boot->version != MSU_MANAGER_CLAIM_BOOT_VERSION ||
        boot->reserved || !boot->credential) return 0;
    address = msu_manager_claim_address(name,
        strnlen(name, MSU_MANAGER_CLAIM_NAME_BYTES + 1));
    if (!address) return 0;
    for (i = 0; i < MSU_MANAGER_CLAIM_KEY_BYTES; ++i) {
        unsigned char c = boot->credential[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z'))) return 0;
    }
    if (msu_kernel_verify_manager_installation(&msu_manager_policy, &generation))
        return 0;
    if (generation < msu_manager_policy.pin.minimum_generation) return 0;
    /* Hardened usercopy requires a live stack copy rather than a text source. */
    memcpy(credential, boot->credential, sizeof(credential));
    delivered = msu_copy_to_user_sleepable((u64)address, credential, sizeof(credential)) == 0;
    memzero_explicit(credential, sizeof(credential));
    return delivered;
}

static DEFINE_MUTEX(msu_discovered_appid_lock);
static u32 msu_discovered_appid_epoch;
static u32 msu_discovered_appid_value = ~0U;

int msu_manager_owner_claim_entry(struct msu_manager_owner *owner, u32 *epoch)
{
    int error;
    if (epoch) *epoch = 0;
    if (!owner || !epoch) return -EINVAL;
    error = msu_manager_owner_claim(owner, &msu_manager_policy, epoch);
    if (!error && *epoch) {
        const u32 appid = __kuid_val(msu_dynamic_current_uid()) % 100000U;
        if (appid >= 10000U && appid <= 19999U) {
            bool changed = false;
            mutex_lock(&msu_discovered_appid_lock);
            if (msu_manager_owner_epoch(owner) == *epoch) {
                changed = READ_ONCE(msu_discovered_appid_value) != appid;
                WRITE_ONCE(msu_discovered_appid_value, appid);
                smp_store_release(&msu_discovered_appid_epoch, *epoch);
            }
            mutex_unlock(&msu_discovered_appid_lock);
            if (changed) msu_ksu_compat_uid_policy_notify();
        }
    }
    return error;
}

int msu_manager_owner_discover_appid(struct msu_manager_owner *owner, u32 *appid)
{
    struct msu_install_monitor monitor;
    u32 epoch, candidate = ~0U;
    unsigned int attempt;
    int error = 0;
    if (!owner || !appid) return -EINVAL;
    *appid = ~0U;
    epoch = msu_manager_owner_epoch(owner);
    if (!epoch) return -ESTALE;
    if (smp_load_acquire(&msu_discovered_appid_epoch) == epoch) {
        *appid = READ_ONCE(msu_discovered_appid_value);
        return 0;
    }
    mutex_lock(&msu_discovered_appid_lock);
    for (attempt = 0; attempt < 4; ++attempt) {
        bool cacheable = false;
        candidate = ~0U;
        epoch = msu_manager_owner_epoch(owner);
        if (!epoch) {
            mutex_unlock(&msu_discovered_appid_lock);
            return -ESTALE;
        }
        if (msu_discovered_appid_epoch == epoch) {
            *appid = msu_discovered_appid_value;
            mutex_unlock(&msu_discovered_appid_lock);
            return 0;
        }
        error = msu_manager_owner_watch_monitor(owner, &monitor);
        if (error) break;
        error = msu_kernel_discover_manager_appid_watched(&msu_manager_policy, &candidate, &monitor);
        if (!error && candidate != ~0U) {
            cacheable = true;
        } else if (error == -ESRCH) {
            /* Manager package is genuinely absent from watched packages.list
             * (e.g. Parasite mode). Any future install updates packages.list
             * and invalidates owner->epoch via fsnotify. */
            candidate = ~0U;
            cacheable = true;
        }
        if (msu_manager_owner_epoch(owner) != epoch || error == -EAGAIN)
            continue;
        if (cacheable) {
            bool changed = READ_ONCE(msu_discovered_appid_value) != candidate;
            WRITE_ONCE(msu_discovered_appid_value, candidate);
            smp_store_release(&msu_discovered_appid_epoch, epoch);
            if (changed) msu_ksu_compat_uid_policy_notify();
        }
        if (!error && candidate != ~0U)
            *appid = candidate;
        break;
    }
    mutex_unlock(&msu_discovered_appid_lock);
    return 0;
}

#ifdef MSU_BOOT_SDK_NATIVE
bool msu_manager_owner_appid_may_match_fast(const struct msu_manager_owner *owner, u32 appid)
{
    u32 owner_epoch, cached_epoch, cached_appid, bound_appid = ~0U;

    if (!owner)
        return true;
    owner_epoch = msu_manager_owner_epoch(owner);
    if (!owner_epoch)
        return true;
    if (!msu_manager_owner_bound_appid(owner, &bound_appid) &&
        bound_appid != ~0U && bound_appid == appid)
        return true;
    cached_epoch = smp_load_acquire(&msu_discovered_appid_epoch);
    if (cached_epoch != owner_epoch)
        return true;
    cached_appid = READ_ONCE(msu_discovered_appid_value);
    if (msu_manager_owner_epoch(owner) != owner_epoch ||
        READ_ONCE(msu_discovered_appid_epoch) != owner_epoch)
        return true;
    return cached_appid == appid;
}
#endif
