// SPDX-License-Identifier: GPL-3.0-only
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/stddef.h>
#include <linux/version.h>
#include "manager_credential_domain.h"
#include "manager_credential_profile.h"

#if MSU_MANAGEMENT_PROFILE_DOMAIN_VERIFIED && defined(CONFIG_SECURITY_SELINUX)
#include <linux/cred.h>
#include <linux/security.h>
#include <linux/uaccess.h>
#include "manager_dynamic_layout.h"
#include "manager_runtime_accessor.h"
#include "native_lookup.h"
#include "objsec.h"

/* The actual native accessor supplies the object type. Qualification binds
 * this target's declaration, blob allocation and resolver/KCFI identity. */
typedef typeof(*selinux_cred((const struct cred *)0)) msu_domain_native_security;
_Static_assert(__builtin_types_compatible_p(typeof(&security_secctx_to_secid),
    int (*)(const char *, u32, u32 *)), "native context resolver type");
_Static_assert(__builtin_types_compatible_p(typeof(selinux_blob_sizes),
    struct lsm_blob_sizes), "native LSM blob size object type");
_Static_assert(__builtin_types_compatible_p(typeof(selinux_blob_sizes.lbs_cred),
    int), "native LSM credential blob offset type");
_Static_assert(__builtin_types_compatible_p(typeof(((msu_domain_native_security *)0)->sid),
    u32), "native credential SID type");
_Static_assert(__builtin_types_compatible_p(typeof(((msu_domain_native_security *)0)->create_sid),
    u32), "native credential creation SID type");
_Static_assert(__builtin_types_compatible_p(typeof(((msu_domain_native_security *)0)->keycreate_sid),
    u32), "native credential key creation SID type");
_Static_assert(__builtin_types_compatible_p(typeof(((msu_domain_native_security *)0)->sockcreate_sid),
    u32), "native credential socket creation SID type");

enum msu_domain_field {
    MSU_DOMAIN_OSID, MSU_DOMAIN_SID, MSU_DOMAIN_EXEC,
    MSU_DOMAIN_CREATE, MSU_DOMAIN_KEYCREATE, MSU_DOMAIN_SOCKCREATE,
    MSU_DOMAIN_FIELDS,
};
static struct {
    u32 offsets[MSU_DOMAIN_FIELDS], bytes;
    int blob_offset;
} msu_domain_layout;
static bool msu_domain_ready;

static bool msu_domain_u32_field(const struct msu_runtime_btf_field *field)
{
    return field->kind == 1 && field->bytes == sizeof(u32) &&
        !(field->offset & (__alignof__(u32) - 1)) &&
        field->offset <= field->owner_bytes &&
        field->bytes <= field->owner_bytes - field->offset;
}
#endif

#define MSU_DOMAIN_TYPE(type) sizeof(type), __alignof__(type)
#define MSU_DOMAIN_FIELD(type, field) offsetof(type, field), sizeof(((type *)0)->field)
const unsigned int msu_credential_domain_compiled_layout[MSU_CREDENTIAL_DOMAIN_LAYOUT_WORDS]
    __attribute__((section(".msu.credential_domain.layout"))) = {
    1, LINUX_VERSION_CODE, MSU_MANAGEMENT_PROFILE_DOMAIN_VERIFIED,
#ifdef CONFIG_SECURITY_SELINUX
    1,
#else
    0,
#endif
#if MSU_MANAGEMENT_PROFILE_DOMAIN_VERIFIED && defined(CONFIG_SECURITY_SELINUX)
    MSU_DOMAIN_TYPE(struct cred), MSU_DOMAIN_FIELD(struct cred, security),
    MSU_DOMAIN_TYPE(msu_domain_native_security),
    MSU_DOMAIN_FIELD(msu_domain_native_security, osid),
    MSU_DOMAIN_FIELD(msu_domain_native_security, sid),
    MSU_DOMAIN_FIELD(msu_domain_native_security, exec_sid),
    MSU_DOMAIN_FIELD(msu_domain_native_security, create_sid),
    MSU_DOMAIN_FIELD(msu_domain_native_security, keycreate_sid),
    MSU_DOMAIN_FIELD(msu_domain_native_security, sockcreate_sid),
    MSU_DOMAIN_TYPE(struct lsm_blob_sizes), MSU_DOMAIN_FIELD(struct lsm_blob_sizes, lbs_cred),
#else
    ~0U, 0, ~0U, 0, ~0U, 0, ~0U, 0, ~0U, 0, ~0U, 0,
    ~0U, 0, ~0U, 0, ~0U, 0, ~0U, 0, ~0U, 0,
#endif
};
#undef MSU_DOMAIN_TYPE
#undef MSU_DOMAIN_FIELD

int msu_credential_domain_init(void)
{
#if MSU_MANAGEMENT_PROFILE_DOMAIN_VERIFIED && defined(CONFIG_SECURITY_SELINUX)
    static const char *const members[MSU_DOMAIN_FIELDS] = {
        "osid", "sid", "exec_sid", "create_sid", "keycreate_sid", "sockcreate_sid",
    };
    struct msu_runtime_btf_field field;
    const char *owner = "task_security_struct";
    u32 offsets[MSU_DOMAIN_FIELDS], bytes = 0, i, j;
    unsigned long address, extent;
    int blob_offset, error;

    WRITE_ONCE(msu_domain_ready, false);
    if (!msu_runtime_layout_ready()) return -EOPNOTSUPP;
    error = msu_runtime_facts_field(owner, "sid", &field);
    if (error == -ENOENT) owner = "cred_security_struct";
    else if (error) return error;
    if (!msu_runtime_facts_field(owner, "sid", &field)) {
        for (i = 0; i < MSU_DOMAIN_FIELDS; ++i) {
            error = msu_runtime_facts_field(owner, members[i], &field);
            if (error) return error;
            if (!msu_domain_u32_field(&field) || (bytes && bytes != field.owner_bytes))
                return -EOPNOTSUPP;
            bytes = field.owner_bytes;
            for (j = 0; j < i; ++j)
                if (offsets[j] == field.offset) return -EOPNOTSUPP;
            offsets[i] = field.offset;
        }
    } else if (!msu_runtime_btf_available()) {
        /* Standard SELinux task_security_struct (6 x u32 = 24B, unchanged 4.4..6.18);
         * verified below against live init_cred.security == {SECINITSID_KERNEL(1), 1, 0, 0, 0, 0}. */
        for (i = 0; i < MSU_DOMAIN_FIELDS; ++i) offsets[i] = i * sizeof(u32);
        bytes = MSU_DOMAIN_FIELDS * sizeof(u32);
    } else {
        return -ENOENT;
    }

    error = msu_init_bridge_lookup_size("selinux_blob_sizes", &address, &extent);
    if (error == -ENOENT && !msu_runtime_btf_available()) {
        /* Linux < 5.1 (4.4..4.19): no LSM blob stacking; verify cred->security directly on init_cred. */
        unsigned long init_cred_addr = msu_init_bridge_lookup("init_cred");
        void *sec = NULL;
        u32 sec_off = msu_runtime_layout.values[MSU_DYN_cred_security].offset;
        u32 sids[MSU_DOMAIN_FIELDS];
        if (!init_cred_addr || sec_off == ~0U ||
            copy_from_kernel_nofault(&sec, (const void *)(init_cred_addr + sec_off), sizeof(sec)) ||
            !sec || copy_from_kernel_nofault(sids, sec, sizeof(sids)) ||
            sids[0] != 1U || sids[1] != 1U || sids[2] || sids[3] || sids[4] || sids[5])
            return -EOPNOTSUPP;
        blob_offset = 0;
    } else if (!error) {
        if (!msu_runtime_facts_field("lsm_blob_sizes", "lbs_cred", &field) &&
            msu_domain_u32_field(&field)) {
            if (!address || (address & (__alignof__(int) - 1)) || extent < field.owner_bytes ||
                extent > ~0UL - address) return -EOPNOTSUPP;
            if (copy_from_kernel_nofault(&blob_offset, (const void *)(address + field.offset),
                sizeof(blob_offset))) return -EFAULT;
        } else if (!msu_runtime_btf_available()) {
            /* Probe selinux_blob_sizes int slots against live init_cred.security {1, 1, 0, 0, 0, 0}. */
            unsigned long init_cred_addr = msu_init_bridge_lookup("init_cred");
            void *sec = NULL;
            u32 sec_off = msu_runtime_layout.values[MSU_DYN_cred_security].offset;
            u32 k, limit, sids[MSU_DOMAIN_FIELDS];
            blob_offset = -1;
            if (!address || (address & (__alignof__(int) - 1)) || !init_cred_addr || sec_off == ~0U ||
                copy_from_kernel_nofault(&sec, (const void *)(init_cred_addr + sec_off), sizeof(sec)) || !sec)
                return -EOPNOTSUPP;
            limit = (u32)(extent > 64UL ? 64UL : extent);
            for (k = 0; k + sizeof(int) <= limit; k += sizeof(int)) {
                int cand = -1;
                if (copy_from_kernel_nofault(&cand, (const void *)(address + k), sizeof(cand)) ||
                    cand < 0 || (cand & 3) || cand > 256)
                    continue;
                if (!copy_from_kernel_nofault(sids, (const char *)sec + cand, sizeof(sids)) &&
                    sids[0] == 1U && sids[1] == 1U && !sids[2] && !sids[3] && !sids[4] && !sids[5]) {
                    blob_offset = cand;
                    break;
                }
            }
            if (blob_offset < 0) return -EOPNOTSUPP;
        } else {
            return -ENOENT;
        }
    } else {
        return error;
    }
    if (blob_offset < 0 || (blob_offset & (__alignof__(u32) - 1))) return -EOPNOTSUPP;
    /* lbs_cred is the live offset within the prepared credential's LSM bundle,
     * not its allocation size. Native prepare/abort/commit own that lifetime. */
    memcpy(msu_domain_layout.offsets, offsets, sizeof(offsets));
    msu_domain_layout.bytes = bytes;
    msu_domain_layout.blob_offset = blob_offset;
    smp_store_release(&msu_domain_ready, true);
    return 0;
#else
    return -EOPNOTSUPP;
#endif
}

int msu_credential_domain_supported(void)
{
#if MSU_MANAGEMENT_PROFILE_DOMAIN_VERIFIED && defined(CONFIG_SECURITY_SELINUX)
    return smp_load_acquire(&msu_domain_ready) && msu_runtime_layout_ready() ? 0 : -EOPNOTSUPP;
#else
    return -EOPNOTSUPP;
#endif
}

int msu_credential_domain_prepare(struct cred *prepared, const char *domain, u32 length)
{
    if (!prepared || !domain || length >= MSU_CRED_PROFILE_DOMAIN_BYTES ||
        domain[length] || memchr(domain, 0, length)) return -EINVAL;
    if (!length) return 0;
#if MSU_MANAGEMENT_PROFILE_DOMAIN_VERIFIED && defined(CONFIG_SECURITY_SELINUX)
    {
        const struct cred *current_credential, *real_credential;
        void *blob;
        char *security;
        unsigned long offset;
        u32 sid = 0;
        int error;
        error = msu_credential_domain_supported();
        if (error) return error;
        current_credential = msu_dynamic_current_cred();
        real_credential = msu_dynamic_current_real_cred();
        if (prepared == current_credential || prepared == real_credential) return -EPERM;
        blob = MSU_DYN_FIELD(prepared, cred, security);
        if (!blob || blob == MSU_DYN_FIELD(current_credential, cred, security) ||
            blob == MSU_DYN_FIELD(real_credential, cred, security)) return -EINVAL;
        offset = (unsigned int)msu_domain_layout.blob_offset;
        if (((unsigned long)blob & (__alignof__(u32) - 1)) ||
            offset > ~0UL - (unsigned long)blob ||
            msu_domain_layout.bytes > ~0UL - ((unsigned long)blob + offset)) return -EINVAL;
        security = (char *)blob + offset;
        error = security_secctx_to_secid(domain, length, &sid);
        if (error) return error;
        if (!sid) return -EINVAL;
        /* Match selected KSU setup_selinux: retain osid and exec_sid. The
         * private prepared blob is committed only by the shared cred core. */
        *(u32 *)(security + msu_domain_layout.offsets[MSU_DOMAIN_SID]) = sid;
        *(u32 *)(security + msu_domain_layout.offsets[MSU_DOMAIN_CREATE]) = 0;
        *(u32 *)(security + msu_domain_layout.offsets[MSU_DOMAIN_KEYCREATE]) = 0;
        *(u32 *)(security + msu_domain_layout.offsets[MSU_DOMAIN_SOCKCREATE]) = 0;
        return 0;
    }
#else
    return -EOPNOTSUPP;
#endif
}
