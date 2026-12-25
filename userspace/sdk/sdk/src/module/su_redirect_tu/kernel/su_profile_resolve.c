// SPDX-License-Identifier: GPL-3.0-only
#include <linux/capability.h>
#include <linux/errno.h>
#include <linux/string.h>
#include "su_install_registry.h"
#include "su_profile_resolve.h"

int msu_su_profile_resolve_root(const struct msu_su_profile *saved,
    struct msu_su_profile *effective)
{
    if (!saved || !effective) return -EINVAL;
    if (saved->non_root) return -EOPNOTSUPP;
    if (!memchr(saved->template_name, 0, sizeof(saved->template_name))) return -EINVAL;
    if (saved->use_default) {
        memset(effective, 0, sizeof(*effective));
        effective->groups_count = 1;
        effective->groups[0] = 0;
#if CAP_LAST_CAP < 63
        effective->effective = (1ULL << (CAP_LAST_CAP + 1)) - 1;
#else
        effective->effective = ~0ULL;
#endif
    } else {
        *effective = *saved;
        /* The pinned KSU Manager already copied a chosen template's concrete
         * values. Its name is metadata, not a deferred execution instruction. */
        memset(effective->template_name, 0, sizeof(effective->template_name));
        effective->use_default = false;
        /* The non-root union is dormant for an allowed root Profile. */
        effective->umount_modules = false;
    }
    return 0;
}
