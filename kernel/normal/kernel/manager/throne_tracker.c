#include "ksu.h"
#include "linux/cred.h"
#include "linux/namei.h"
#include "util.h"
#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/minmax.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/version.h>

#include "policy/allowlist.h"
#include "policy/uid_policy.h"
#include "manager/apk_sign.h"
#include "klog.h" // IWYU pragma: keep
#include "manager/manager_identity.h"
#include "manager/manager_observer.h"
#include "manager/throne_tracker.h"

static DEFINE_MUTEX(throne_tracker_mutex);
static atomic_t throne_dirty_gen = ATOMIC_INIT(1);
static atomic_t throne_scanned_gen = ATOMIC_INIT(0);

void ksu_throne_mark_dirty(void)
{
    atomic_inc(&throne_dirty_gen);
}

bool ksu_throne_need_lazy_scan(void)
{
    return atomic_read(&throne_scanned_gen) != atomic_read(&throne_dirty_gen) ||
           !ksu_observer_is_watching();
}

uid_t ksu_manager_appid = KSU_INVALID_APPID;

void ksu_set_manager_appid(uid_t appid)
{
    bool changed;

    mutex_lock(&ksu_uid_policy_mutex);
    changed = ksu_manager_appid != appid;
    if (changed) {
        WRITE_ONCE(ksu_manager_appid, appid);
        ksu_uid_policy_changed();
    }
    mutex_unlock(&ksu_uid_policy_mutex);

    if (changed)
        ksu_uid_policy_notify();
}

#define DATA_PATH_LEN 384 // 384 is enough for /data/app/<package>/base.apk

static char cached_manager_apk_path[DATA_PATH_LEN];

#define SYSTEM_PACKAGES_LIST_PATH "/data/system/packages.list"

struct uid_data {
    struct list_head list;
    u32 uid;
    char package[KSU_MAX_PACKAGE_NAME];
};

static void crown_manager(const char *apk, struct list_head *uid_data)
{
    struct list_head *list = (struct list_head *)uid_data;
    struct uid_data *np;

    list_for_each_entry (np, list, list) {
        if (strncmp(np->package, KSU_PACKAGE_NAME, KSU_MAX_PACKAGE_NAME) == 0) {
            pr_info("Crowning manager: uid=%d\n", np->uid);
            ksu_set_manager_appid(np->uid);
            break;
        }
    }
}

struct data_path {
    char dirpath[DATA_PATH_LEN];
    int depth;
    struct list_head list;
};

struct my_dir_context {
    struct dir_context ctx;
    struct list_head *data_path_list;
    char *parent_dir;
    void *private_data;
    int depth;
};
// https://docs.kernel.org/filesystems/porting.html
// filldir_t (readdir callbacks) calling conventions have changed. Instead of returning 0 or -E... it returns bool now. false means "no more" (as -E... used to) and true - "keep going" (as 0 in old calling conventions). Rationale: callers never looked at specific -E... values anyway. -> iterate_shared() instances require no changes at all, all filldir_t ones in the tree converted.
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define FILLDIR_RETURN_TYPE bool
#define FILLDIR_ACTOR_CONTINUE true
#define FILLDIR_ACTOR_STOP false
#else
#define FILLDIR_RETURN_TYPE int
#define FILLDIR_ACTOR_CONTINUE 0
#define FILLDIR_ACTOR_STOP -EINVAL
#endif

static bool maybe_manager_apk_dir(const char *path)
{
    _Static_assert(sizeof(KSU_PACKAGE_NAME) < KSU_MAX_PACKAGE_NAME, "KSU_PACKAGE_NAME too long!");
    char pkg[KSU_MAX_PACKAGE_NAME];
    if (get_pkg_from_apk_dir_path(pkg, path) < 0) {
        pr_err("Failed to get package name from apk dir path: %s\n", path);
        return false;
    }

    // pkg is `<real package>`
    return strncmp(pkg, KSU_PACKAGE_NAME, sizeof(KSU_PACKAGE_NAME)) == 0;
}

static FILLDIR_RETURN_TYPE my_actor(struct dir_context *ctx, const char *name, int namelen, loff_t off, u64 ino,
                                    unsigned int d_type)
{
    struct my_dir_context *my_ctx = container_of(ctx, struct my_dir_context, ctx);

    // we put the apk path we collected here
    char *candidate_path = (char *)my_ctx->private_data;

    char dirpath[DATA_PATH_LEN];

    if ((namelen == 1 && name[0] == '.') || (namelen == 2 && name[0] == '.' && name[1] == '.'))
        return FILLDIR_ACTOR_CONTINUE; // Skip "." and ".."

    if ((d_type == DT_DIR || d_type == DT_UNKNOWN) && namelen >= 8 && !strncmp(name, "vmdl", 4) &&
        !strncmp(name + namelen - 4, ".tmp", 4)) {
        pr_info("Skipping directory: %.*s\n", namelen, name);
        return FILLDIR_ACTOR_CONTINUE; // Skip staging package
    }

    if (snprintf(dirpath, DATA_PATH_LEN, "%s/%.*s", my_ctx->parent_dir, namelen, name) >= DATA_PATH_LEN) {
        pr_err("Path too long: %s/%.*s\n", my_ctx->parent_dir, namelen, name);
        return FILLDIR_ACTOR_CONTINUE;
    }

    // Check base.apk before directory descent so DT_UNKNOWN never queues base.apk as a subdir
    if ((d_type == DT_REG || d_type == DT_UNKNOWN) && namelen == 8 && !memcmp(name, "base.apk", 8)) {
        if (maybe_manager_apk_dir(my_ctx->parent_dir)) {
            snprintf(candidate_path, DATA_PATH_LEN, "%s/%.*s", my_ctx->parent_dir, namelen, name);
        }
        // As soon as we met the base.apk, we can stop scanning this package dir
        return FILLDIR_ACTOR_STOP;
    }

    if ((d_type == DT_DIR || d_type == DT_UNKNOWN) && my_ctx->depth > 0) {
        struct data_path *data = kzalloc(sizeof(struct data_path), GFP_KERNEL);

        if (!data) {
            pr_err("Failed to allocate memory for %s\n", dirpath);
            return FILLDIR_ACTOR_CONTINUE;
        }

        strscpy(data->dirpath, dirpath, DATA_PATH_LEN);
        data->depth = my_ctx->depth - 1;
        list_add_tail(&data->list, my_ctx->data_path_list);

        return FILLDIR_ACTOR_CONTINUE;
    }

    return FILLDIR_ACTOR_CONTINUE;
}

static void search_manager(const char *path, int depth, struct list_head *uid_data)
{
    int i, stop = 0;
    struct list_head data_path_list;
    INIT_LIST_HEAD(&data_path_list);
    unsigned long data_app_magic = 0;

    // First depth
    struct data_path data;
    strscpy(data.dirpath, path, DATA_PATH_LEN);
    data.depth = depth;
    list_add_tail(&data.list, &data_path_list);

    // we put the apk path we collected here
    char candidate_path[DATA_PATH_LEN];
    candidate_path[0] = 0;

    for (i = depth; i >= 0; i--) {
        struct data_path *pos, *n;

        list_for_each_entry_safe (pos, n, &data_path_list, list) {
            if (stop)
                goto skip_iterate;
            struct my_dir_context ctx = { .ctx.actor = my_actor,
                                          .data_path_list = &data_path_list,
                                          .parent_dir = pos->dirpath,
                                          .private_data = candidate_path,
                                          .depth = pos->depth };
            struct file *file = ksu_filp_open_nonotify(pos->dirpath, O_RDONLY | O_NOFOLLOW | O_NOATIME | O_DIRECTORY);
            if (IS_ERR(file)) {
                pr_err("Failed to open directory: %s, err: %ld\n", pos->dirpath, PTR_ERR(file));
                goto skip_iterate;
            }

            // grab magic on first folder, which is /data/app
            if (!data_app_magic) {
                if (file->f_inode->i_sb->s_magic) {
                    data_app_magic = file->f_inode->i_sb->s_magic;
                    pr_info("%s: dir: %s got magic! 0x%lx\n", __func__, pos->dirpath, data_app_magic);
                } else {
                    filp_close(file, NULL);
                    goto skip_iterate;
                }
            }

            if (file->f_inode->i_sb->s_magic != data_app_magic) {
                pr_info("%s: skip: %s magic: 0x%lx expected: 0x%lx\n", __func__, pos->dirpath,
                        file->f_inode->i_sb->s_magic, data_app_magic);
                filp_close(file, NULL);
                goto skip_iterate;
            }

            candidate_path[0] = 0;
            iterate_dir(file, &ctx.ctx);
            filp_close(file, NULL);

            if (!candidate_path[0])
                goto skip_iterate;

            int manager_gen = ksu_manager_apk_gen(candidate_path);
            pr_info("Found manager base.apk at path: %s, manager gen: %d\n",
                    candidate_path, manager_gen);

            // 不是我们签名的包 → 和以前一样跳过
            if (unlikely(manager_gen < 0))
                goto skip_iterate;

            // 签名对但没过世代闸门（老 APK / 世代号太低）→ 明确拒绝认主
            if (unlikely(manager_gen < KSU_MANAGER_MIN_GEN)) {
                pr_warn("manager apk rejected by generation gate (gen %d < %d): %s\n",
                        manager_gen, KSU_MANAGER_MIN_GEN, candidate_path);
                goto skip_iterate;
            }

            crown_manager(candidate_path, uid_data);
            strscpy(cached_manager_apk_path, candidate_path, sizeof(cached_manager_apk_path));
            stop = 1;

        skip_iterate:
            list_del(&pos->list);
            if (pos != &data)
                kfree(pos);
        }
    }
}

static bool is_uid_exist(uid_t uid, char *package, void *data)
{
    struct list_head *list = (struct list_head *)data;
    struct uid_data *np;

    bool exist = false;
    list_for_each_entry (np, list, list) {
        if (np->uid == uid % PER_USER_RANGE && strncmp(np->package, package, KSU_MAX_PACKAGE_NAME) == 0) {
            exist = true;
            break;
        }
    }
    return exist;
}

#define KSU_PACKAGES_LIST_MAX_BYTES (16 * 1024 * 1024)

static bool parse_packages_list_buffer(const char *buf, size_t len, struct list_head *uid_list)
{
    size_t pos = 0;

    while (pos < len) {
        size_t start = pos, end, pkg_end, uid_start, uid_end;
        char uid_buf[16];
        struct uid_data *data;
        u32 res = 0;

        while (pos < len && buf[pos] != '\n')
            ++pos;
        end = pos;
        if (pos < len)
            ++pos;

        while (end > start && (buf[end - 1] == '\r' || buf[end - 1] == ' ' || buf[end - 1] == '\t'))
            --end;
        while (start < end && (buf[start] == ' ' || buf[start] == '\t'))
            ++start;
        if (start == end)
            continue;

        pkg_end = start;
        while (pkg_end < end && buf[pkg_end] != ' ' && buf[pkg_end] != '\t')
            ++pkg_end;
        if (pkg_end == start || pkg_end == end || (pkg_end - start) >= KSU_MAX_PACKAGE_NAME)
            continue;

        uid_start = pkg_end;
        while (uid_start < end && (buf[uid_start] == ' ' || buf[uid_start] == '\t'))
            ++uid_start;
        uid_end = uid_start;
        while (uid_end < end && buf[uid_end] != ' ' && buf[uid_end] != '\t')
            ++uid_end;
        if (uid_end == uid_start || (uid_end - uid_start) >= sizeof(uid_buf))
            continue;
        {
            size_t rest = uid_end;
            while (rest < end && (buf[rest] == ' ' || buf[rest] == '\t'))
                ++rest;
            if (rest == end)
                continue;
        }

        memcpy(uid_buf, buf + uid_start, uid_end - uid_start);
        uid_buf[uid_end - uid_start] = '\0';
        if (kstrtou32(uid_buf, 10, &res))
            continue;

        data = kzalloc(sizeof(*data), GFP_KERNEL);
        if (!data)
            return false;
        data->uid = res;
        memcpy(data->package, buf + start, pkg_end - start);
        data->package[pkg_end - start] = '\0';
        list_add_tail(&data->list, uid_list);
    }
    return true;
}

void track_throne(bool prune_only)
{
    int scan_gen;
    struct uid_data *np;
    struct uid_data *n;

    mutex_lock(&throne_tracker_mutex);
    if (!ksu_cred) {
        pr_warn("%s: ksu_cred not ready\n", __func__);
        mutex_unlock(&throne_tracker_mutex);
        return;
    }
    const struct cred *old_cred = override_creds(ksu_cred);
    (void)ksu_observer_ensure_watch();
    scan_gen = atomic_read(&throne_dirty_gen);
    struct file *fp = ksu_filp_open_nonotify(SYSTEM_PACKAGES_LIST_PATH, O_RDONLY | O_NOATIME);
    if (IS_ERR(fp)) {
        pr_err("%s: open " SYSTEM_PACKAGES_LIST_PATH " failed: %ld\n", __func__, PTR_ERR(fp));
        goto out_revert_cred;
    }

    struct list_head uid_list;
    INIT_LIST_HEAD(&uid_list);

    {
        loff_t fsize = i_size_read(file_inode(fp));
        size_t alloc_sz = (fsize > 0 && fsize < KSU_PACKAGES_LIST_MAX_BYTES)
                              ? (size_t)fsize + 4096U
                              : 65536U;
        char *list_buf = kvmalloc(alloc_sz, GFP_KERNEL);
        bool read_ok = true, parsed_ok = false;
        if (!list_buf) {
            filp_close(fp, 0);
            goto out_revert_cred;
        }
        loff_t pos = 0;
        size_t total = 0;
        for (;;) {
            if (total == alloc_sz) {
                if (alloc_sz >= KSU_PACKAGES_LIST_MAX_BYTES) {
                    read_ok = false;
                    break;
                }
                size_t next_sz = min_t(size_t, alloc_sz * 2U, KSU_PACKAGES_LIST_MAX_BYTES);
                char *grown = kvmalloc(next_sz, GFP_KERNEL);
                if (!grown) {
                    read_ok = false;
                    break;
                }
                memcpy(grown, list_buf, total);
                kvfree(list_buf);
                list_buf = grown;
                alloc_sz = next_sz;
            }
            ssize_t got = kernel_read(fp, list_buf + total, alloc_sz - total, &pos);
            if (got < 0) {
                read_ok = false;
                break;
            }
            if (got == 0)
                break;
            total += (size_t)got;
        }
        filp_close(fp, 0);
        if (read_ok && total > 0)
            parsed_ok = parse_packages_list_buffer(list_buf, total, &uid_list);
        kvfree(list_buf);
        if (!read_ok || !parsed_ok || list_empty(&uid_list)) {
            pr_warn("%s: incomplete packages.list read (ok=%d parsed=%d total=%zu), skip prune\n",
                    __func__, read_ok, parsed_ok, total);
            goto out;
        }
    }

    if (prune_only)
        goto prune;

    // first, check if manager_uid exist!
    uid_t manager_package_uid = KSU_INVALID_APPID;
    bool need_rescan = false;
    list_for_each_entry (np, &uid_list, list) {
        if (strcmp(np->package, KSU_PACKAGE_NAME) == 0) {
            manager_package_uid = np->uid;
            break;
        }
    }

    if (manager_package_uid == KSU_INVALID_APPID) {
        cached_manager_apk_path[0] = 0;
        if (ksu_is_manager_appid_valid()) {
            pr_info("manager is uninstalled, invalidate it!\n");
            ksu_invalidate_manager_uid();
            goto prune;
        }
    } else {
        if (!ksu_is_manager_appid_valid()) {
            cached_manager_apk_path[0] = 0;
            need_rescan = true;
        } else if (unlikely(np->uid != ksu_get_manager_appid())) {
            // this should not happen in normal android system
            pr_info("manager uid changed, invalidate it!\n");
            cached_manager_apk_path[0] = 0;
            ksu_invalidate_manager_uid();
            need_rescan = true;
        } else {
            // uid unchanged, skip
            pr_info("manager uid unchanged, skip search!\n");
        }
    }

    if (need_rescan) {
        // If the apk path still exists, the verification result won't be changed
        if (cached_manager_apk_path[0]) {
            struct path p;
            int ret = kern_path(cached_manager_apk_path, 0, &p);
            if (ret == 0) {
                // skip search
                pr_info("manager apk path unchanged, skip search!\n");
                path_put(&p);
                goto prune;
            } else if (ret != -ENOENT) {
                pr_err("stat cached manager path failed: %d (path=%s)\n", ret, cached_manager_apk_path);
            }
        }
        pr_info("Searching manager " KSU_PACKAGE_NAME "...\n");
        search_manager("/data/app", 2, &uid_list);
        pr_info("Search manager finished\n");
    }

prune:
    if (!prune_only)
        atomic_set(&throne_scanned_gen, scan_gen);
    // then prune the allowlist
    ksu_prune_allowlist(is_uid_exist, &uid_list);
out:
    // free uid_list
    list_for_each_entry_safe (np, n, &uid_list, list) {
        list_del(&np->list);
        kfree(np);
    }
out_revert_cred:
    revert_creds(old_cred);
    mutex_unlock(&throne_tracker_mutex);
}

void __init ksu_throne_tracker_init()
{
    // nothing to do
}

void __exit ksu_throne_tracker_exit()
{
    // nothing to do
}
