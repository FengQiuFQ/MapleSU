// SPDX-License-Identifier: GPL-3.0-only
#if __has_include(<crypto/sha2.h>)
#include <crypto/sha2.h>
#else
#include <crypto/sha.h>
#endif
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fsnotify_backend.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include "install_records.h"
#include "protected_install_kernel.h"
#include "su_observed_install_source.h"
#include "su_profile_execution.h"
#include "manager_dynamic_layout.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,1,0)
#define MSU_OBSERVED_ACTOR bool
#define MSU_OBSERVED_MORE true
#define MSU_OBSERVED_STOP false
#else
#define MSU_OBSERVED_ACTOR int
#define MSU_OBSERVED_MORE 0
#define MSU_OBSERVED_STOP -ENOSPC
#endif

struct msu_observed_document { struct file *file; void *bytes; size_t length; struct kstat stat; const char *path; };
struct msu_observed_member {
    struct msu_su_install_member name;
    char apk_path[MSU_RECORD_PATH], code_path[MSU_RECORD_PATH];
    struct file *apk;
    struct kstat stat;
    struct msu_observed_record_identity identity;
    u32 alt_signer_count;
    u8 alt_signers[MSU_OBSERVED_SIGNERS][32];
    bool apk_identity_fallback;
    int identity_error;
};
struct msu_observed_pin {
    struct kref refs;
    u32 full_uid, count;
    u8 id[MSU_SU_INSTALL_ID_BYTES];
    struct msu_su_install_member names[MSU_SU_INSTALL_MAX_MEMBERS];
    struct msu_observed_member members[];
};
struct msu_observed_uid { u32 uid; struct msu_observed_pin *pin;
    struct msu_su_saved_grant *grant; int error, last_error; bool dirty; };
struct msu_observed_mark {
    struct msu_observed_mark *next;
    struct msu_su_observed_provider *provider;
    struct file *directory;
    u32 user;
    u32 kind;
    bool active;
    char path[128], child[32];
    struct fsnotify_mark mark;
    unsigned long mark_oem_pad[16];
};
struct msu_su_observed_provider {
    struct mutex operation, scan;
    struct msu_su_observed_authority authority;
    struct msu_su_registry *registry;
    struct fsnotify_group *group;
    struct msu_observed_mark *marks;
    struct work_struct work;
    unsigned long work_oem_pad[8];
    struct msu_observed_uid uids[MSU_SU_REGISTRY_MAX_UIDS];
    u32 count;
    u64 candidate;
    struct msu_su_observed_publication_receipt publication;
    int last_error;
    bool closed, started, uncertain, marks_detached, unpublished;
    atomic_t authority_dirty, retry_backoff;
};
static void msu_observed_scan_work(struct work_struct *work);
static void msu_observed_queue_retry(struct msu_su_observed_provider *provider, bool backoff)
{
    if (backoff) atomic_set(&provider->retry_backoff, 1);
    schedule_work(&provider->work);
}
static int msu_observed_uid_error(const char *stage,u32 uid,int error)
{
    if (error)
        pr_warn("MapleSU native UID stage=%s pid=%d uid=%u error=%d\n",
            stage,msu_runtime_layout_ready() ? (int)MSU_DYN_FIELD(current,task_struct,pid) : -1,uid,error);
    return error;
}
static bool msu_observed_name_is(const struct qstr *name,const char *expected)
{
    return MSU_DYN_FIELD(name, qstr, len) == strlen(expected) &&
        !memcmp(MSU_DYN_FIELD(name, qstr, name),expected,MSU_DYN_FIELD(name, qstr, len));
}
static bool msu_observed_source_event(const struct msu_observed_mark *watch,const struct qstr *name)
{
    const char *text = MSU_DYN_FIELD(name, qstr, name);
    u32 length = MSU_DYN_FIELD(name, qstr, len),i;
    if (watch->child[0]) return msu_observed_name_is(name,watch->child);
    if (watch->kind == 1)
        return msu_observed_name_is(name,"packages.list") ||
            msu_observed_name_is(name,"packages-backup.xml") ||
            msu_observed_name_is(name,"packages.xml") ||
            msu_observed_name_is(name,"packages.xml.reservecopy");
    if (!watch->kind)
        return msu_observed_name_is(name,"package-restrictions-backup.xml") ||
            msu_observed_name_is(name,"package-restrictions.xml") ||
            msu_observed_name_is(name,"package-restrictions.xml.reservecopy");
    if (watch->kind == 3 && !strcmp(watch->path,"/data/adb/maplesu/authorization")) {
        for (i = 0; i < length && text[i] >= '0' && text[i] <= '9'; ++i) {}
        return (length && i == length) || (length > 15 && !memcmp(text,"user-",5) &&
            !memcmp(text + length - 10,".authority",10));
    }
    return msu_observed_name_is(name,"authorizations.bin") ||
        msu_observed_name_is(name,"superuser-journal.json");
}
int msu_observed_inode_event(struct fsnotify_mark *mark,u32 mask,struct inode *inode,
    struct inode *dir,const struct qstr *name,u32 cookie);
void msu_observed_free_mark(struct fsnotify_mark *mark);
void msu_observed_freeing_mark(struct fsnotify_mark *mark,struct fsnotify_group *group);
static void msu_observed_pin_free(struct kref *ref)
{
    struct msu_observed_pin *pin = container_of(ref, struct msu_observed_pin, refs);
    u32 i;
    for (i = 0; i < MSU_SU_INSTALL_MAX_MEMBERS; ++i)
        if (pin->members[i].apk) fput(pin->members[i].apk);
    kvfree(pin);
}
static void msu_observed_put(struct msu_observed_pin *pin)
{ if (pin) kref_put(&pin->refs, msu_observed_pin_free); }
static bool msu_observed_stat_equal(const struct kstat *a, const struct kstat *b)
{
    return a->ino == b->ino && a->dev == b->dev && a->size == b->size &&
        a->nlink == b->nlink && a->mode == b->mode && uid_eq(a->uid,b->uid) &&
        gid_eq(a->gid,b->gid) && timespec64_equal(&a->mtime,&b->mtime) &&
        timespec64_equal(&a->ctime,&b->ctime);
}
static void msu_observed_drop_document(struct msu_observed_document *document)
{
    if (document->file) fput(document->file);
    kvfree(document->bytes);
    memset(document, 0, sizeof(*document));
}
static int msu_observed_document(const char *const *paths, u32 count, bool optional,
    struct msu_observed_document *document)
{
    u32 i;
    int error = -ENOENT;
    memset(document,0,sizeof(*document));
    for (i = 0; i < count; ++i) {
        error = msu_kernel_read_protected_document(paths[i],MSU_RECORD_LIMIT,
            &document->file,&document->bytes,&document->length,&document->stat);
        if (error != -ENOENT && error != -EFBIG) { if (!error) document->path = paths[i]; return error; }
    }
    return optional && (error == -ENOENT || error == -EFBIG) ? 0 : error;
}
static int msu_observed_member_compare(const void *a, const void *b)
{ return strcmp(((const struct msu_observed_member *)a)->name.package,
    ((const struct msu_observed_member *)b)->name.package); }
/* Parse protected packages.list columns, tolerating CRLF, blank lines, and
 * multi-space/tab column separators while retaining bounded names/UIDs. */
static int msu_observed_members(struct msu_observed_document *document, u32 uid,
    struct msu_observed_pin *pin)
{
    const u8 *bytes = document->bytes;
    size_t position = 0, begin, end, split, number;
    u32 id, digit;
    while (position < document->length) {
        begin = position;
        while (position < document->length && bytes[position] != '\n') {
            if (!bytes[position]) return -EBADMSG;
            ++position;
        }
        end = position;
        if (position < document->length) ++position;
        while (end > begin && (bytes[end - 1] == '\r' || bytes[end - 1] == ' ' || bytes[end - 1] == '\t'))
            --end;
        while (begin < end && (bytes[begin] == ' ' || bytes[begin] == '\t'))
            ++begin;
        if (begin == end) continue;
        split = begin;
        while (split < end && bytes[split] != ' ' && bytes[split] != '\t') ++split;
        if (split == begin || split - begin >= 256 || split == end) return -EBADMSG;
        number = split;
        while (number < end && (bytes[number] == ' ' || bytes[number] == '\t')) ++number;
        id = 0;
        if (number == end) return -EBADMSG;
        {
            size_t uid_start = number;
            while (number < end && bytes[number] != ' ' && bytes[number] != '\t') {
                digit = bytes[number++] - '0';
                if (digit > 9 || id > (0x7fffffffU - digit) / 10) return -EBADMSG;
                id = id * 10 + digit;
            }
            if (number == uid_start) return -EBADMSG;
            while (number < end && (bytes[number] == ' ' || bytes[number] == '\t')) ++number;
            /* Android 14+ appends 2-column "<sharedUserName> <appId>" rows via
             * writeSharedUsersToPackageList; real package rows carry data/seinfo columns. */
            if (number == end) continue;
        }
        if (id != uid % 100000U) continue;
        if (pin->count == MSU_SU_INSTALL_MAX_MEMBERS) return -E2BIG;
        memcpy(pin->members[pin->count].name.package,bytes + begin,split - begin);
        ++pin->count;
    }
    sort(pin->members,pin->count,sizeof(pin->members[0]),msu_observed_member_compare,NULL);
    for (id = 1; id < pin->count; ++id)
        if (!strcmp(pin->members[id-1].name.package,pin->members[id].name.package)) return -EBADMSG;
    return 0;
}
static int msu_observed_sha256(const void *bytes,size_t length,u8 digest[32])
{
    if (length > 0xffffffffU) return -EOVERFLOW;
    sha256(bytes,(unsigned int)length,digest); return 0;
}
static int msu_observed_apk_read(void *opaque, u64 offset, void *bytes, size_t count)
{
    struct msu_observed_member *member = opaque;
    loff_t pos;
    ssize_t got;
    if (!member || !member->apk || member->stat.size <= 0) return -EINVAL;
    if (offset > (u64)member->stat.size || count > (u64)member->stat.size - offset) return -EINVAL;
    pos = (loff_t)offset;
    got = kernel_read(member->apk, bytes, count, &pos);
    return got < 0 ? (int)got : got == (ssize_t)count ? 0 : -EIO;
}
static int msu_observed_apk_sha(void *opaque, const void *bytes, size_t count, u8 digest[32])
{
    (void)opaque;
    return msu_observed_sha256(bytes, count, digest);
}
static noinline int msu_observed_extract_apk_identity(struct msu_observed_member *member,
    struct msu_record_bytes per_user,
    struct msu_observed_identity_workspace *workspace,
    struct msu_apk_signers *signers,
    bool *used_user_xml)
{
    struct msu_apk_source source;
    u64 user_install_ms = 0;
    if (!member || !member->apk || member->stat.size <= 0 || !member->stat.nlink ||
        !workspace || !signers)
        return -EOPNOTSUPP;
    memset(&source, 0, sizeof(source));
    source.context = member;
    source.length = (u64)member->stat.size;
    source.read_at = msu_observed_apk_read;
    source.sha256 = msu_observed_apk_sha;
    source.cert_scratch = workspace->certificate;
    source.cert_scratch_bytes = sizeof(workspace->certificate);
    if (!msu_apk_extract_signers(&source, signers) ||
        !signers->count || signers->count > MSU_OBSERVED_SIGNERS ||
        signers->v31_count > MSU_OBSERVED_SIGNERS)
        return -EOPNOTSUPP;
    memset(&member->identity, 0, sizeof(member->identity));
    member->alt_signer_count = 0;
    memset(member->alt_signers, 0, sizeof(member->alt_signers));
    if (per_user.length) {
        if (used_user_xml) *used_user_xml = true;
        if (!msu_read_observed_user_install_time(per_user, member->name.package, workspace, &user_install_ms) &&
            user_install_ms) {
            member->identity.first_install_ms = user_install_ms;
        }
    }
    member->identity.signer_count = signers->count;
    memcpy(member->identity.signers, signers->digests, signers->count * 32U);
    if (signers->v31_count) {
        member->alt_signer_count = signers->v31_count;
        memcpy(member->alt_signers, signers->v31_digests, signers->v31_count * 32U);
    }
    return 0;
}
struct msu_observed_apk_directory {
    struct dir_context context;
    char name[256];
    unsigned int count;
    int error;
};
static MSU_OBSERVED_ACTOR msu_observed_apk_entry(struct dir_context *context,
    const char *name,int length,loff_t offset,u64 inode,unsigned int type)
{
    struct msu_observed_apk_directory *list = container_of(context,struct msu_observed_apk_directory,context);
    (void)offset; (void)inode; (void)type;
    if (length < 4 || memcmp(name + length - 4,".apk",4)) return MSU_OBSERVED_MORE;
    if (length >= sizeof(list->name) || memchr(name,'/',length) ||
        memchr(name,'\\',length) || memchr(name,0,length)) {
        list->error = -EBADMSG; return MSU_OBSERVED_STOP;
    }
    if (list->count++) { list->error = -ENOTUNIQ; return MSU_OBSERVED_STOP; }
    memcpy(list->name,name,length); list->name[length] = 0;
    return MSU_OBSERVED_MORE;
}
/* PM codePath may name a system package directory containing Shell.apk (or
 * another vendor name), while data-app split installations use base.apk. */
static int msu_observed_open_apk(const char *code_path,char apk_path[MSU_RECORD_PATH],
    struct file **held,struct kstat *stat)
{
    struct msu_observed_apk_directory list = {0};
    struct file *directory = NULL,*check = NULL;
    struct kstat before,after;
    size_t length = strlen(code_path);
    int error;
    *held = NULL;
    if (length >= MSU_RECORD_PATH) return -ENAMETOOLONG;
    if (length >= 4 && !strcmp(code_path + length - 4,".apk")) {
        memcpy(apk_path,code_path,length + 1);
        return msu_kernel_stat_protected_path(apk_path,false,held,stat);
    }
    if (length + sizeof("/base.apk") > MSU_RECORD_PATH) return -ENAMETOOLONG;
    memcpy(apk_path,code_path,length);
    memcpy(apk_path + length,"/base.apk",sizeof("/base.apk"));
    error = msu_kernel_stat_protected_path(apk_path,false,held,stat);
    if (error != -ENOENT) return error;
    error = msu_kernel_stat_protected_path(code_path,true,&directory,&before);
    if (error) return error;
    list.context.actor = msu_observed_apk_entry;
    error = msu_kernel_iterate_protected_directory(code_path,&list.context);
    if (!error) error = list.error;
    if (!error && !list.count) error = -ENOENT;
    if (error) goto out;
    if (length + 1 + strlen(list.name) + 1 > MSU_RECORD_PATH) { error = -ENAMETOOLONG; goto out; }
    snprintf(apk_path,MSU_RECORD_PATH,"%s/%s",code_path,list.name);
    error = msu_kernel_stat_protected_path(apk_path,false,held,stat);
    if (error) goto out;
    error = msu_kernel_stat_protected_path(code_path,true,&check,&after);
    if (!error && (msu_dynamic_file_inode(directory) != msu_dynamic_file_inode(check) ||
        !msu_observed_stat_equal(&before,&after))) error = -EAGAIN;
out:
    if (error && *held) { fput(*held); *held = NULL; }
    if (check) fput(check);
    fput(directory);
    return error;
}
/* Capture completes before authority I/O; do not retain its document/path
 * workspace in the later scan frame across F2FS and OEM scheduler calls. */
static noinline int msu_observed_capture(u32 uid, struct msu_observed_pin **output)
{
    static const char *const list_paths[] = {"/data/system/packages.list"};
    static const char *const global_paths[] = {"/data/system/packages.xml",
        "/data/system/packages-backup.xml","/data/system/packages.xml.reservecopy"};
    struct msu_observed_document *docs = NULL;
    struct msu_record_workspace *workspace = NULL;
    struct msu_observed_identity_workspace *identity_workspace = NULL;
    struct msu_apk_signers *apk_signers = NULL;
    struct msu_observed_pin *pin = NULL;
    struct msu_install_record *record = NULL;
    struct msu_record_bytes data[3];
    char userdir[80],backup[128],main[128],reserve[128];
    const char *user_paths[] = {main,backup,reserve};
    struct kstat after;
    struct file *check = NULL;
    u32 i, kept = 0;
    bool used_xml_records = false, used_user_xml = false;
    int error;
    *output = NULL;
    pin = kvzalloc(sizeof(*pin) + sizeof(pin->members[0]) * MSU_SU_INSTALL_MAX_MEMBERS,GFP_KERNEL);
    workspace = kvzalloc(sizeof(*workspace),GFP_KERNEL);
    record = kzalloc(sizeof(*record),GFP_KERNEL);
    identity_workspace = kvzalloc(sizeof(*identity_workspace),GFP_KERNEL);
    apk_signers = kzalloc(sizeof(*apk_signers),GFP_KERNEL);
    docs = kcalloc(3,sizeof(*docs),GFP_KERNEL);
    if (pin) kref_init(&pin->refs);
    if (!pin || !workspace || !record || !identity_workspace || !apk_signers || !docs) { error = -ENOMEM; goto out; }
    pin->full_uid = uid;
    error = msu_observed_document(list_paths,1,false,&docs[0]);
    if (error) goto out;
    if (msu_observed_document(global_paths,3,true,&docs[1]))
        msu_observed_drop_document(&docs[1]);
    snprintf(userdir,sizeof(userdir),"/data/system/users/%u",uid / 100000U);
    if (!msu_kernel_stat_protected_path(userdir,true,&check,&after)) {
        fput(check); check = NULL;
        snprintf(backup,sizeof(backup),"%s/package-restrictions-backup.xml",userdir);
        snprintf(main,sizeof(main),"%s/package-restrictions.xml",userdir);
        snprintf(reserve,sizeof(reserve),"%s/package-restrictions.xml.reservecopy",userdir);
        if (msu_observed_document(user_paths,3,true,&docs[2]))
            msu_observed_drop_document(&docs[2]);
    }
    error = msu_observed_members(&docs[0],uid,pin);
    if (error) goto out;
    for (i = 0; i < 3; ++i) { data[i].data = docs[i].bytes; data[i].length = docs[i].length; }
    for (i = 0; i < pin->count; ++i) {
        error = data[1].length ? msu_read_observed_install_records(data[0],data[1],data[2],uid,
            pin->members[i].name.package,workspace,record) : -1;
        if (!error) used_xml_records = true;
        if (error == -3) continue; /* Explicitly uninstalled for this user. */
        if (error && uid % 100000U >= 10000U && uid % 100000U <= 19999U) {
            int fallback_rc;
            if (data[2].length) used_user_xml = true;
            fallback_rc = msu_read_observed_list_and_user(data[0],data[2],uid,
                pin->members[i].name.package,workspace);
            if (fallback_rc == -3) continue;
            if (fallback_rc != -2 &&
                !msu_kernel_find_protected_data_app_code_path(pin->members[i].name.package,
                    record->apk_path)) {
                record->full_uid = uid;
                record->user_id = uid / 100000U;
                record->app_id = uid % 100000U;
                error = 0;
            }
        }
        if (error) { error = -EBADMSG; goto out; }
        if (kept != i) pin->members[kept].name = pin->members[i].name;
        memcpy(pin->members[kept].code_path,record->apk_path,sizeof(record->apk_path));
        error = msu_observed_open_apk(record->apk_path,pin->members[kept].apk_path,
            &pin->members[kept].apk,&pin->members[kept].stat);
        if (error) goto out;
        pin->members[kept].identity_error = data[1].length ? msu_read_observed_record_identity(data[1],data[2],
            uid % 100000U,pin->members[kept].name.package,identity_workspace,
            msu_observed_sha256,&pin->members[kept].identity) : -ENOENT;
        if (!pin->members[kept].identity_error) {
            used_xml_records = true;
        } else if (!msu_observed_extract_apk_identity(&pin->members[kept], data[2],
                       identity_workspace, apk_signers, &used_user_xml)) {
            pin->members[kept].identity_error = 0;
            pin->members[kept].apk_identity_fallback = true;
        }
        pin->names[kept] = pin->members[kept].name;
        ++kept;
    }
    pin->count = kept;
    for (i = 0; i < kept; ++i) {
        error = msu_observed_open_apk(pin->members[i].code_path,record->apk_path,&check,&after);
        if (error || strcmp(record->apk_path,pin->members[i].apk_path) ||
            msu_dynamic_file_inode(check) != msu_dynamic_file_inode(pin->members[i].apk) ||
            !msu_observed_stat_equal(&pin->members[i].stat,&after)) {
            if (!error) error = -EAGAIN;
            goto out;
        }
        fput(check); check = NULL;
    }
    /* Re-resolve each relied-on document to detect replacement/partial scans.
     * Unrelated package XML writes do not invalidate fallback /data/app pins. */
    for (i = 0; i < 3U; ++i) {
        if (i == 1U && !used_xml_records) continue;
        if (i == 2U && !used_xml_records && !used_user_xml) continue;
        if (!docs[i].file) continue;
        error = msu_kernel_stat_protected_path(docs[i].path,false,&check,&after);
        if (error || msu_dynamic_file_inode(check) != msu_dynamic_file_inode(docs[i].file) ||
            !msu_observed_stat_equal(&docs[i].stat,&after)) {
            if (!error) error = -EAGAIN;
            goto out;
        }
        fput(check); check = NULL;
    }
    get_random_bytes(pin->id,sizeof(pin->id));
    if (!memchr_inv(pin->id,0,sizeof(pin->id))) { error = -EIO; goto out; }
    *output = pin; pin = NULL; error = 0;
out:
    if (check) fput(check);
    if (pin) msu_observed_put(pin);
    if (docs) for (i = 0; i < 3; ++i) msu_observed_drop_document(&docs[i]);
    kfree(docs); kfree(apk_signers);
    kvfree(workspace); kvfree(identity_workspace); kfree(record);
    return error;
}
static bool msu_observed_same(const struct msu_observed_pin *a,const struct msu_observed_pin *b)
{
    u32 i;
    if (!a || !b || a->full_uid != b->full_uid || a->count != b->count) return false;
    for (i = 0; i < a->count; ++i)
        if (strcmp(a->members[i].name.package,b->members[i].name.package) ||
            strcmp(a->members[i].apk_path,b->members[i].apk_path) ||
            msu_dynamic_file_inode(a->members[i].apk) != msu_dynamic_file_inode(b->members[i].apk) ||
            !msu_observed_stat_equal(&a->members[i].stat,&b->members[i].stat) ||
            a->members[i].apk_identity_fallback != b->members[i].apk_identity_fallback ||
            a->members[i].identity_error != b->members[i].identity_error ||
            memcmp(&a->members[i].identity,&b->members[i].identity,sizeof(a->members[i].identity)) ||
            a->members[i].alt_signer_count != b->members[i].alt_signer_count ||
            memcmp(a->members[i].alt_signers,b->members[i].alt_signers,sizeof(a->members[i].alt_signers))) return false;
    return true;
}
static bool msu_observed_signers_match(const u8 (*signers)[32], u32 signer_count,
    const u8 (*expected)[32], u32 expected_count)
{
    u32 i, j;
    if (signer_count != expected_count) return false;
    for (i = 0; i < signer_count; ++i) {
        for (j = 0; j < expected_count; ++j)
            if (!memcmp(signers[i], expected[j], 32)) break;
        if (j == expected_count) return false;
    }
    return true;
}
int msu_su_observed_match_saved_member(const struct msu_su_verified_install *installation,
    const char *package,u64 first_install_ms,const u8 (*signers)[32],u32 signer_count)
{
    const struct msu_observed_pin *pin;
    const struct msu_observed_member *member = NULL;
    u32 i,j;
    if (!installation || !installation->pin || !package || !first_install_ms ||
        !signers || !signer_count || signer_count > MSU_OBSERVED_SIGNERS) return -EINVAL;
    pin = installation->pin;
    if (pin->full_uid != installation->full_uid ||
        memcmp(pin->id,installation->installation_id,sizeof(pin->id))) return -ESTALE;
    for (i = 0; i < pin->count; ++i)
        if (!strcmp(pin->members[i].name.package,package)) { member = &pin->members[i]; break; }
    if (!member) return -ENOENT;
    if (member->identity_error) return -EOPNOTSUPP;
    for (i = 0; i < signer_count; ++i)
        for (j = 0; j < i; ++j)
            if (!memcmp(signers[i],signers[j],32)) return -EINVAL;
    if ((!member->apk_identity_fallback || member->identity.first_install_ms != 0) &&
        first_install_ms != member->identity.first_install_ms) return -ENOENT;
    if (msu_observed_signers_match(signers, signer_count,
            member->identity.signers, member->identity.signer_count))
        return 0;
    if (member->apk_identity_fallback && member->alt_signer_count &&
        msu_observed_signers_match(signers, signer_count,
            member->alt_signers, member->alt_signer_count))
        return 0;
    return -ENOENT;
}
static int msu_observed_pin_current(const void *owner,u32 uid,struct msu_su_verified_install *output)
{
    struct msu_su_observed_provider *provider = (void *)owner;
    struct msu_observed_pin *pin = NULL;
    u32 i;
    int error = -ENOENT;
    memset(output,0,sizeof(*output));
    mutex_lock(&provider->operation);
    if (provider->closed) error = -ESHUTDOWN;
    else for (i = 0; i < provider->count; ++i) if (provider->uids[i].uid == uid) {
        pin = provider->uids[i].pin;
        error = provider->uids[i].error;
        if (!error && (!pin || !pin->count)) error = -ENOENT;
        if (!error) kref_get(&pin->refs);
        break;
    }
    mutex_unlock(&provider->operation);
    if (!error) {
        output->full_uid = uid; memcpy(output->installation_id,pin->id,sizeof(pin->id));
        output->pin = pin; output->members = pin->names; output->member_count = pin->count;
    }
    return error;
}
static void msu_observed_put_install(const void *owner,const void *pin)
{ (void)owner; msu_observed_put((void *)pin); }
static int msu_observed_read_grant(const void *owner,const struct msu_su_verified_install *install,
    struct msu_su_saved_grant *grant)
{
    struct msu_su_observed_provider *provider = (void *)owner;
    struct msu_su_saved_grant *copy;
    u32 i;
    int error;
    if (READ_ONCE(provider->closed)) return -ESHUTDOWN;
    error = provider->authority.read_grant(provider->authority.owner,install,grant);
    if (error == -ENOENT) {
        memset(grant,0,sizeof(*grant)); grant->full_uid = install->full_uid;
        memcpy(grant->installation_id,install->installation_id,sizeof(grant->installation_id));
    } else if (error) return error;
    copy = kmemdup(grant,sizeof(*copy),GFP_KERNEL);
    if (!copy) return -ENOMEM;
    mutex_lock(&provider->operation);
    for (i = 0; i < provider->count; ++i) if (provider->uids[i].uid == install->full_uid) {
        kfree(provider->uids[i].grant); provider->uids[i].grant = copy; copy = NULL; break;
    }
    mutex_unlock(&provider->operation); kfree(copy);
    return error;
}
static int msu_observed_validate_producer(const void *owner)
{ return READ_ONCE(((struct msu_su_observed_provider *)owner)->closed) ? -ESHUTDOWN : 0; }
static int msu_observed_check_closed(const void *owner)
{
    struct msu_su_observed_provider *provider = (void *)owner;
    return READ_ONCE(provider->closed) ? -ESHUTDOWN :
        READ_ONCE(provider->started) ? -EBUSY : 0;
}
void msu_su_observed_close(struct msu_su_observed_provider *provider)
{ if (provider) WRITE_ONCE(provider->closed,true); }
static int msu_observed_quiesce(const void *owner)
{
    struct msu_su_observed_provider *provider = (void *)owner;
    struct msu_observed_mark *mark,*next;
    msu_su_observed_close(provider);
    if (!mutex_trylock(&provider->scan)) return -EINPROGRESS;
    if (!mutex_trylock(&provider->operation)) { mutex_unlock(&provider->scan); return -EINPROGRESS; }
    if (!provider->marks_detached) {
        for (mark = provider->marks; mark; mark = mark->next)
            fsnotify_destroy_mark(&mark->mark,provider->group);
        /* destroy_group waits for in-flight event dispatch before cancellation;
         * keep one group reference for the held mark list's final cleanup. */
        fsnotify_get_group(provider->group);
        fsnotify_destroy_group(provider->group);
        for (mark = provider->marks; mark; mark = next) {
            next = mark->next;
            fsnotify_put_mark(&mark->mark);
        }
        provider->marks = NULL;
        fsnotify_wait_marks_destroyed();
        provider->marks_detached = true;
    }
    cancel_work(&provider->work);
    mutex_unlock(&provider->scan);
    mutex_unlock(&provider->operation);
    return work_busy(&provider->work) ? -EINPROGRESS : 0;
}
static void msu_observed_put_owner(const void *owner)
{
    struct msu_su_observed_provider *provider = (void *)owner;
    struct msu_observed_mark *mark,*next;
    u32 i;
    /* Registry calls only after quiesce and after all installation pins drop. */
    for (mark = provider->marks; mark; mark = next) {
        next = mark->next;
        fsnotify_put_mark(&mark->mark);
    }
    fsnotify_put_group(provider->group);
    for (i = 0; i < provider->count; ++i) {
        msu_observed_put(provider->uids[i].pin); kfree(provider->uids[i].grant);
    }
    provider->authority.put_owner(provider->authority.owner);
    kvfree(provider);
}
int msu_observed_inode_event(struct fsnotify_mark *mark,u32 mask,struct inode *inode,
    struct inode *dir,const struct qstr *name,u32 cookie)
{
    struct msu_observed_mark *watch = container_of(mark,struct msu_observed_mark,mark);
    (void)inode; (void)dir; (void)cookie;
    if (READ_ONCE(watch->provider->closed)) return 0;
    if (name && !(mask & (FS_DELETE_SELF | FS_MOVE_SELF | FS_UNMOUNT)) &&
        !msu_observed_source_event(watch,name)) return 0;
    if (mask & (FS_DELETE_SELF | FS_MOVE_SELF | FS_UNMOUNT)) WRITE_ONCE(watch->active,false);
    if (watch->kind >= 2 && (!name || !watch->child[0] ||
        (MSU_DYN_FIELD(name, qstr, len) == strlen(watch->child) && !memcmp(MSU_DYN_FIELD(name, qstr, name),watch->child,MSU_DYN_FIELD(name, qstr, len)))))
        atomic_set(&watch->provider->authority_dirty,1);
    msu_observed_queue_retry(watch->provider, false);
    return 0;
}
void msu_observed_freeing_mark(struct fsnotify_mark *mark,struct fsnotify_group *group)
{
    struct msu_observed_mark *watch = container_of(mark,struct msu_observed_mark,mark);
    (void)group; WRITE_ONCE(watch->active,false);
    if (!READ_ONCE(watch->provider->closed)) msu_observed_queue_retry(watch->provider, false);
}
void msu_observed_free_mark(struct fsnotify_mark *mark)
{
    struct msu_observed_mark *watch = container_of(mark,struct msu_observed_mark,mark);
    fput(watch->directory); kfree(watch);
}
static const struct fsnotify_ops msu_observed_ops = {
    .handle_inode_event = msu_observed_inode_event,
    .free_mark = msu_observed_free_mark,
    .freeing_mark = msu_observed_freeing_mark,
};
static int msu_observed_watch_path(struct msu_su_observed_provider *provider,
    const char *path,const char *child,u32 kind,u32 user)
{
    struct msu_observed_mark *watch;
    struct kstat stat;
    int error;
    if (strlen(path) >= sizeof(watch->path) || strlen(child) >= sizeof(watch->child)) return -ENAMETOOLONG;
    for (watch = provider->marks; watch; watch = watch->next)
        if (!strcmp(watch->path,path) && READ_ONCE(watch->active)) return 0;
    watch = kzalloc(sizeof(*watch),GFP_KERNEL);
    if (!watch) return -ENOMEM;
    error = msu_kernel_stat_protected_path(path,true,&watch->directory,&stat);
    if (error) { kfree(watch); return error; }
    fsnotify_init_mark(&watch->mark,provider->group);
    watch->provider = provider; watch->user = user; watch->kind = kind; watch->active = true;
    memcpy(watch->path,path,strlen(path)+1); memcpy(watch->child,child,strlen(child)+1);
    watch->mark.mask = FS_CREATE | FS_DELETE | FS_MOVE | FS_CLOSE_WRITE |
        FS_ATTRIB | FS_DELETE_SELF | FS_MOVE_SELF | FS_UNMOUNT | FS_EVENT_ON_CHILD;
    error = fsnotify_add_inode_mark(&watch->mark,msu_dynamic_file_inode(watch->directory),0);
    if (error) { fsnotify_put_mark(&watch->mark); return error; }
    watch->next = provider->marks; provider->marks = watch;
    return 0;
}
static int msu_observed_watch(struct msu_su_observed_provider *provider,u32 user,u32 kind)
{
    char path[80];
    if (kind == 2) return msu_observed_watch_path(provider,provider->authority.directory,
        provider->authority.filename,kind,user);
    if (kind == 1) return msu_observed_watch_path(provider,"/data/system","",kind,user);
    snprintf(path,sizeof(path),"/data/system/users/%u",user);
    return msu_observed_watch_path(provider,path,"",kind,user);
}
struct msu_observed_directory_list {
    struct dir_context context;
    u32 count,ids[MSU_SU_REGISTRY_MAX_UIDS];
    int error;
};
MSU_OBSERVED_ACTOR msu_observed_authority_directory(struct dir_context *context,
    const char *name,int length,loff_t offset,u64 inode,unsigned int type);
MSU_OBSERVED_ACTOR msu_observed_authority_directory(struct dir_context *context,
    const char *name,int length,loff_t offset,u64 inode,unsigned int type)
{
    struct msu_observed_directory_list *list = container_of(context,struct msu_observed_directory_list,context);
    u32 i,id = 0,digit;
    (void)offset; (void)inode; (void)type;
    if (!length || length > 10) return MSU_OBSERVED_MORE;
    for (i = 0; i < length; ++i) {
        digit = name[i] - '0';
        if (digit > 9 || id > (0x7fffffffU-digit)/10) return MSU_OBSERVED_MORE;
        id = id*10+digit;
    }
    if (list->count == MSU_SU_REGISTRY_MAX_UIDS) { list->error = -EOVERFLOW; return MSU_OBSERVED_STOP; }
    list->ids[list->count++] = id;
    return MSU_OBSERVED_MORE;
}
static int msu_observed_watch_authorities(struct msu_su_observed_provider *provider)
{
    static const char *const paths[] = {"/data","/data/adb","/data/adb/maplesu",
        "/data/adb/maplesu/authorization"};
    static const char *const children[] = {"adb","maplesu","authorization",""};
    struct msu_observed_directory_list *list;
    char path[128];
    u32 i;
    int error = 0;
    for (i = 0; i < ARRAY_SIZE(paths); ++i) {
        error = msu_observed_watch_path(provider,paths[i],children[i],3,0);
        if (error == -ENOENT) return 0;
        if (error) return error;
    }
    list = kvzalloc(sizeof(*list),GFP_KERNEL);
    if (!list) return -ENOMEM;
    list->context.actor = msu_observed_authority_directory;
    error = msu_kernel_iterate_protected_directory(paths[3],&list->context);
    if (!error) error = list->error;
    for (i = 0; !error && i < list->count; ++i) {
        snprintf(path,sizeof(path),"%s/%u",paths[3],list->ids[i]);
        error = msu_observed_watch_path(provider,path,"",3,0);
        if (error == -ENOENT) error = 0;
    }
    kvfree(list); return error;
}
static int msu_observed_validate(int (*validate)(void *),void *context)
{
    int error = validate ? validate(context) : 0;
    return error > 0 ? -EIO : error;
}
/* scan serializes the candidate and its exact responses across requests. A
 * pending commit keeps its known staged ref; a serialized explicit or worker
 * pass cancels that ref before publishing the current authority. Never infer
 * consumption from a return code or replay an unknown commit. */
static int msu_observed_cancel(struct msu_su_observed_provider *provider,
    struct msu_su_observed_publication_receipt *receipt)
{
    int error;
    receipt->cancel_attempted = true;
    error = msu_su_registry_cancel_kernel(provider->registry,provider->candidate,&receipt->cancel);
    receipt->cancel.status = error;
    if (receipt->cancel.metadata_length & MAPLESU_EFFECT_REFERENCE_DROPPED)
        provider->candidate = 0;
    else if (!(receipt->cancel.metadata_length & MAPLESU_EFFECT_PENDING)) {
        provider->uncertain = true;
        if (!error) error = -EUCLEAN;
    } else if (!error) error = -EINPROGRESS;
    receipt->cleanup_error = error;
    receipt->candidate_after = provider->candidate;
    receipt->uncertain = provider->uncertain;
    return error;
}
static int msu_observed_publish(struct msu_su_observed_provider *provider,
    int (*validate)(void *),void *context,
    struct msu_su_observed_publication_receipt *detail)
{
    struct msu_su_observed_publication_receipt receipt = {0};
    int error;
    provider->unpublished = true;
    receipt.candidate_before = provider->candidate;
    if (provider->uncertain || provider->candidate) {
        if (detail) *detail = provider->publication;
        return provider->uncertain ? -EUCLEAN : -EINPROGRESS;
    }
    error = msu_observed_validate(validate,context);
    if (error) goto out;
    receipt.prepare_attempted = true;
    error = msu_su_registry_prepare_kernel(provider->registry,&receipt.prepare);
    receipt.prepare.status = error;
    if (receipt.prepare.metadata_length & MAPLESU_EFFECT_ALLOCATED) {
        provider->candidate = receipt.prepare.result;
        if (!provider->candidate) {
            provider->uncertain = true;
            if (!error) error = -EUCLEAN;
        }
    } else if (!error) { provider->uncertain = true; error = -EUCLEAN; }
    if (error) goto cleanup;
    error = msu_observed_validate(validate,context);
    if (error) goto cleanup;
    receipt.commit_attempted = true;
    error = msu_su_registry_commit_kernel(provider->registry,provider->candidate,&receipt.commit);
    receipt.commit.status = error;
    if (receipt.commit.metadata_length & MAPLESU_EFFECT_COMMITTED)
        provider->unpublished = false;
    if (receipt.commit.metadata_length & (MAPLESU_EFFECT_COMMITTED | MAPLESU_EFFECT_REFERENCE_DROPPED))
        provider->candidate = 0;
    else if (!error) { provider->uncertain = true; error = -EUCLEAN; }
    if (!error) error = msu_observed_validate(validate,context);
cleanup:
    if (error && provider->candidate && !provider->uncertain &&
        !(receipt.prepare.metadata_length & MAPLESU_EFFECT_PENDING) &&
        !(receipt.commit.metadata_length & MAPLESU_EFFECT_PENDING))
        msu_observed_cancel(provider,&receipt);
out:
    receipt.status = error;
    receipt.candidate_after = provider->candidate;
    receipt.uncertain = provider->uncertain;
    provider->publication = receipt;
    if (detail) *detail = receipt;
    if (!READ_ONCE(provider->closed) && provider->candidate && !provider->uncertain &&
        (error == -EINPROGRESS || error == -EAGAIN))
        msu_observed_queue_retry(provider, true);
    return error;
}
static int msu_observed_publish_pending(struct msu_su_observed_provider *provider,
    int (*validate)(void *),void *context,struct msu_su_observed_sync_receipt *detail)
{
    if (!provider->unpublished) return 0;
    if (detail) detail->unchanged = false;
    return msu_observed_publish(provider,validate,context,detail ? &detail->publication : NULL);
}
/* operation serializes observation/cache only; never hold it while entering
 * registry/gateway because their source callbacks acquire this same mutex. */
static int msu_observed_scan_one(struct msu_su_observed_provider *provider,u32 uid,bool force,
    int (*validate)(void *),void *context,struct msu_su_observed_sync_receipt *detail)
{
    struct msu_observed_pin *fresh = NULL,*old = NULL;
    struct msu_su_revoke_receipt receipt = {0};
    maplesu_uid_record_v3 *record;
    u32 i;
    const char *stage = "source-watch",*read_stage = "source-watch";
    int error,read_error,publication_error;
    bool absent;
    /* A retained publication must not block an installation revocation. */
    publication_error = provider->uncertain ? -EUCLEAN :
        provider->candidate ? -EINPROGRESS : 0;
    mutex_lock(&provider->operation);
    read_error = provider->closed ? -ESHUTDOWN :
        msu_observed_watch(provider,uid / 100000U,0);
    mutex_unlock(&provider->operation);
    if (!read_error) { read_stage = "source-capture"; read_error = msu_observed_capture(uid,&fresh); }
    error = msu_observed_validate(validate,context);
    if (error) { msu_observed_put(fresh); return msu_observed_uid_error("source-after-capture",uid,error); }
    mutex_lock(&provider->operation);
    stage = "source-closed";
    if (provider->closed) { error = -ESHUTDOWN; goto unlock; }
    stage = "source-untracked";
    for (i = 0; i < provider->count; ++i) if (provider->uids[i].uid == uid) break;
    if (i == provider->count) { error = -ENOENT; goto unlock; }
    if (!read_error && !fresh->count && !provider->uids[i].error &&
        !provider->uids[i].dirty && msu_observed_same(provider->uids[i].pin,fresh)) {
        if (detail) detail->unchanged = true;
        stage = "source-retained-publication";
        error = publication_error; goto unchanged;
    }
    if (!read_error && fresh->count && !provider->uids[i].error && msu_observed_same(provider->uids[i].pin,fresh)) {
        struct msu_su_saved_grant *previous;
        struct msu_su_saved_grant *observed_grant;
        struct msu_su_verified_install install = {0};
        if (!force && !provider->uids[i].dirty) {
            if (detail) detail->unchanged = true;
            stage = "source-retained-publication";
            error = publication_error; goto unchanged;
        }
        stage = "authority-grant-allocation";
        observed_grant = kzalloc(sizeof(*observed_grant),GFP_KERNEL);
        if (!observed_grant) { error = -ENOMEM; goto unlock; }
        previous = provider->uids[i].grant ? kmemdup(provider->uids[i].grant,
            sizeof(*previous),GFP_KERNEL) : NULL;
        if (provider->uids[i].grant && !previous) { kfree(observed_grant); error = -ENOMEM; goto unlock; }
        install.full_uid = uid; install.pin = provider->uids[i].pin;
        memcpy(install.installation_id,provider->uids[i].pin->id,sizeof(install.installation_id));
        install.members = provider->uids[i].pin->names; install.member_count = provider->uids[i].pin->count;
        mutex_unlock(&provider->operation);
        error = provider->authority.read_grant(provider->authority.owner,&install,observed_grant);
        if (error == -ENOENT) {
            memset(observed_grant,0,sizeof(*observed_grant)); observed_grant->full_uid = uid;
            memcpy(observed_grant->installation_id,install.installation_id,sizeof(observed_grant->installation_id)); error = 0;
        }
        mutex_lock(&provider->operation);
        stage = "source-grant-closed";
        if (provider->closed) {
            kfree(previous); kfree(observed_grant); error = -ESHUTDOWN; goto unlock;
        }
        if (!error && !provider->uids[i].dirty && previous && !memcmp(previous,observed_grant,sizeof(*observed_grant))) {
            if (detail) detail->unchanged = true;
            stage = "source-retained-publication";
            kfree(previous); kfree(observed_grant); error = publication_error; goto unchanged;
        }
        kfree(previous); kfree(observed_grant);
        if (error) { read_error = error; read_stage = "authority-grant"; }
        /* Keep the same installation object for a policy-only change. */
        msu_observed_put(fresh); fresh = provider->uids[i].pin; kref_get(&fresh->refs);
    }
    mutex_unlock(&provider->operation);
    error = msu_observed_validate(validate,context);
    if (error) { msu_observed_put(fresh); return msu_observed_uid_error("source-before-revoke",uid,error); }
    error = msu_su_registry_revoke(provider->registry,uid,&receipt);
    if (detail) {
        detail->revoke_attempted = true; detail->revoke_status = error;
        detail->revoke = receipt;
    }
    if (error || read_error)
        pr_warn("MapleSU native UID stage=source-revoke-detail pid=%d uid=%u error=%d inflight=%u source_error=%d\n",
            (int)MSU_DYN_FIELD(current,task_struct,pid),uid,error,receipt.inflight,read_error);
    if (!error || receipt.inflight) provider->unpublished = true;
    if (error) {
        mutex_lock(&provider->operation); provider->uids[i].dirty = true;
        mutex_unlock(&provider->operation);
        if (error == -EINPROGRESS && receipt.inflight &&
            !READ_ONCE(provider->closed) && !provider->uncertain)
            msu_observed_queue_retry(provider, true);
        msu_observed_put(fresh); return msu_observed_uid_error("source-revoke",uid,error);
    }
    mutex_lock(&provider->operation);
    stage = "source-revoked-closed";
    if (provider->closed) { error = -ESHUTDOWN; goto unlock; }
    old = provider->uids[i].pin;
    absent = !read_error && fresh && !fresh->count;
    provider->uids[i].pin = fresh; fresh = NULL;
    provider->uids[i].error = read_error;
    if (read_error) provider->uids[i].dirty = true;
    if (absent) { kfree(provider->uids[i].grant); provider->uids[i].grant = NULL; }
    mutex_unlock(&provider->operation);
    msu_observed_put(old);
    if (read_error) return msu_observed_uid_error(read_stage,uid,read_error);
    stage = "source-retained-publication";
    if (publication_error) { error = publication_error; goto dirty; }
    stage = "source-before-refresh";
    error = msu_observed_validate(validate,context);
    if (error) goto dirty;
    /* Only a complete stable capture with no members proves this UID absent.
     * Release its pinned APK files and clear its row before publishing. */
    if (!absent) {
        stage = "source-refresh-allocation";
        record = kzalloc(sizeof(*record),GFP_KERNEL);
        if (!record) { error = -ENOMEM; goto dirty; }
        stage = "source-refresh";
        error = msu_su_registry_refresh(provider->registry,uid,record);
        if (detail) {
            detail->refresh_attempted = true; detail->refresh_status = error;
            detail->refreshed = *record;
        }
        kfree(record);
    } else {
        stage = "source-clear-absent";
        error = msu_su_registry_clear_absent(provider->registry,uid);
    }
    if (error) goto dirty;
    mutex_lock(&provider->operation); provider->uids[i].dirty = false;
    mutex_unlock(&provider->operation);
    /* Refresh is complete even if publication must wait. Retrying that
     * publication must not revoke and regenerate this unchanged UID again. */
    error = msu_observed_publish_pending(provider,validate,context,detail);
    return msu_observed_uid_error("source-publication",uid,error);
dirty:
    if (error) {
        mutex_lock(&provider->operation); provider->uids[i].dirty = true;
        mutex_unlock(&provider->operation);
    }
    return msu_observed_uid_error(stage,uid,error);
unchanged:
    mutex_unlock(&provider->operation); msu_observed_put(fresh);
    if (!error) { stage = "source-publication"; error = msu_observed_publish_pending(provider,validate,context,detail); }
    return msu_observed_uid_error(stage,uid,error);
unlock:
    mutex_unlock(&provider->operation); msu_observed_put(fresh); return msu_observed_uid_error(stage,uid,error);
}
static int msu_observed_scan(struct msu_su_observed_provider *provider,u32 uid,bool force,
    int (*validate)(void *),void *context,struct msu_su_observed_sync_receipt *detail)
{
    u32 i;
    int previous = 0,error = msu_observed_scan_one(provider,uid,force,validate,context,detail);
    mutex_lock(&provider->operation);
    for (i = 0; i < provider->count; ++i) if (provider->uids[i].uid == uid) {
        previous = provider->uids[i].last_error;
        provider->uids[i].last_error = error;
        break;
    }
    mutex_unlock(&provider->operation);
    if (error && error != previous)
        msu_observed_uid_error("source-scan",uid,error);
    return error;
}
static int msu_observed_track(struct msu_su_observed_provider *provider,u32 uid)
{
    u32 i;
    int error = 0;
    if (uid > 0x7fffffffU || (uid != 1000U && uid < 2000U)) return -EINVAL;
    mutex_lock(&provider->operation);
    if (provider->closed) { error = -ESHUTDOWN; goto out; }
    for (i = 0; i < provider->count; ++i) if (provider->uids[i].uid == uid) break;
    if (i == provider->count) {
        if (i == MSU_SU_REGISTRY_MAX_UIDS) { error = -ENOSPC; goto out; }
        provider->uids[i].uid = uid; provider->uids[i].error = -EAGAIN; ++provider->count;
    }
    error = msu_observed_watch(provider,uid / 100000U,0);
out:
    mutex_unlock(&provider->operation); return error;
}
static int msu_observed_reload(struct msu_su_observed_provider *provider)
{
    u32 *uids,count = 0,i,failed_uid = 0;
    const char *stage = "authority-list";
    int error;
    uids = kvcalloc(MSU_SU_REGISTRY_MAX_UIDS,sizeof(*uids),GFP_KERNEL);
    if (!uids) return msu_observed_uid_error("authority-allocation",0,-ENOMEM);
    error = provider->authority.list_uids(provider->authority.owner,uids,MSU_SU_REGISTRY_MAX_UIDS,&count);
    if (error == -ENOENT) { count = 0; error = 0; }
    if (!error && count > MSU_SU_REGISTRY_MAX_UIDS) { error = -EOVERFLOW; stage = "authority-count"; }
    for (i = 0; !error && i < count; ++i) {
        stage = "authority-track"; failed_uid = uids[i]; error = msu_observed_track(provider,uids[i]);
    }
    kvfree(uids); return msu_observed_uid_error(stage,failed_uid,error);
}
static void msu_observed_scan_work(struct work_struct *work)
{
    struct msu_su_observed_provider *provider = container_of(work,struct msu_su_observed_provider,work);
    u32 i,count;
    bool force,retry = false;
    int error = 0;
    if (READ_ONCE(provider->closed)) return;
    if (atomic_xchg(&provider->retry_backoff, 0)) {
        for (i = 0; i < 5 && !READ_ONCE(provider->closed); ++i) msleep(20);
        if (READ_ONCE(provider->closed)) return;
    }
    if (!mutex_trylock(&provider->scan)) { msu_observed_queue_retry(provider, true); return; }
    force = atomic_xchg(&provider->authority_dirty,0) != 0;
    mutex_lock(&provider->operation);
    if (!provider->closed) {
        error = msu_observed_watch(provider,0,1);
        if (!error) error = msu_observed_watch(provider,0,2);
        if (!error) error = msu_observed_watch_authorities(provider);
    }
    mutex_unlock(&provider->operation);
    if (force) { int reload = msu_observed_reload(provider); if (reload && !error) error = reload; }
    mutex_lock(&provider->operation); count = provider->count; mutex_unlock(&provider->operation);
    for (i = 0; i < count && !READ_ONCE(provider->closed); ++i) {
        int next;
        mutex_lock(&provider->operation);
        next = msu_observed_watch(provider,provider->uids[i].uid / 100000U,0);
        mutex_unlock(&provider->operation);
        if (next && !error) error = next;
        { int scan = msu_observed_scan(provider,provider->uids[i].uid,force,NULL,NULL,NULL);
          if (scan && (!error || error == -EINPROGRESS || error == -EAGAIN)) error = scan;
          if (scan == -EINPROGRESS || scan == -EAGAIN) retry = true; }
        if (next == -EINPROGRESS || next == -EAGAIN) retry = true;
    }
    if (!error) error = msu_observed_publish_pending(provider,NULL,NULL,NULL);
    /* Finish all revocations before retiring the known staged snapshot. The
     * next pass reads current authority and prepares a new snapshot; it never
     * replays the old commit after a credential lease has drained. */
    if (!READ_ONCE(provider->closed) && provider->candidate && !provider->uncertain) {
        int cleanup = msu_observed_cancel(provider,&provider->publication);
        if (cleanup) {
            if (!error || error == -EINPROGRESS || error == -EAGAIN) error = cleanup;
            retry = cleanup == -EINPROGRESS || cleanup == -EAGAIN;
        } else retry = true;
    }
    WRITE_ONCE(provider->last_error,error);
    mutex_unlock(&provider->scan);
    if (!READ_ONCE(provider->closed) && !provider->uncertain &&
        (retry || error == -EINPROGRESS || error == -EAGAIN))
        msu_observed_queue_retry(provider, true);
}
int msu_su_observed_refresh(struct msu_su_observed_provider *provider,u32 uid)
{
    int error;
    if (!provider) return -EINVAL;
    if (!mutex_trylock(&provider->scan)) return -EINPROGRESS;
    error = msu_observed_track(provider,uid);
    if (!error) error = msu_observed_scan(provider,uid,true,NULL,NULL,NULL);
    mutex_unlock(&provider->scan); return error;
}
static u32 msu_observed_publication_effects(const struct msu_su_observed_publication_receipt *receipt)
{
    u32 effects = receipt->prepare.metadata_length | receipt->commit.metadata_length |
        receipt->cancel.metadata_length;
    /* The raw previous responses retain their historical PENDING. A completed
     * explicit cancel ends that staged lifetime; it is not still pending now. */
    if (!receipt->candidate_after && !receipt->uncertain &&
        (receipt->cancel.metadata_length & MAPLESU_EFFECT_REFERENCE_DROPPED))
        effects &= ~MAPLESU_EFFECT_PENDING;
    if (receipt->candidate_after || receipt->uncertain) effects |= MAPLESU_EFFECT_PENDING;
    if (receipt->uncertain) effects |= MAPLESU_EFFECT_QUARANTINED;
    return effects;
}
/* Called under scan, never under operation. Reload the complete protected
 * authority first, so newly saved fullUIDs are included. Retained tombstones
 * are also scanned to close removed grants. An individual failure does not
 * skip later revocations; an unknown publication still prevents all replay. */
static int msu_observed_sync_all(struct msu_su_observed_provider *provider,
    int (*validate)(void *),void *context,struct msu_su_observed_sync_receipt *receipt)
{
    struct msu_su_observed_sync_receipt *item;
    u32 i;
    int error,first_error = 0;
    item = kzalloc(sizeof(*item),GFP_KERNEL);
    if (!item) return -ENOMEM;
    error = msu_observed_reload(provider);
    if (error) goto out;
    receipt->unchanged = true;
    for (i = 0; i < provider->count; ++i) {
        error = msu_observed_validate(validate,context);
        if (error) { if (!first_error) first_error = error; break; }
        memset(item,0,sizeof(*item));
        item->full_uid = provider->uids[i].uid;
        error = msu_observed_scan(provider,item->full_uid,true,validate,context,item);
        ++receipt->scanned_uids;
        receipt->unchanged &= item->unchanged;
        receipt->effects |= msu_observed_publication_effects(&item->publication);
        if (item->revoke.inflight || error == -EINPROGRESS)
            receipt->effects |= MAPLESU_EFFECT_PENDING;
        if (item->publication.commit.metadata_length & MAPLESU_EFFECT_COMMITTED)
            receipt->committed_revision = item->publication.commit.result;
        if (!first_error) {
            receipt->revoke_attempted = item->revoke_attempted;
            receipt->revoke_status = item->revoke_status;
            receipt->revoke = item->revoke;
            receipt->refresh_attempted = item->refresh_attempted;
            receipt->refresh_status = item->refresh_status;
            receipt->refreshed = item->refreshed;
            if (item->publication.prepare_attempted || item->publication.commit_attempted)
                receipt->publication = item->publication;
            if (error) { first_error = error; receipt->failed_uid = item->full_uid; }
        }
    }
    if (!first_error) first_error = msu_observed_publish_pending(provider,validate,context,receipt);
    error = first_error;
out:
    kfree(item);
    return error;
}
int msu_su_observed_sync(struct msu_su_observed_provider *provider,u32 uid,
    int (*validate)(void *),void *context,struct msu_su_observed_sync_receipt *receipt)
{
    int error,post_error;
    bool canceled = false;
    const char *stage = "observed-sync-arguments";
    if (!receipt) return -EINVAL;
    memset(receipt,0,sizeof(*receipt)); receipt->full_uid = uid;
    if (!provider || !validate || uid > 0x7fffffffU || (uid && uid != 1000U && uid < 2000U)) {
        error = -EINVAL; goto out;
    }
    stage = "observed-sync-validation";
    error = msu_observed_validate(validate,context);
    if (error) goto out;
    stage = "observed-sync-scan-lock";
    if (!mutex_trylock(&provider->scan)) { error = -EINPROGRESS; goto out; }
    mutex_lock(&provider->operation);
    stage = "observed-sync-state";
    error = provider->closed ? -ESHUTDOWN : provider->started ? 0 : -EAGAIN;
    mutex_unlock(&provider->operation);
    if (error) goto unlock;
    if (provider->uncertain) {
        stage = "observed-sync-uncertain";
        receipt->previous = provider->publication;
        receipt->previous.uncertain = true;
        error = -EUCLEAN; goto unlock;
    }
    if (provider->candidate) {
        receipt->previous = provider->publication;
        stage = "observed-sync-cancel-validation";
        error = msu_observed_validate(validate,context);
        if (error) goto unlock;
        canceled = true;
        stage = "observed-sync-cancel";
        error = msu_observed_cancel(provider,&receipt->previous);
        provider->publication = receipt->previous;
        if (error) goto unlock;
    }
    stage = "observed-sync-rescan-validation";
    error = msu_observed_validate(validate,context);
    if (error) goto unlock;
    if (!uid) {
        stage = "observed-sync-all";
        error = msu_observed_sync_all(provider,validate,context,receipt);
    } else {
        stage = "observed-sync-track";
        error = msu_observed_track(provider,uid);
        if (!error) {
            receipt->scanned_uids = 1;
            stage = "observed-sync-scan";
            error = msu_observed_scan(provider,uid,true,validate,context,receipt);
        }
    }
    post_error = msu_observed_validate(validate,context);
    if (!error) { error = post_error; stage = "observed-sync-post"; }
unlock:
    if (provider->unpublished && !error) { error = -EINPROGRESS; stage = "observed-sync-publication-pending"; }
    if (provider->candidate || provider->uncertain || provider->unpublished)
        receipt->effects |= MAPLESU_EFFECT_PENDING;
    if (provider->uncertain) receipt->effects |= MAPLESU_EFFECT_QUARANTINED;
    WRITE_ONCE(provider->last_error,error);
    mutex_unlock(&provider->scan);
out:
    /* previous.prepare/commit are exact historical responses, not mutations
     * performed by this request. Only its explicit cancellation is new. */
    receipt->effects |= (canceled ? receipt->previous.cancel.metadata_length : 0) |
        msu_observed_publication_effects(&receipt->publication);
    if (receipt->publication.commit.metadata_length & MAPLESU_EFFECT_COMMITTED)
        receipt->committed_revision = receipt->committed_revision ? receipt->committed_revision :
            receipt->publication.commit.result;
    if (receipt->previous.candidate_after || receipt->previous.uncertain)
        receipt->effects |= MAPLESU_EFFECT_PENDING;
    if (receipt->previous.uncertain) receipt->effects |= MAPLESU_EFFECT_QUARANTINED;
    if (error == -EINPROGRESS || receipt->revoke.inflight)
        receipt->effects |= MAPLESU_EFFECT_PENDING;
    receipt->status = error;
    return msu_observed_uid_error(stage,uid,error);
}
int msu_su_observed_start(struct msu_su_observed_provider *provider,const u32 *uids,u32 count)
{
    u32 i,failed_uid = 0;
    int error,first_error = 0;
    bool retry = false;
    const char *stage = "start-state";
    if (!provider || (!uids && count) || count > MSU_SU_REGISTRY_MAX_UIDS) return -EINVAL;
    if (!mutex_trylock(&provider->scan)) return msu_observed_uid_error("start-scan-lock",0,-EINPROGRESS);
    mutex_lock(&provider->operation);
    if (provider->closed) { error = -ESHUTDOWN; goto out; }
    stage = "start-watch-packages";
    error = msu_observed_watch(provider,0,1);
    if (!error) { stage = "start-watch-data"; error = msu_observed_watch(provider,0,2); }
    if (!error) { stage = "start-watch-authority"; error = msu_observed_watch_authorities(provider); }
    if (error) goto out;
    provider->started = true;
    mutex_unlock(&provider->operation);
    stage = "start-publication-uncertain";
    if (provider->uncertain) { error = -EUCLEAN; goto unlock; }
    if (provider->candidate) {
        stage = "start-cancel-previous";
        error = msu_observed_cancel(provider,&provider->publication);
        if (error) goto unlock;
    }
    /* The factory just read these UIDs from the sole durable authority. Track
     * all of them; an individual capture/Profile error keeps only that UID denied. */
    for (i = 0; i < count; ++i) {
        error = msu_observed_track(provider,uids[i]);
        if (error) {
            msu_observed_uid_error("start-track",uids[i],error);
            if (!first_error) { first_error = error; failed_uid = uids[i]; }
        }
    }
    for (i = 0; i < provider->count && !READ_ONCE(provider->closed); ++i) {
        error = msu_observed_scan(provider,provider->uids[i].uid,true,NULL,NULL,NULL);
        if (error && !first_error) { first_error = error; failed_uid = provider->uids[i].uid; }
        if (error == -EAGAIN || error == -EINPROGRESS) retry = true;
        stage = "start-scan-uncertain";
        if (provider->uncertain) { error = -EUCLEAN; goto unlock; }
    }
    stage = "start-closed";
    if (READ_ONCE(provider->closed)) { error = -ESHUTDOWN; goto unlock; }
    /* A known pending candidate is cancelled, never replayed. Publish the real
     * final registry, including revocations for failed/absent UIDs, before ready. */
    if (provider->candidate) {
        stage = "start-cancel-staged";
        error = msu_observed_cancel(provider,&provider->publication);
        if (error) goto unlock;
    }
    stage = "start-publication";
    error = msu_observed_publish(provider,NULL,NULL,NULL);
unlock:
    WRITE_ONCE(provider->last_error,error ? error : first_error);
    if (first_error)
        pr_warn("MapleSU native UID stage=start-uid-errors pid=%d uid=%u error=%d final_error=%d requested=%u tracked=%u\n",
            (int)MSU_DYN_FIELD(current,task_struct,pid),failed_uid,first_error,error,count,provider->count);
    msu_observed_uid_error(stage,0,error);
    if (!READ_ONCE(provider->closed) && !provider->uncertain && retry)
        msu_observed_queue_retry(provider, true);
    mutex_unlock(&provider->scan); return error;
out:
    mutex_unlock(&provider->operation);
    WRITE_ONCE(provider->last_error,error);
    msu_observed_uid_error(stage,0,error);
    mutex_unlock(&provider->scan); return error;
}
int msu_su_observed_create(const maplesu_host_instance *host,u64 controller,
    const struct msu_su_observed_authority *authority,
    struct msu_su_observed_provider **output,struct msu_su_registry **registry)
{
    struct msu_su_observed_provider *provider;
    struct msu_su_registry_source source = {0};
    int error;
    if (!output || !registry || !authority || !authority->owner ||
        !authority->read_grant || !authority->put_owner || !authority->list_uids ||
        !memchr(authority->directory,0,sizeof(authority->directory)) ||
        !memchr(authority->filename,0,sizeof(authority->filename)) ||
        strncmp(authority->directory,"/data/",6) || !authority->directory[6] ||
        !authority->filename[0] || strchr(authority->filename,'/')) return -EINVAL;
    *output = NULL; *registry = NULL;
    if (!msu_runtime_layout_ready()) return -EAGAIN;
    provider = kvzalloc(sizeof(*provider),GFP_KERNEL);
    if (!provider) return -ENOMEM;
    mutex_init(&provider->operation); mutex_init(&provider->scan);
    atomic_set(&provider->authority_dirty,0); atomic_set(&provider->retry_backoff,0);
    INIT_WORK(&provider->work,msu_observed_scan_work);
    provider->authority = *authority;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,0,0)
    provider->group = fsnotify_alloc_group(&msu_observed_ops,0);
#else
    provider->group = fsnotify_alloc_group(&msu_observed_ops);
#endif
    if (IS_ERR(provider->group)) { error = PTR_ERR(provider->group); kvfree(provider); return error; }
    source.owner = provider; source.pin_current = msu_observed_pin_current;
    source.put_install = msu_observed_put_install; source.read_grant = msu_observed_read_grant;
    source.validate_profile = msu_su_profile_check_execution;
    source.check_closed = msu_observed_check_closed; source.quiesce = msu_observed_quiesce;
    source.put_owner = msu_observed_put_owner; source.validate_producer = msu_observed_validate_producer;
    error = msu_su_registry_create(host,controller,&source,&provider->registry);
    if (error) { fsnotify_put_group(provider->group); kvfree(provider); return error; }
    *output = provider; *registry = provider->registry;
    return 0;
}
