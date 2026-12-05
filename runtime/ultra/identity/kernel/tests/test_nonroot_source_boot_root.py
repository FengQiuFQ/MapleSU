"""Execute production source construction/root refresh across Android switch_root."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


parser = argparse.ArgumentParser()
parser.add_argument("--source", type=Path,
                    default=Path(__file__).resolve().parents[1] / "su_nonroot_mount_source.c")
source = parser.parse_args().source.read_text()


def section(start, end):
    return source[source.index(start):source.index(end, source.index(start))]


fixture = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#define GFP_KERNEL 0
#define KERNEL_VERSION(a,b,c) (((a)<<16)|((b)<<8)|(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(6,6,0)
#define MSU_DYN_FIELD(object,type,field) ((object)->field)
#define __kuid_val(x) (x)
#define __kgid_val(x) (x)
#define CAP_SYS_ADMIN 21
#define cap_raised(bits,cap) ((bits)&(1ULL<<(cap)))
#define IS_ERR(p) ((uintptr_t)(p) >= (uintptr_t)-4095)
#define PTR_ERR(p) ((long)(p))
#define ERR_PTR(v) ((void *)(long)(v))
#define raw_spin_lock_init(p) ((void)(p))
#define mutex_init(p) ((void)(p))
#define INIT_WORK(p,f) ((void)(p), (void)(f))
#define atomic64_set(p,v) (*(p)=(v))
#define refcount_set(p,v) (*(p)=(v))
typedef uint32_t u32;
typedef unsigned short umode_t;
typedef struct { uint64_t low, high; } maplesu_host_instance;
struct inode { unsigned i_uid, i_gid; umode_t i_mode; };
struct dentry { struct inode *inode; };
struct path { struct dentry *dentry; int *mnt; };
struct fs_struct { struct path root; };
struct nsproxy { int *mnt_ns; int refs; };
struct task_struct { struct fs_struct *fs; struct nsproxy *nsproxy; int refs; const struct cred *cred; };
struct cred { void *user_ns; unsigned uid,euid,fsuid; uint64_t cap_effective; };
struct source_snapshot { int refs; uint64_t generation; };
struct msu_su_nonroot_mount_source {
    int lock,scan,work,error; uint64_t generation;
    maplesu_host_instance host; const struct cred *boot_cred;
    struct source_snapshot *snapshot; struct path root;
    struct nsproxy *global; void *group;
};
static int init_user_ns, init_pid_ns, source_ops, credential_refs;
static bool ready=true,sleepable=true,init_present=true;
static struct task_struct init_task;
static void *kzalloc(size_t n,int flags) { (void)flags; return calloc(1,n); }
#define kvzalloc kzalloc
#define kfree free
#define kvfree free
static bool msu_runtime_layout_ready(void) { return ready; }
static bool source_sleepable(void) { return sleepable; }
static void source_work(void) {}
static const struct cred *msu_dynamic_get_cred(const struct cred *c) { ++credential_refs; return c; }
static void msu_dynamic_put_cred(const struct cred *c) { assert(c); --credential_refs; }
static const struct cred *get_task_cred(struct task_struct *t) { return msu_dynamic_get_cred(t->cred); }
static void snapshot_put(struct source_snapshot *s) { free(s); }
static void rcu_read_lock(void) {}
static void rcu_read_unlock(void) {}
static struct task_struct *find_task_by_pid_ns(int pid,void *ns) {
    assert(pid==1 && ns==&init_pid_ns); return init_present?&init_task:NULL;
}
static void msu_dynamic_get_task_struct(struct task_struct *t) { ++t->refs; }
static void msu_dynamic_put_task_struct(struct task_struct *t) { --t->refs; }
static void msu_dynamic_task_lock(struct task_struct *t) { (void)t; }
static void msu_dynamic_task_unlock(struct task_struct *t) { (void)t; }
static void path_get(struct path *p) { assert(p->mnt); ++*p->mnt; }
static void path_put(struct path *p) { assert(p->mnt && *p->mnt>0); --*p->mnt; }
static void msu_dynamic_get_fs_root(struct fs_struct *fs,struct path *p) { *p=fs->root; path_get(p); }
static struct inode *msu_dynamic_d_inode(struct dentry *d) { return d->inode; }
static void msu_dynamic_get_nsproxy(struct nsproxy *ns) { ++ns->refs; }
static void msu_dynamic_put_nsproxy(struct nsproxy *ns) { --ns->refs; }
static void *fsnotify_alloc_group(void *ops,int flags) { assert(ops==&source_ops && !flags); return malloc(1); }
'''
fixture += section('static bool protected_inode(', '/* Each component')
fixture += section('static int refresh_root(', 'static int capture')
fixture += section('int msu_su_nonroot_mount_source_create(', 'void msu_su_nonroot_mount_source_put(')
fixture += r'''
int main(void) {
    int early_refs=0,final_refs=0,namespace_id=1,other_id=2;
    struct inode early={0,0,S_IFDIR|01777},final={0,0,S_IFDIR|0755};
    struct dentry early_d={&early},final_d={&final};
    struct fs_struct fs={{&early_d,&early_refs}};
    struct nsproxy global={&namespace_id,0},other={&other_id,0};
    struct cred cred={&init_user_ns,0,0,0,1ULL<<CAP_SYS_ADMIN};
    maplesu_host_instance host={1,2};
    struct msu_su_nonroot_mount_source *s=NULL;
    init_task=(struct task_struct){&fs,&global,0,&cred};
    const struct cred *held=source_live_cred();
    assert(held==&cred && credential_refs==1 && !init_task.refs);
    struct cred replacement=cred;
    init_task.cred=&replacement;
    const struct cred *fresh=source_live_cred();
    assert(fresh==&replacement && held==&cred && credential_refs==2);
    msu_dynamic_put_cred(fresh); msu_dynamic_put_cred(held);
    replacement.fsuid=10001;
    assert(PTR_ERR(source_live_cred())==-EPERM && !credential_refs && !init_task.refs);
    init_task.cred=&cred;
    assert(!protected_inode(&early,true,false));
    assert(msu_su_nonroot_mount_source_create(&host,&cred,&s)==0);
    assert(s && s->error==-EAGAIN && early_refs==1 && global.refs==1);
    assert(refresh_root(s)==-EPERM && early_refs==1 && s->root.dentry==&early_d);
    fs.root=(struct path){&final_d,&final_refs};
    assert(refresh_root(s)==0 && !early_refs && final_refs==1 && s->root.dentry==&final_d);
    final.i_mode=S_IFDIR|0777;
    assert(refresh_root(s)==-EPERM && final_refs==1);
    final.i_mode=S_IFDIR|0755; final.i_uid=10001;
    assert(refresh_root(s)==-EPERM && final_refs==1);
    final.i_uid=0; init_task.nsproxy=&other;
    /* An in-flight snapshot keeps the old namespace alive across PID1 unshare. */
    msu_dynamic_get_nsproxy(s->global);
    assert(refresh_root(s)==0 && final_refs==1 && s->global==&other);
    assert(global.refs==1 && other.refs==1);
    msu_dynamic_put_nsproxy(&global);
    assert(!global.refs);
    init_task.nsproxy=NULL;
    assert(refresh_root(s)==-ENOENT && final_refs==1 && other.refs==1);
    init_task.nsproxy=&global;
    assert(refresh_root(s)==0 && final_refs==1 && !other.refs && global.refs==1);
    path_put(&s->root); msu_dynamic_put_nsproxy(s->global);
    msu_dynamic_put_cred(s->boot_cred); free(s->snapshot); free(s->group); free(s);
    assert(!early_refs && !final_refs && !credential_refs && !global.refs && !init_task.refs);
    cred.cap_effective=0; s=(void *)1;
    assert(msu_su_nonroot_mount_source_create(&host,&cred,&s)==-EPERM && !s);
    cred.cap_effective=1ULL<<CAP_SYS_ADMIN; init_present=false;
    assert(msu_su_nonroot_mount_source_create(&host,&cred,&s)==-ENOENT && !s && !credential_refs);
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="maplesu-source-root-") as directory:
    root = Path(directory)
    (root / "test.c").write_text(fixture)
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-D_DEFAULT_SOURCE",
                    "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                    "-fno-pie", "-no-pie", str(root / "test.c"), "-o", str(root / "test")], check=True)
    subprocess.run([str(root / "test")], check=True)
print("PASS: early root deferral, current root validation, namespace and credential guards, reference lifetime")
