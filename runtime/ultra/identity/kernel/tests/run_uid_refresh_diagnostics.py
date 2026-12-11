"""Replay exact UID sync/readback error functions and verify diagnostic ownership.

Native credentials, installation/provider and VFS remain explicit fixtures.
The complete dispatcher and kernel ABI are compiled by the component build.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[5]
COMMON = r'''
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "request_protocol.h"
typedef uint32_t u32;
typedef uint64_t u64;
#ifndef ESTALE
#define ESTALE 116
#endif
#ifndef EUCLEAN
#define EUCLEAN 117
#endif
#ifndef EINPROGRESS
#define EINPROGRESS 115
#endif
#define GFP_KERNEL 0
#define READ_ONCE(x) (x)
#define MSU_DYN_FIELD(object,type,member) ((object)->member)
static struct { int pid; } task={731};
#define current (&task)
static bool msu_runtime_layout_ready(void) {return true;}
static char logs[32768];
static void fixture_log(const char *format, ...) {
 va_list ap; va_start(ap,format);
 size_t used=strlen(logs);vsnprintf(logs+used,sizeof(logs)-used,format,ap);va_end(ap);
}
#define pr_warn(...) fixture_log(__VA_ARGS__)
static unsigned checks,failures;
#define CHECK(x) do { ++checks; if(!(x)){++failures;fprintf(stderr,"FAIL %u: %s\n",__LINE__,#x);} }while(0)
static void expect(const char *stage) {
 CHECK(strstr(logs,"MapleSU native UID")!=NULL); CHECK(strstr(logs,stage)!=NULL);
 CHECK(strstr(logs,"3735928559")==NULL);CHECK(strstr(logs,"deadbeef")==NULL);
}
@@STRUCTS@@
'''

MANAGEMENT = r'''
struct msu_management_session { int unused; };
static struct { bool ready; } management={true};
static int native_error, native_bad_receipt, acquire_error, stage_mode;
static int copy_from_error,range_error,allocation_error,record_error,check_error,copy_to_error;
static unsigned calls,put_calls;
struct msu_su_runtime_readback {int unused;};
static struct msu_su_runtime_readback view;
static struct msu_su_observed_sync_receipt expected_detail;
static maplesu_uid_metadata_v3 expected_metadata;
static maplesu_response_owner_v3 expected_native;
static int msu_management_validate_credentials(void *s) {(void)s;return 0;}
static int msu_su_runtime_sync_held(u32 uid,maplesu_response_owner_v3 *r,int(*v)(void*),void *s,struct msu_su_observed_sync_receipt *d) {
 (void)uid;(void)v;(void)s;++calls;*r=expected_native;*d=expected_detail;r->status=native_error;
 if(native_bad_receipt)r->metadata_version=1;
 return native_error;
}
static void *msu_management_user_pointer(u64 p) {return (void*)(uintptr_t)p;}
static int copy_from_user_nofault(void *to,const void *from,size_t n) {if(copy_from_error)return 1;memcpy(to,from,n);return 0;}
static bool msu_management_user_range(u64 p,size_t n) {(void)p;(void)n;return !range_error;}
static int msu_su_runtime_readback_acquire(int(*v)(void*),void*s,struct msu_su_runtime_readback **out,maplesu_uid_metadata_v3 *m,maplesu_response_owner_v3*r) {
 (void)v;(void)s;++calls;*r=expected_native;r->status=acquire_error;
 if(acquire_error)return acquire_error;*out=stage_mode==1?NULL:&view;*m=expected_metadata;return 0;
}
static void *kvmalloc(size_t n,int flags) {(void)flags;return allocation_error?NULL:malloc(n);}
static void kvfree(void *p) {free(p);}
static void msu_su_runtime_readback_put(struct msu_su_runtime_readback *p) {CHECK(p==&view);++put_calls;}
static int msu_su_runtime_readback_record(struct msu_su_runtime_readback*v,u32 i,maplesu_uid_record_v3*r) {(void)v;(void)i;memset(r,0,sizeof(*r));r->full_uid=110499;return record_error;}
static int msu_management_check(struct msu_management_session *s) {(void)s;return check_error;}
static int copy_to_user_nofault(void *to,const void *from,size_t n) {if(copy_to_error)return 1;memcpy(to,from,n);return 0;}
@@FUNCTIONS@@
static void reset(void) {
 memset(logs,0,sizeof(logs));memset(&expected_native,0,sizeof(expected_native));memset(&expected_detail,0,sizeof(expected_detail));
 memset(&expected_metadata,0,sizeof(expected_metadata));native_error=native_bad_receipt=acquire_error=stage_mode=0;
 copy_from_error=range_error=allocation_error=record_error=check_error=copy_to_error=0;calls=put_calls=0;
 expected_metadata.schema=MAPLESU_UID_SNAPSHOT_SCHEMA;expected_metadata.record_bytes=sizeof(maplesu_uid_record_v3);
 expected_metadata.content_revision=9;expected_metadata.host.low=1;expected_metadata.host.high=2;
}
int main(void) {
 struct msu_management_session s={0};maplesu_response_owner_v3 out={0};
 maplesu_uid_readback_v3 descriptor={0};unsigned char destination[4096];
 maplesu_management_v3 op={0};op.host.low=1;op.host.high=2;op.data_user=(u64)(uintptr_t)&descriptor;
 descriptor.capacity=4;descriptor.destination_user=(u64)(uintptr_t)destination;
 reset();native_error=-EPERM;expected_native.result=3735928559ULL;expected_native.metadata_address=3735928559ULL;
 expected_native.metadata_length=MAPLESU_EFFECT_COMMITTED;expected_detail.scanned_uids=3;expected_detail.failed_uid=110499;
 expected_detail.revoke_attempted=true;expected_detail.revoke_status=-EINPROGRESS;expected_detail.revoke.inflight=2;
 expected_detail.refresh_attempted=true;expected_detail.refresh_status=-EPERM;
 expected_detail.publication.prepare_attempted=true;expected_detail.publication.prepare.status=-EPERM;
 CHECK(msu_management_runtime_uid_sync(&s,0,&out)==-EPERM);CHECK(calls==1);
 CHECK(out.result==3735928559ULL&&out.metadata_address==3735928559ULL&&out.metadata_length==MAPLESU_EFFECT_COMMITTED);
 expect("sync-detail");CHECK(strstr(logs,"scanned=3")&&strstr(logs,"failed_uid=110499"));
 reset();native_bad_receipt=1;CHECK(msu_management_runtime_uid_sync(&s,0,&out)==-EIO);expect("sync-receipt");CHECK(strstr(logs,"native_error=0 native_status=0 metadata_version=1"));
 reset();CHECK(msu_management_runtime_uid_sync(&s,0,&out)==0);CHECK(!logs[0]);
 reset();copy_from_error=1;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-EFAULT);expect("readback-descriptor");CHECK(!calls);
 reset();descriptor.reserved=1;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-EINVAL);expect("readback-shape");descriptor.reserved=0;
 reset();range_error=1;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-EINVAL);expect("readback-range");
 reset();acquire_error=-ESTALE;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-ESTALE);expect("readback-acquire");CHECK(!put_calls);
 reset();expected_native.metadata_version=1;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-EIO);expect("readback-receipt");CHECK(put_calls==1);CHECK(strstr(logs,"native_error=0 native_status=0 metadata_version=1"));
 reset();acquire_error=-ESTALE;expected_native.metadata_address=3735928559ULL;
 CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-EIO);expect("readback-receipt");CHECK(!put_calls);CHECK(strstr(logs,"native_error=-116 native_status=-116 metadata_version=0 address_present=1"));
 reset();stage_mode=1;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-EIO);expect("readback-metadata");
 reset();descriptor.expected_revision=8;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-ESTALE);expect("readback-revision");descriptor.expected_revision=0;
 reset();expected_metadata.count=5;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-ENOSPC);expect("readback-capacity");
 reset();allocation_error=1;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-ENOMEM);expect("readback-allocation");
 reset();expected_metadata.count=1;record_error=-ESTALE;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-ESTALE);expect("readback-record");
 reset();check_error=-ESTALE;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-ESTALE);expect("readback-session");
 reset();copy_to_error=1;CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==-EFAULT);expect("readback-delivery");
 reset();CHECK(msu_management_runtime_uid_readback(&s,&op,&out)==0);CHECK(out.result==9&&put_calls==1&&!logs[0]);
 printf("checks=%u failures=%u\n",checks,failures);return failures?1:0;
}
'''

FACTORY = r'''
struct msu_uid_snapshot {int unused;};
struct msu_uid_snapshot_metadata {u32 schema,count,record_bytes,reserved;u64 content_revision;maplesu_host_instance host;};
struct msu_su_runtime_readback {struct msu_uid_snapshot *snapshot;};
static struct {maplesu_host_instance host;u64 controller;void *provider;} runtime={{1,2},3,NULL};
static struct msu_uid_snapshot snapshot;
static int begin_error,observed_error,metadata_error,validate_error,missing_snapshot,invalid_metadata;
static unsigned drops,reads,validations;
static int view_begin(struct msu_su_runtime_readback*v,int(*f)(void*),void*c) {(void)v;(void)f;(void)c;return begin_error;}
static int view_validate(void *v) {(void)v;++validations;return validate_error;}
static void view_drop(struct msu_su_runtime_readback*v) {(void)v;++drops;}
static int msu_su_observed_sync(void*p,u32 u,int(*v)(void*),void*c,struct msu_su_observed_sync_receipt*d) {(void)p;(void)u;(void)v;(void)c;d->effects=MAPLESU_EFFECT_COMMITTED;return observed_error;}
static struct msu_uid_snapshot *msu_uid_gateway_acquire(maplesu_host_instance*h,u64 c) {(void)h;(void)c;++reads;return missing_snapshot?NULL:&snapshot;}
static int msu_uid_snapshot_metadata(struct msu_uid_snapshot*s,struct msu_uid_snapshot_metadata*m) {(void)s;memset(m,0,sizeof(*m));m->schema=MAPLESU_UID_SNAPSHOT_SCHEMA;m->record_bytes=sizeof(maplesu_uid_record_v3);m->content_revision=7;m->host=runtime.host;if(invalid_metadata)m->record_bytes=0;return metadata_error;}
static void msu_uid_snapshot_put(struct msu_uid_snapshot*s) {(void)s;}
static bool host_equal(maplesu_host_instance*h) {return h->low==1&&h->high==2;}
static bool sleepable(void) {return true;}
static void *kzalloc(size_t n,int f) {(void)f;return calloc(1,n);}
static void kfree(void*p) {free(p);}
#define MSU_UID_SNAPSHOT_MAX_RECORDS MAPLESU_UID_SNAPSHOT_MAX_RECORDS
@@FUNCTIONS@@
static int validator(void *c) {(void)c;return 0;}
static void reset(void) {memset(logs,0,sizeof(logs));begin_error=observed_error=metadata_error=validate_error=missing_snapshot=invalid_metadata=0;drops=reads=validations=0;}
int main(void) {
 maplesu_response_owner_v3 out;struct msu_su_observed_sync_receipt detail;
 struct msu_su_runtime_readback *view;maplesu_uid_metadata_v3 metadata;
 reset();begin_error=-EPERM;CHECK(msu_su_runtime_sync_held(0,&out,validator,NULL,&detail)==-EPERM);expect("factory-sync-view");CHECK(!drops&&!reads);
 reset();observed_error=-EPERM;CHECK(msu_su_runtime_sync_held(0,&out,validator,NULL,&detail)==-EPERM);expect("factory-sync-observed");CHECK(drops==1&&out.metadata_length==MAPLESU_EFFECT_COMMITTED);
 reset();observed_error=-EPERM;validate_error=-ESTALE;CHECK(msu_su_runtime_sync_held(110499,&out,validator,NULL,&detail)==-EPERM);expect("factory-sync-observed");CHECK(strstr(logs,"post_error=-116")&&strstr(logs,"uid=110499"));CHECK(out.metadata_length==MAPLESU_EFFECT_COMMITTED);
 reset();missing_snapshot=1;CHECK(msu_su_runtime_sync_held(0,&out,validator,NULL,&detail)==-ESTALE);expect("factory-sync-snapshot");CHECK(drops==1&&reads==1);
 reset();invalid_metadata=1;CHECK(msu_su_runtime_sync_held(0,&out,validator,NULL,&detail)==-EUCLEAN);expect("factory-sync-snapshot");
 reset();validate_error=-ESTALE;CHECK(msu_su_runtime_sync_held(0,&out,validator,NULL,&detail)==-ESTALE);expect("factory-sync-post");
 reset();CHECK(msu_su_runtime_sync_held(0,&out,validator,NULL,&detail)==0);CHECK(out.result==7&&out.metadata_length==MAPLESU_EFFECT_COMMITTED&&!logs[0]);
 reset();begin_error=-EPERM;CHECK(msu_su_runtime_readback_acquire(validator,NULL,&view,&metadata,&out)==-EPERM);expect("factory-readback-view");
 reset();missing_snapshot=1;CHECK(msu_su_runtime_readback_acquire(validator,NULL,&view,&metadata,&out)==-ESTALE);expect("factory-readback-snapshot");
 reset();invalid_metadata=1;CHECK(msu_su_runtime_readback_acquire(validator,NULL,&view,&metadata,&out)==-EUCLEAN);expect("factory-readback-metadata");
 reset();validate_error=-ESTALE;CHECK(msu_su_runtime_readback_acquire(validator,NULL,&view,&metadata,&out)==-ESTALE);expect("factory-readback-validate");
 reset();CHECK(msu_su_runtime_readback_acquire(validator,NULL,&view,&metadata,&out)==0);CHECK(view&&out.result==7&&!logs[0]);free(view);
 printf("checks=%u failures=%u\n",checks,failures);return failures?1:0;
}
'''

RELOAD = r'''
#define MSU_SU_REGISTRY_MAX_UIDS 16U
struct msu_su_observed_provider {struct {void *owner;int(*list_uids)(void*,u32*,u32,u32*);}authority;};
static int list_error,track_error,allocation_error;static u32 list_count;static unsigned tracks;
static int list_uids(void*o,u32*u,u32 cap,u32*c) {(void)o;(void)cap;*c=list_count;u[0]=110499;return list_error;}
static void *kvcalloc(size_t n,size_t s,int f) {(void)f;return allocation_error?NULL:calloc(n,s);}
static void kvfree(void *p) {free(p);}
static int msu_observed_track(struct msu_su_observed_provider*p,u32 u) {(void)p;(void)u;++tracks;return track_error;}
@@FUNCTIONS@@
static void reset(void) {memset(logs,0,sizeof(logs));list_error=track_error=allocation_error=0;list_count=1;tracks=0;}
int main(void) {
 struct msu_su_observed_provider provider={{NULL,list_uids}};
 reset();list_error=-EPERM;CHECK(msu_observed_reload(&provider)==-EPERM);expect("authority-list");CHECK(!tracks);
 reset();allocation_error=1;CHECK(msu_observed_reload(&provider)==-ENOMEM);expect("authority-allocation");
 reset();list_count=17;CHECK(msu_observed_reload(&provider)==-EOVERFLOW);expect("authority-count");CHECK(!tracks);
 reset();track_error=-ESTALE;CHECK(msu_observed_reload(&provider)==-ESTALE);expect("authority-track");CHECK(tracks==1);
 reset();list_error=-ENOENT;CHECK(msu_observed_reload(&provider)==0);CHECK(!tracks&&!logs[0]);
 reset();CHECK(msu_observed_reload(&provider)==0);CHECK(tracks==1&&!logs[0]);
 printf("checks=%u failures=%u\n",checks,failures);return failures?1:0;
}
'''


def function(text, name, optional=False):
    match = re.search(r'^(?:static\s+)?[^;\n]*\b' + re.escape(name) + r'\s*\([^;{]*\)\s*\{', text, re.M)
    if match is None:
        if optional:
            return ''
        raise ValueError('Function missing: ' + name)
    end = text.index('{', match.start()) + 1
    depth = 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[match.start():end]


def structure(text, name):
    return re.search(r'^struct ' + name + r'\s*\{.*?^\};', text, re.M | re.S).group()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--source-directory', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--cc', required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    native = args.root / 'runtime/ultra/identity/kernel'
    source = args.source_directory or native
    inputs = {p.name: p.read_bytes() for p in [source / n for n in
              ['manager_management.c', 'manager_su_runtime_factory.c', 'su_observed_install_source.c']]}
    header = (native / 'su_observed_install_source.h').read_text(encoding='utf-8')
    registry = (args.root / 'runtime/maplesu-sdk/sdk/src/module/su_redirect_tu/kernel/su_install_registry.h').read_text(encoding='utf-8')
    structs = '\n'.join([structure(registry, 'msu_su_revoke_receipt'),
                         structure(header, 'msu_su_observed_publication_receipt'),
                         structure(header, 'msu_su_observed_sync_receipt')])
    suites = [
        ('management', 'manager_management.c', MANAGEMENT,
         ['msu_management_runtime_uid_sync', 'msu_management_runtime_uid_readback'], ['msu_management_uid_failure']),
        ('factory', 'manager_su_runtime_factory.c', FACTORY,
         ['msu_su_runtime_sync_held', 'msu_su_runtime_readback_acquire'], []),
        ('authority', 'su_observed_install_source.c', RELOAD,
         ['msu_observed_reload'], ['msu_observed_uid_error'])]
    results = []
    env = dict(os.environ)
    env['PATH'] = str(Path(args.cc).resolve().parent) + os.pathsep + env['PATH']
    for name, origin, template, required, optional in suites:
        text = inputs[origin].decode('utf-8')
        code = '\n'.join([function(text, n, True) for n in optional] + [function(text, n) for n in required])
        fixture = args.out / (name + '.c')
        fixture.write_text(COMMON.replace('@@STRUCTS@@', structs) + template.replace('@@FUNCTIONS@@', code), encoding='utf-8')
        output = args.out / (name + ('.exe' if os.name == 'nt' else ''))
        argv = [args.cc, '-std=c11', '-O0', '-Wall', '-Wextra', '-Werror', '-Wno-misleading-indentation',
                '-Wno-unused-variable', '-Wno-unused-function', '-I', str(args.root / 'runtime/ultra/authorization'),
                str(fixture), '-o', str(output)]
        compiled = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60)
        (args.out / (name + '-compile.log')).write_text(compiled.stdout + compiled.stderr, encoding='utf-8')
        row = dict(suite=name, source=origin, command=argv, compileExit=compiled.returncode)
        if compiled.returncode == 0:
            run = subprocess.run([str(output)], env=env, capture_output=True, text=True, timeout=20)
            (args.out / (name + '-run.log')).write_text(run.stdout + run.stderr, encoding='utf-8')
            row.update(testExit=run.returncode, output=run.stdout + run.stderr)
        results.append(row)
    unchanged = all((source / n).read_bytes() == raw for n, raw in inputs.items())
    passed = unchanged and all(row['compileExit'] == 0 and row.get('testExit') == 0 for row in results)
    dependencies = [Path(__file__), native / 'su_observed_install_source.h',
                    args.root / 'runtime/maplesu-sdk/sdk/src/module/su_redirect_tu/kernel/su_install_registry.h',
                    args.root / 'runtime/ultra/authorization/request_protocol.h']
    receipt = dict(passed=passed, sources=[dict(path=str(source / n), sha256=hashlib.sha256(raw).hexdigest()) for n, raw in inputs.items()],
                   directTestDependencies=[dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest()) for path in dependencies],
                   sourceUnchanged=unchanged, results=results,
                   scope='Exact complete management sync/readback, factory sync/readback-acquire, authority reload functions. Native session/view/provider/VFS and allocation are fixtures; dispatcher is not executed here. No field or device acceptance.')
    (args.out / 'RESULT.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(receipt, indent=2))
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
