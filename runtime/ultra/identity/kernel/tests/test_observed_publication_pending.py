"""Host regression for known pending observed publications.

Executes complete production publication, cancellation, sync, worker and gateway-cancel
functions. Protected authority, registry commit fences and workqueue use fixtures.
This does not qualify a target kernel, component, APK or device.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[5]

PUBLICATION_FIXTURE = r'''#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#ifndef EINPROGRESS
#define EINPROGRESS 115
#endif
#ifndef ESHUTDOWN
#define ESHUTDOWN 108
#endif
#ifndef ESTALE
#define ESTALE 116
#endif
#ifndef EUCLEAN
#define EUCLEAN 117
#endif
#define MAPLESU_EFFECT_ALLOCATED 1u
#define MAPLESU_EFFECT_COMMITTED 8u
#define MAPLESU_EFFECT_QUARANTINED 32u
#define MAPLESU_EFFECT_PENDING 4096u
#define MAPLESU_EFFECT_REFERENCE_DROPPED 8192u
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
typedef uint32_t u32;
typedef uint64_t u64;
typedef struct { int status; u32 metadata_length; u64 result,metadata_address; } maplesu_response_owner_v3;
struct msu_su_observed_publication_receipt {
 maplesu_response_owner_v3 prepare,commit,cancel;
 u64 candidate_before,candidate_after; int status,cleanup_error;
 bool prepare_attempted,commit_attempted,cancel_attempted,uncertain;
};
struct msu_su_observed_sync_receipt {
 bool unchanged;
 struct msu_su_observed_publication_receipt publication;
};
struct work_struct { int unused; };
struct delayed_work { struct work_struct work; };
struct mutex { bool held; };
struct msu_su_observed_provider {
 struct mutex operation,scan;
 struct { u32 uid; bool dirty; } uids[2]; u32 count;
 struct delayed_work work; int authority_dirty,last_error;
 u64 candidate; struct msu_su_observed_publication_receipt publication;
 bool closed,started,uncertain,unpublished; void *registry;
};
static unsigned scheduled,prepare_calls,commit_calls,cancel_calls,scan_calls,watch_calls,reload_calls;
static unsigned leases,queue_rearms,event_serial,last_scan_event,last_cancel_event;
static bool queue_pending;
static u64 next_handle,first_handle,last_commit,last_cancel;
static int cancel_error,commit_error;
static unsigned current_authority,scan_authority,first_prepared_authority,last_prepared_authority;
static u32 cancel_effects;
static void mutex_lock(struct mutex *m) { assert(!m->held); m->held=true; }
static bool mutex_trylock(struct mutex *m) { if(m->held) return false; m->held=true; return true; }
static void mutex_unlock(struct mutex *m) { assert(m->held); m->held=false; }
static int atomic_xchg(int *p,int value) { int old=*p; *p=value; return old; }
static unsigned msecs_to_jiffies(unsigned ms) { return ms; }
static bool schedule_delayed_work(struct delayed_work *w,unsigned delay) { (void)w;(void)delay; ++scheduled; if(queue_pending) return false; queue_pending=true; ++queue_rearms; return true; }
static int msu_observed_validate(int (*validate)(void *),void *context) {
 int error=validate?validate(context):0; return error>0?-EIO:error;
}
static int msu_su_registry_prepare_kernel(void *registry,maplesu_response_owner_v3 *reply) {
 (void)registry; ++prepare_calls; last_prepared_authority=scan_authority;
 if(!first_prepared_authority) first_prepared_authority=scan_authority;
 reply->metadata_length=MAPLESU_EFFECT_ALLOCATED; reply->result=++next_handle;
 if(!first_handle) first_handle=reply->result;
 return 0;
}
static int msu_su_registry_commit_kernel(void *registry,u64 candidate,maplesu_response_owner_v3 *reply) {
 (void)registry; ++commit_calls; last_commit=candidate;
 if(commit_error) return commit_error;
 if(leases) { reply->metadata_length=MAPLESU_EFFECT_PENDING; return -EINPROGRESS; }
 reply->metadata_length=MAPLESU_EFFECT_COMMITTED|MAPLESU_EFFECT_REFERENCE_DROPPED; reply->result=77; return 0;
}
typedef struct { u64 low,high; } maplesu_host_instance;
struct msu_uid_controller_slot { u64 id; };
struct msu_uid_candidate_slot { u64 id; bool live; };
static struct mutex msu_uid_gateway_lock;
static struct msu_uid_controller_slot controller_slot={9};
static struct msu_uid_candidate_slot candidate_slot;
static const maplesu_host_instance fixture_host={11,12};
static bool msu_uid_gateway_sleepable(void) {return true;}
static struct msu_uid_controller_slot *msu_uid_controller(u64 id,maplesu_host_instance host) {
 return id==9&&host.low==11&&host.high==12?&controller_slot:NULL;
}
static struct msu_uid_candidate_slot *msu_uid_candidate_owned(u64 id,u64 session,struct msu_uid_controller_slot *controller,const void *owner) {
 return !session&&controller==&controller_slot&&owner==&controller_slot&&candidate_slot.live&&candidate_slot.id==id?&candidate_slot:NULL;
}
static void msu_uid_candidate_drop(struct msu_uid_candidate_slot *candidate) {assert(candidate->live);candidate->live=false;}
@@GATEWAY@@
static int msu_su_registry_cancel_kernel(void *registry,u64 candidate,maplesu_response_owner_v3 *reply) {
 (void)registry; ++cancel_calls; last_cancel=candidate; last_cancel_event=++event_serial;
 if(cancel_error) { reply->metadata_length=cancel_effects; return cancel_error; }
 candidate_slot.id=candidate;candidate_slot.live=true;
 return msu_uid_gateway_cancel_kernel(&fixture_host,9,&controller_slot,candidate,reply);
}
static int msu_observed_watch(struct msu_su_observed_provider *p,u32 u,unsigned k) { (void)p;(void)u;(void)k;++watch_calls;return 0; }
static int msu_observed_watch_authorities(struct msu_su_observed_provider *p) { (void)p;return 0; }
static int msu_observed_reload(struct msu_su_observed_provider *p) { (void)p;++reload_calls;return 0; }
@@MUTATIONS@@
/* Protected authority reads and registry refresh are boundary fixtures. The
 * actual production publish path, retained candidate and real work function
 * above/below remain unmodified. A new scan publishes CURRENT authority. */
static int msu_observed_scan(struct msu_su_observed_provider *p,u32 uid,bool force,int (*v)(void *),void *ctx,void *detail) {
 (void)uid;(void)force;(void)detail;++scan_calls;last_scan_event=++event_serial;
 /* Mirrors the real scan gate while leaving revocation observable. */
 if(p->uncertain) return -EUCLEAN;
 if(p->candidate) return -EINPROGRESS;
 scan_authority=current_authority;
 return msu_observed_publish(p,v,ctx,NULL);
}
@@WORK@@
static void run_worker(struct msu_su_observed_provider *p) {queue_pending=false;msu_observed_scan_work(&p->work.work);}
static struct msu_su_observed_provider reset(void) {
 scheduled=prepare_calls=commit_calls=cancel_calls=scan_calls=watch_calls=reload_calls=leases=0;
 current_authority=scan_authority=11;first_prepared_authority=last_prepared_authority=0;
 queue_pending=false;queue_rearms=event_serial=last_scan_event=last_cancel_event=0;
 next_handle=100;first_handle=last_commit=last_cancel=0;cancel_error=commit_error=0;cancel_effects=0;
 struct msu_su_observed_provider p={0};p.count=1;p.uids[0].uid=10123;p.started=true;return p;
}
static int checks,failures;
#define CHECK(x) do {++checks;if(!(x)){++failures;fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);}}while(0)
static void start_pending(struct msu_su_observed_provider *p) {
 leases=1;CHECK(msu_observed_publish(p,NULL,NULL,NULL)==-EINPROGRESS);
 CHECK(p->candidate==first_handle&&p->publication.commit.metadata_length==MAPLESU_EFFECT_PENDING);
 CHECK(scheduled==1&&queue_pending&&queue_rearms==1);
}
int main(void) {
 struct msu_su_observed_provider p;
 p=reset();start_pending(&p);current_authority=22;leases=0;run_worker(&p);
 CHECK(p.candidate==0&&commit_calls==1&&cancel_calls==1);
 CHECK(last_scan_event>0&&last_scan_event<last_cancel_event&&queue_pending&&queue_rearms==2);
 run_worker(&p);
 CHECK(p.last_error==0);CHECK(p.candidate==0);CHECK(cancel_calls==1&&last_cancel==first_handle);
 CHECK(prepare_calls==2&&commit_calls==2&&last_commit!=first_handle);CHECK(scheduled==2);
 CHECK(first_prepared_authority==11&&last_prepared_authority==22);CHECK(!queue_pending);
 p=reset();start_pending(&p);cancel_error=-EINPROGRESS;cancel_effects=MAPLESU_EFFECT_PENDING;run_worker(&p);
 CHECK(p.last_error==-EINPROGRESS&&p.candidate==first_handle);CHECK(commit_calls==1&&prepare_calls==1);
 CHECK(cancel_calls==1&&scheduled==2);leases=0;cancel_error=0;cancel_effects=0;run_worker(&p);
 CHECK(p.candidate==0&&commit_calls==1);run_worker(&p);
 CHECK(p.last_error==0&&p.candidate==0);CHECK(commit_calls==2&&cancel_calls==2);
 p=reset();start_pending(&p);p.uncertain=true;leases=0;run_worker(&p);
 CHECK(p.last_error==-EUCLEAN&&!queue_pending);CHECK(cancel_calls==0&&commit_calls==1&&prepare_calls==1&&p.candidate==first_handle);
 p=reset();start_pending(&p);p.closed=true;leases=0;run_worker(&p);
 CHECK(cancel_calls==0&&commit_calls==1&&scan_calls==0&&scheduled==1&&!queue_pending);
 p=reset();run_worker(&p);CHECK(p.last_error==0&&prepare_calls==1&&commit_calls==1&&cancel_calls==0);
 p=reset();start_pending(&p);leases=0;cancel_error=-EIO;run_worker(&p);
 CHECK(p.last_error==-EIO);CHECK(commit_calls==1&&prepare_calls==1&&cancel_calls==1);CHECK(p.uncertain&&p.candidate==first_handle);
 p=reset();start_pending(&p);leases=0;cancel_error=-EIO;cancel_effects=MAPLESU_EFFECT_REFERENCE_DROPPED;run_worker(&p);
 CHECK(p.last_error==-EIO);CHECK(p.candidate==0&&commit_calls==1&&cancel_calls==1&&!p.uncertain);
 p=reset();start_pending(&p);leases=0;p.scan.held=true;run_worker(&p);
 CHECK(cancel_calls==0&&commit_calls==1&&scheduled==2);p.scan.held=false;
 p=reset();p.uncertain=true;CHECK(msu_observed_publish(&p,NULL,NULL,NULL)==-EUCLEAN);CHECK(scheduled==0&&prepare_calls==0);
 p=reset();p.closed=true;leases=1;CHECK(msu_observed_publish(&p,NULL,NULL,NULL)==-EINPROGRESS);CHECK(scheduled==0);
 printf("checks=%d failures=%d\n",checks,failures);return failures?1:0;
}
'''

SCAN_FIXTURE = r'''#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdarg.h>
#ifndef EINPROGRESS
#define EINPROGRESS 115
#endif
#ifndef ESHUTDOWN
#define ESHUTDOWN 108
#endif
#ifndef ESTALE
#define ESTALE 116
#endif
#ifndef EUCLEAN
#define EUCLEAN 117
#endif
#define MAPLESU_EFFECT_ALLOCATED 1u
#define MAPLESU_EFFECT_COMMITTED 8u
#define MAPLESU_EFFECT_QUARANTINED 32u
#define MAPLESU_EFFECT_PENDING 4096u
#define MAPLESU_EFFECT_REFERENCE_DROPPED 8192u
#define MSU_SU_REGISTRY_MAX_UIDS 2u
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
typedef uint32_t u32;
typedef uint64_t u64;
#define MSU_DYN_FIELD(object,type,member) ((object)->member)
static struct { int pid; } task={731};
#define current (&task)
static bool msu_runtime_layout_ready(void) {return true;}
static char diagnostics[32768];
static void fixture_log(const char *format,...) {
 va_list ap;va_start(ap,format);size_t used=strlen(diagnostics);
 vsnprintf(diagnostics+used,sizeof(diagnostics)-used,format,ap);va_end(ap);
}
#define pr_warn(...) fixture_log(__VA_ARGS__)
@@DIAGNOSTICS@@
typedef struct { int status; u32 metadata_length; u64 result,metadata_address; } maplesu_response_owner_v3;
struct msu_su_observed_publication_receipt {
 maplesu_response_owner_v3 prepare,commit,cancel;
 u64 candidate_before,candidate_after; int status,cleanup_error;
 bool prepare_attempted,commit_attempted,cancel_attempted,uncertain;
};
struct msu_su_revoke_receipt { u32 full_uid,inflight; u64 generation; };
typedef struct { u32 full_uid,decision; } maplesu_uid_record_v3;
struct msu_su_observed_sync_receipt {
 u32 full_uid,effects;int status,revoke_status,refresh_status;
 bool revoke_attempted,refresh_attempted,unchanged;
 struct msu_su_revoke_receipt revoke;maplesu_uid_record_v3 refreshed;
 struct msu_su_observed_publication_receipt previous,publication;
 u64 committed_revision;u32 scanned_uids,failed_uid;
};
struct kref { unsigned count; };
struct msu_observed_pin {struct kref refs;unsigned char id[16];void *names;u32 count,uid;};
struct msu_su_saved_grant {u32 full_uid;unsigned char installation_id[16];};
struct msu_su_verified_install {u32 full_uid;struct msu_observed_pin *pin;unsigned char installation_id[16];void *members;u32 member_count;};
struct work_struct { int unused; };
struct delayed_work { struct work_struct work; };
struct mutex { bool held; };
struct msu_su_observed_provider {
 struct mutex operation,scan;
 struct {u32 uid;bool dirty;int error,last_error;struct msu_observed_pin *pin;struct msu_su_saved_grant *grant;} uids[2];u32 count;
 struct {const void *owner;int (*read_grant)(const void *,const struct msu_su_verified_install *,struct msu_su_saved_grant *);} authority;
 struct delayed_work work; int authority_dirty,last_error;
 u64 candidate; struct msu_su_observed_publication_receipt publication;
 bool closed,started,uncertain,unpublished; void *registry;
};
static unsigned scheduled,prepare_calls,commit_calls,cancel_calls,scan_calls,watch_calls,reload_calls;
static int revoke_mode,mixed_scan_error,mixed_watch_error,grant_error;
static u32 revoke_uid;
static struct msu_su_observed_provider *active_provider;
static bool close_on_scan,absent_capture;
static unsigned revoke_calls,refresh_calls,grant_reads;
static unsigned leases,queue_rearms,event_serial,last_scan_event,last_cancel_event;
static bool queue_pending;
static u64 next_handle,first_handle,last_commit,last_cancel;
static int cancel_error,commit_error;
static unsigned current_authority,scan_authority,first_prepared_authority,last_prepared_authority;
static u32 cancel_effects;
static void mutex_lock(struct mutex *m) { assert(!m->held); m->held=true; }
static bool mutex_trylock(struct mutex *m) { if(m->held) return false; m->held=true; return true; }
static void mutex_unlock(struct mutex *m) { assert(m->held); m->held=false; }
static int atomic_xchg(int *p,int value) { int old=*p; *p=value; return old; }
static unsigned msecs_to_jiffies(unsigned ms) { return ms; }
static bool schedule_delayed_work(struct delayed_work *w,unsigned delay) { (void)w;(void)delay; ++scheduled; if(queue_pending) return false; queue_pending=true; ++queue_rearms; return true; }
static int msu_observed_validate(int (*validate)(void *),void *context) {
 int error=validate?validate(context):0; return error>0?-EIO:error;
}
static int msu_su_registry_prepare_kernel(void *registry,maplesu_response_owner_v3 *reply) {
 (void)registry; ++prepare_calls; last_prepared_authority=scan_authority;
 if(!first_prepared_authority) first_prepared_authority=scan_authority;
 reply->metadata_length=MAPLESU_EFFECT_ALLOCATED; reply->result=++next_handle;
 if(!first_handle) first_handle=reply->result;
 return 0;
}
static int msu_su_registry_commit_kernel(void *registry,u64 candidate,maplesu_response_owner_v3 *reply) {
 (void)registry; ++commit_calls; last_commit=candidate;
 if(commit_error) return commit_error;
 if(leases) { reply->metadata_length=MAPLESU_EFFECT_PENDING; return -EINPROGRESS; }
 reply->metadata_length=MAPLESU_EFFECT_COMMITTED|MAPLESU_EFFECT_REFERENCE_DROPPED; reply->result=77; return 0;
}
typedef struct { u64 low,high; } maplesu_host_instance;
struct msu_uid_controller_slot { u64 id; };
struct msu_uid_candidate_slot { u64 id; bool live; };
static struct mutex msu_uid_gateway_lock;
static struct msu_uid_controller_slot controller_slot={9};
static struct msu_uid_candidate_slot candidate_slot;
static const maplesu_host_instance fixture_host={11,12};
static bool msu_uid_gateway_sleepable(void) {return true;}
static struct msu_uid_controller_slot *msu_uid_controller(u64 id,maplesu_host_instance host) {
 return id==9&&host.low==11&&host.high==12?&controller_slot:NULL;
}
static struct msu_uid_candidate_slot *msu_uid_candidate_owned(u64 id,u64 session,struct msu_uid_controller_slot *controller,const void *owner) {
 return !session&&controller==&controller_slot&&owner==&controller_slot&&candidate_slot.live&&candidate_slot.id==id?&candidate_slot:NULL;
}
static void msu_uid_candidate_drop(struct msu_uid_candidate_slot *candidate) {assert(candidate->live);candidate->live=false;}
@@GATEWAY@@
static int msu_su_registry_cancel_kernel(void *registry,u64 candidate,maplesu_response_owner_v3 *reply) {
 (void)registry; ++cancel_calls; last_cancel=candidate; last_cancel_event=++event_serial;
 if(cancel_error) { reply->metadata_length=cancel_effects; return cancel_error; }
 candidate_slot.id=candidate;candidate_slot.live=true;
 return msu_uid_gateway_cancel_kernel(&fixture_host,9,&controller_slot,candidate,reply);
}
static int msu_observed_watch(struct msu_su_observed_provider *p,u32 u,unsigned k) { (void)p;++watch_calls;if(!k&&u==0&&mixed_watch_error) {int error=mixed_watch_error;mixed_watch_error=0;return error;} return 0; }
static int msu_observed_watch_authorities(struct msu_su_observed_provider *p) { (void)p;return 0; }
static int msu_observed_reload(struct msu_su_observed_provider *p) { (void)p;++reload_calls;return 0; }
@@MUTATIONS@@
#define GFP_KERNEL 0
static void *kzalloc(size_t n,int flags) {(void)flags;return calloc(1,n);}
static void *kmemdup(const void *p,size_t n,int flags) {(void)flags;void *v=malloc(n);if(v)memcpy(v,p,n);return v;}
static void kfree(void *p) {free(p);}
static struct msu_observed_pin pins[128];static unsigned pin_count;
static int msu_observed_capture(u32 uid,struct msu_observed_pin **out) {
 ++scan_calls;last_scan_event=++event_serial;
 if(mixed_scan_error&&uid==10123) {int error=mixed_scan_error;mixed_scan_error=0;*out=NULL;return error;}
 assert(pin_count<128);struct msu_observed_pin *pin=&pins[pin_count++];memset(pin,0,sizeof(*pin));
 pin->uid=uid;pin->count=absent_capture?0:1;pin->refs.count=1;pin->id[0]=current_authority;*out=pin;return 0;
}
static void msu_observed_put(struct msu_observed_pin *p) {if(p){assert(p->refs.count);--p->refs.count;}}
static void kref_get(struct kref *ref) {assert(ref->count);++ref->count;}
static bool msu_observed_same(const struct msu_observed_pin *a,const struct msu_observed_pin *b) {return a&&b&&a->uid==b->uid&&!memcmp(a->id,b->id,16);}
static int fixture_grant(const void *owner,const struct msu_su_verified_install *install,struct msu_su_saved_grant *grant) {(void)owner;(void)grant;assert(install->member_count==1&&active_provider&&!active_provider->operation.held);++grant_reads;return grant_error;}
static int msu_su_registry_revoke(void *registry,u32 uid,struct msu_su_revoke_receipt *receipt) {
 (void)registry;++revoke_calls;memset(receipt,0,sizeof(*receipt));receipt->full_uid=uid;
 if(close_on_scan)active_provider->closed=true;
 if(revoke_mode&&leases&&(!revoke_uid||revoke_uid==uid)) {
  receipt->inflight=revoke_mode==3?0:leases;return revoke_mode==2?-EIO:-EINPROGRESS;
 }
 return 0;
}
static int msu_su_registry_refresh(void *registry,u32 uid,maplesu_uid_record_v3 *record) {(void)registry;++refresh_calls;record->full_uid=uid;scan_authority=current_authority;return 0;}
@@SCAN@@
static int msu_observed_track(struct msu_su_observed_provider *p,u32 uid) {(void)p;(void)uid;return 0;}
@@SYNC@@
@@WORK@@
static void run_worker(struct msu_su_observed_provider *p) {queue_pending=false;msu_observed_scan_work(&p->work.work);}
static struct msu_su_observed_provider reset(void) {
 scheduled=prepare_calls=commit_calls=cancel_calls=scan_calls=watch_calls=reload_calls=leases=0;
 current_authority=scan_authority=11;first_prepared_authority=last_prepared_authority=0;
 revoke_calls=refresh_calls=grant_reads=0;
 revoke_mode=mixed_scan_error=mixed_watch_error=0;revoke_uid=0;close_on_scan=absent_capture=false;pin_count=0;
 grant_error=-ENOENT;memset(diagnostics,0,sizeof(diagnostics));
 (void)current;(void)msu_runtime_layout_ready;
 queue_pending=false;queue_rearms=event_serial=last_scan_event=last_cancel_event=0;
 next_handle=100;first_handle=last_commit=last_cancel=0;cancel_error=commit_error=0;cancel_effects=0;
 struct msu_su_observed_provider p={0};p.count=1;p.uids[0].uid=10123;p.started=true;p.authority.read_grant=fixture_grant;return p;
}
static int checks,failures;
#define CHECK(x) do {++checks;if(!(x)){++failures;fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);}}while(0)
static void start_pending(struct msu_su_observed_provider *p) {
 leases=1;CHECK(msu_observed_publish(p,NULL,NULL,NULL)==-EINPROGRESS);
 CHECK(p->candidate==first_handle&&p->publication.commit.metadata_length==MAPLESU_EFFECT_PENDING);
 CHECK(scheduled==1&&queue_pending&&queue_rearms==1);
}
static int fixture_validate(void *context) {return context?*(int *)context:0;}
int main(void) {
 struct msu_su_observed_provider p;
 struct msu_su_observed_sync_receipt receipt;
 p=reset();active_provider=&p;revoke_mode=1;leases=1;
 CHECK(msu_su_observed_refresh(&p,10123)==-EINPROGRESS);
 CHECK(p.uids[0].dirty&&queue_pending&&queue_rearms==1&&p.candidate==0);
 CHECK(scan_calls==1&&revoke_calls==1&&refresh_calls==0);
 leases=0;run_worker(&p);CHECK(p.last_error==0&&!p.uids[0].dirty&&commit_calls==1&&!queue_pending);
 CHECK(scan_calls==2&&revoke_calls==2&&refresh_calls==1);
 CHECK(p.publication.commit.metadata_length==(MAPLESU_EFFECT_COMMITTED|MAPLESU_EFFECT_REFERENCE_DROPPED));
 p=reset();active_provider=&p;p.count=2;p.uids[1].uid=10124;revoke_mode=1;revoke_uid=10124;leases=1;mixed_scan_error=-EACCES;
 CHECK(msu_su_observed_sync(&p,0,fixture_validate,NULL,&receipt)==-EACCES);
 CHECK(receipt.scanned_uids==2&&receipt.failed_uid==10123&&receipt.revoke.inflight==0);
 CHECK(receipt.status==-EACCES&&(receipt.effects&MAPLESU_EFFECT_PENDING)&&receipt.revoke_status==0&&scan_calls==2);
 CHECK(p.uids[1].dirty&&queue_pending&&queue_rearms==1);
 leases=0;current_authority=22;run_worker(&p);
 CHECK(p.last_error==0&&!p.uids[1].dirty&&last_prepared_authority==22&&!queue_pending);
 p=reset();active_provider=&p;revoke_mode=2;leases=1;
 CHECK(msu_su_observed_refresh(&p,10123)==-EIO);CHECK(!queue_pending);
 p=reset();active_provider=&p;revoke_mode=3;leases=1;
 CHECK(msu_su_observed_refresh(&p,10123)==-EINPROGRESS);CHECK(!queue_pending);
 p=reset();active_provider=&p;revoke_mode=1;leases=1;p.uncertain=true;
 CHECK(msu_su_observed_refresh(&p,10123)==-EINPROGRESS);CHECK(!queue_pending);
 p=reset();active_provider=&p;revoke_mode=1;leases=1;p.closed=true;
 CHECK(msu_su_observed_refresh(&p,10123)==-ESHUTDOWN);CHECK(!queue_pending);
 p=reset();active_provider=&p;p.scan.held=true;
 CHECK(msu_su_observed_refresh(&p,10123)==-EINPROGRESS);CHECK(!queue_pending);p.scan.held=false;
 p=reset();active_provider=&p;revoke_mode=1;leases=1;close_on_scan=true;
 CHECK(msu_su_observed_refresh(&p,10123)==-EINPROGRESS);CHECK(!queue_pending&&p.closed);
 p=reset();active_provider=&p;revoke_mode=1;leases=1;int validation=-EINPROGRESS;
 CHECK(msu_su_observed_sync(&p,10123,fixture_validate,&validation,&receipt)==-EINPROGRESS);
 CHECK(!queue_pending&&!receipt.revoke_attempted);
 p=reset();active_provider=&p;CHECK(msu_su_observed_refresh(&p,10123)==0);CHECK(p.uids[0].pin&&!p.uids[0].dirty);
 revoke_mode=1;leases=1;CHECK(msu_su_observed_refresh(&p,10123)==-EINPROGRESS);CHECK(p.uids[0].dirty&&grant_reads==1);
 leases=0;run_worker(&p);CHECK(!p.uids[0].dirty&&grant_reads==2&&refresh_calls==2&&p.last_error==0);
 p=reset();active_provider=&p;start_pending(&p);leases=0;run_worker(&p);CHECK(p.candidate==0&&queue_pending);run_worker(&p);CHECK(p.last_error==0&&!queue_pending);
 p=reset();active_provider=&p;absent_capture=true;
 CHECK(msu_su_observed_refresh(&p,10123)==0);CHECK(revoke_calls==1&&!refresh_calls&&commit_calls==1&&p.uids[0].pin->count==0);
 p=reset();active_provider=&p;mixed_scan_error=-EPERM;u32 start_uid=10123;
 CHECK(msu_su_observed_start(&p,&start_uid,1)==0);
 CHECK(p.last_error==-EPERM&&p.uids[0].last_error==-EPERM&&revoke_calls==1&&!refresh_calls&&commit_calls==1);
 CHECK(strstr(diagnostics,"stage=source-capture")&&strstr(diagnostics,"stage=start-uid-errors")&&strstr(diagnostics,"final_error=0"));
 CHECK(strstr(diagnostics,"uid=10123")&&strstr(diagnostics,"source_error=-1")&&!p.unpublished);
 memset(diagnostics,0,sizeof(diagnostics));mixed_scan_error=-EPERM;
 CHECK(msu_su_observed_sync(&p,0,fixture_validate,NULL,&receipt)==-EPERM);
 CHECK(receipt.failed_uid==10123&&receipt.scanned_uids==1&&receipt.revoke_attempted&&!receipt.refresh_attempted);
 CHECK(receipt.status==-EPERM&&(receipt.effects&MAPLESU_EFFECT_PENDING)&&commit_calls==1&&revoke_calls==2);
 CHECK(strstr(diagnostics,"stage=source-capture")&&strstr(diagnostics,"stage=observed-sync-all"));
 p=reset();active_provider=&p;CHECK(msu_su_observed_refresh(&p,10123)==0);memset(diagnostics,0,sizeof(diagnostics));grant_error=-EPERM;
 CHECK(msu_su_observed_sync(&p,10123,fixture_validate,NULL,&receipt)==-EPERM);
 CHECK(receipt.revoke_attempted&&!receipt.refresh_attempted&&receipt.revoke_status==0&&grant_reads==1&&commit_calls==1);
 CHECK(strstr(diagnostics,"stage=authority-grant")&&strstr(diagnostics,"stage=source-revoke-detail")&&strstr(diagnostics,"source_error=-1"));
 p=reset();active_provider=&p;mixed_watch_error=-EACCES;
 CHECK(msu_su_observed_refresh(&p,10123)==-EACCES);CHECK(!scan_calls&&revoke_calls==1&&!refresh_calls);
 CHECK(strstr(diagnostics,"stage=source-watch")&&strstr(diagnostics,"source_error=-13"));
 CHECK(!strstr(diagnostics,"installation_id")&&!strstr(diagnostics,"candidate=")&&!strstr(diagnostics,"token="));
 printf("checks=%d failures=%d\n",checks,failures);return failures?1:0;
}
'''


def extract_function(text, name):
    match = re.search(r'^(?:static\s+)?[^;\n]*\b' + re.escape(name) +
                      r'\s*\([^;{]*\)\s*\{', text, re.M)
    if match is None:
        raise ValueError(f'Production function missing: {name}')
    opening = text.index('{', match.start())
    depth = 1
    end = opening + 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[match.start():end]


def render_fixture(source, gateway, suite):
    fixture = PUBLICATION_FIXTURE if suite == 'publication' else SCAN_FIXTURE
    fixture = (fixture.replace('@@MUTATIONS@@', '\n'.join(extract_function(source, name)
            for name in ('msu_observed_cancel', 'msu_observed_publish', 'msu_observed_publish_pending')))
        .replace('@@WORK@@', extract_function(source, 'msu_observed_scan_work'))
        .replace('@@GATEWAY@@', '\n'.join(extract_function(gateway, name)
            for name in ('msu_uid_kernel_result', 'msu_uid_gateway_cancel_kernel'))))
    if suite == 'scan':
        diagnostic = extract_function(source, 'msu_observed_uid_error') if 'msu_observed_uid_error(' in source else ''
        fixture = (fixture.replace('@@DIAGNOSTICS@@', diagnostic)
            .replace('@@SCAN@@', '\n'.join(extract_function(source, name) for name in
                ('msu_observed_scan_one', 'msu_observed_scan')))
            .replace('@@SYNC@@', '\n'.join(extract_function(source, name) for name in
                ('msu_observed_publication_effects', 'msu_observed_sync_all',
                 'msu_su_observed_sync', 'msu_su_observed_refresh', 'msu_su_observed_start'))))
    return fixture


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--gateway-source', type=Path)
    parser.add_argument('--out', '--output', type=Path, required=True)
    parser.add_argument('--cc', default=os.environ.get('BRIDGE_FIXTURE_CC') or shutil.which('gcc'))
    parser.add_argument('--suite', choices=('all', 'publication', 'scan'), default='all')
    parser.add_argument('--prepare-only', action='store_true')
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    source = args.source or args.root / 'runtime/ultra/identity/kernel/su_observed_install_source.c'
    gateway = args.gateway_source or args.root / 'runtime/ultra/identity/kernel/manager_uid_gateway.c'
    source_bytes, gateway_bytes = source.read_bytes(), gateway.read_bytes()
    result = dict(source=str(source), sourceSha256=hashlib.sha256(source_bytes).hexdigest(),
                  gatewaySource=str(gateway), gatewaySha256=hashlib.sha256(gateway_bytes).hexdigest(),
                  runnerSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  prepareOnly=args.prepare_only, suites=[],
                  scope='Complete production publication/cancel/worker/gateway-cancel in both suites; '
                        'scan suite additionally executes complete scan_one/scan/refresh/sync_all/sync/start/effects. '
                        'Protected authority, registry commit fences and workqueue use fixtures; no device acceptance.')
    exit_code = 0
    suites = ('publication', 'scan') if args.suite == 'all' else (args.suite,)
    for suite in suites:
        output = args.out / suite
        output.mkdir()
        fixture = output / 'fixture.c'
        fixture.write_text(render_fixture(source_bytes.decode('utf-8-sig'),
                                         gateway_bytes.decode('utf-8-sig'), suite), encoding='utf-8')
        record = dict(suite=suite, fixtureSha256=hashlib.sha256(fixture.read_bytes()).hexdigest())
        if not args.prepare_only:
            if not args.cc:
                raise RuntimeError('Host C compiler missing; pass --cc or BRIDGE_FIXTURE_CC')
            temporary = output / 'tmp'
            temporary.mkdir()
            environment = os.environ.copy()
            environment.update(TMP=str(temporary), TEMP=str(temporary), TMPDIR=str(temporary))
            environment['PATH'] = str(Path(args.cc).resolve().parent) + os.pathsep + environment['PATH']
            executable = output / ('fixture.exe' if os.name == 'nt' else 'fixture')
            command = [args.cc, '-std=c11', '-O0', '-Wall', '-Wextra', '-Werror', str(fixture), '-o', str(executable)]
            compiled = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=30)
            (output / 'compile.log').write_text(compiled.stdout + compiled.stderr, encoding='utf-8')
            record.update(command=command, compileExit=compiled.returncode)
            current_exit = compiled.returncode
            if current_exit == 0:
                checked = subprocess.run([str(executable)], env=environment, capture_output=True, text=True, timeout=15)
                (output / 'test.log').write_text(checked.stdout + checked.stderr, encoding='utf-8')
                record.update(testExit=checked.returncode, output=checked.stdout + checked.stderr)
                current_exit = checked.returncode
            if current_exit and not exit_code:
                exit_code = current_exit
        result['suites'].append(record)
    result.update(productionInputUnchanged=source.read_bytes() == source_bytes,
                  gatewayInputUnchanged=gateway.read_bytes() == gateway_bytes)
    (args.out / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result, indent=2))
    return exit_code


if __name__ == '__main__':
    raise SystemExit(run())
