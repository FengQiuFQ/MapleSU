"""Compile the production one-shot status backend and drive the real control path.

The production header is included unchanged. L3's process-context control
listener is the only caller: the harness invokes the exact `maplesu_status_control`
entry with a kernel-boundary fixture, in the same context the policy probe
redirect gives it (normal syscall context). No kprobe is installed by the status
header, so the fixture provides no kprobe callbacks at all.

The invariant: the sequence is normalized exactly once, in process context,
under the real status mutex, to the detector's stock-initial pair; version,
enforcing, policyload and deny_unknown are never written; both switch states see
the same page.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "jailbreak-providers/dirtyfrag/tests"))
from test_l3_arm import host_compiler

HARNESS = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
typedef unsigned char u8;
typedef unsigned int u32;
typedef uint64_t u64;
typedef uintptr_t uptr;
#define MAPLESU_NULL ((void*)0)
#define MAPLESU_NOCFI
#define MAPLESU_L3_STATUS_VIEW 1
#define MAPLESU_ENOSYS 38
#define MAPLESU_TAG "test: "
struct kprobe;
struct pt_regs;
struct maplesu_pt_regs { u64 regs[31]; u64 sp,pc,pstate; };
#define CHECK(x) do { if(!(x)){fprintf(stderr,"CHECK line=%d: %s\n",__LINE__,#x);abort();} } while(0)
static unsigned char state[256];
static void *maplesu_selinux = state;
char __this_module[1];
static unsigned uid, marked = 1;
static unsigned maps, unmaps, locks, unlocks, page_calls;
static int fail_map;
static unsigned expected_lock = 24;
static unsigned char page_bytes[65536];

static uptr maplesu_current_task(void){return 1;}
static int maplesu_root_subject(uptr t){(void)t;return uid==0&&marked;}
static void _printk(const char*f,...){(void)f;}
static uptr page_global(void){page_calls++;return (uptr)page_bytes;}
static uptr page_state(void *s){(void)s;page_calls++;return (uptr)page_bytes;}
static void *map_ram(void *pages,unsigned count,int node){
 CHECK(count==1&&node==-1&&pages!=NULL);
 maps++;
 return fail_map?NULL:*(void**)pages;
}
static void unmap_ram(void *a,unsigned n){(void)a;(void)n;unmaps++;}
static long cp(void *to,const void *from,unsigned long n){memcpy(to,from,n);return 0;}
static void lock_mutex(void *p){CHECK((uptr)p==(uptr)state+expected_lock);locks++;}
static void unlock_mutex(void *p){CHECK((uptr)p==(uptr)state+expected_lock);unlocks++;}
/* The production init resolves these names; this harness starts at the verified
 * install seam and binds the same stubs itself. */
static uptr maplesu_sym(const char *n){(void)n;return 0;}
#include "maplesu_selinux_hide.h"

static struct msu_selinux_status *page(void){return (struct msu_selinux_status*)page_bytes;}
static void set_page(unsigned v,unsigned s,unsigned e,unsigned p,unsigned d)
{
 struct msu_selinux_status *x=page();
 x->version=v;x->sequence=s;x->enforcing=e;x->policyload=p;x->deny_unknown=d;
}
static void setup(unsigned abi)
{
 struct msu_selinux_layout layout;
 memset(&layout,0,sizeof(layout));
 layout.source=MSU_STATUS_RUNTIME_ANCHORS;
 layout.status_lock=expected_lock;
 layout.page_bytes=4096;
 layout.status_page_abi=abi;
 maplesu_status_page_function=(uptr)(abi?(void*)page_state:(void*)page_global);
 maplesu_vm_map_ram=(void*)map_ram;
 maplesu_vm_unmap_ram=(void*)unmap_ram;
 maplesu_copy_from_nofault=(void*)cp;
 maplesu_copy_to_nofault=(void*)cp;
 maplesu_status_mutex_lock=(void*)lock_mutex;
 maplesu_status_mutex_unlock=(void*)unlock_mutex;
 maplesu_status_install(&layout);
}
static void init_packet(struct msu_selinux_hide *p,unsigned requested)
{
 memset(p,0,sizeof(*p));
 p->version=MSU_STATUS_VERSION;
 p->command=MSU_STATUS_INITIALIZE;
 p->requested=requested;
 p->layout=(struct msu_selinux_layout){MSU_STATUS_RUNTIME_BTF,256,24,48,4096,maplesu_status_layout.status_page_abi};
 p->baseline_kind=MSU_STATUS_BASELINE_DEFAULT;
 p->allow_default=1;
}
static void query_packet(struct msu_selinux_hide *p)
{
 memset(p,0,sizeof(*p));
 p->version=MSU_STATUS_VERSION;
 p->command=MSU_STATUS_QUERY;
}
static void print_page(void)
{
 struct msu_selinux_status *x=page();
 printf("PAGE %u %u %u %u %u\n",x->version,x->sequence,x->enforcing,x->policyload,x->deny_unknown);
}
int main(int argc,char**argv)
{
 const char *c=argc>1?argv[1]:"window-leftover";
 struct msu_selinux_hide p;
 if(!strcmp(c,"init-no-touch")){
  setup(0);
  CHECK(page_calls==0&&maps==0&&locks==0);
  CHECK(maplesu_status_available==1);
  print_page();
  return 0;
 }
 if(!strcmp(c,"window-leftover")){
  setup(0);
  set_page(1,5,0,1,1);           /* window still open when the module loads */
  init_packet(&p,1);
  CHECK(maplesu_status_control((uptr)&p)==0);
  CHECK(p.acknowledged==MSU_STATUS_ACK&&p.result==-11);
  CHECK(page()->sequence==5&&page()->enforcing==0&&!p.initialized);
  page()->enforcing=1;            /* the helper restored enforcing */
  init_packet(&p,1);
  CHECK(maplesu_status_control((uptr)&p)==0);
  CHECK(p.acknowledged==MSU_STATUS_ACK&&p.result==0&&p.initialized&&p.effective);
  CHECK(page()->sequence==4&&page()->enforcing==1);
  /* exactly once: a second explicit normalization writes nothing */
  init_packet(&p,1);
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==0&&page()->sequence==4);
  CHECK(page()->version==1&&page()->policyload==1&&page()->deny_unknown==1);
  print_page();
  return 0;
 }
 if(!strcmp(c,"stock")){
  setup(0);
  set_page(1,4,1,1,1);
  init_packet(&p,1);
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==0&&p.initialized);
  CHECK(page()->sequence==4&&page()->enforcing==1&&page()->policyload==1);
  print_page();
  return 0;
 }
 if(!strcmp(c,"legacy")){
  setup(0);
  set_page(1,3,1,0,1);           /* late-created page: policy counter absent */
  init_packet(&p,0);
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==0);
  CHECK(page()->sequence==0&&page()->policyload==0&&page()->enforcing==1);
  print_page();
  return 0;
 }
 if(!strcmp(c,"snapshot")){
  setup(0);
  set_page(1,6,1,1,1);
  init_packet(&p,1);
  p.baseline=(struct msu_selinux_status){1,4,1,1,1};
  p.baseline_kind=MSU_STATUS_BASELINE_SNAPSHOT;
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==0);
  CHECK(page()->sequence==4&&page()->policyload==1);
  print_page();
  return 0;
 }
 if(!strcmp(c,"snapshot-mismatch")){
  setup(0);
  set_page(1,6,1,1,1);
  init_packet(&p,1);
  p.baseline=(struct msu_selinux_status){1,4,1,2,1};
  p.baseline_kind=MSU_STATUS_BASELINE_SNAPSHOT;
  p.allow_default=0;
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==-22&&!p.initialized);
  CHECK(page()->sequence==6);
  {
   struct msu_selinux_hide retry;
   init_packet(&retry,1);
   retry.baseline=(struct msu_selinux_status){1,4,1,2,1};
   retry.baseline_kind=MSU_STATUS_BASELINE_SNAPSHOT;
   retry.allow_default=1;
   CHECK(maplesu_status_control((uptr)&retry)==0&&retry.result==0&&page()->sequence==4);
  }
  print_page();
  return 0;
 }
 if(!strcmp(c,"window")){
  setup(0);
  set_page(1,8,1,1,1);
  init_packet(&p,1);
  p.baseline=(struct msu_selinux_status){1,4,1,1,1};
  p.window_end=(struct msu_selinux_status){1,6,1,1,1};
  p.baseline_kind=MSU_STATUS_BASELINE_WINDOW;
  p.restore_from=0;p.restore_to=1;
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==0);
  CHECK(page()->sequence==4);
  print_page();
  return 0;
 }
 if(!strcmp(c,"bad-layout")){
  setup(0);
  set_page(1,6,1,1,1);
  init_packet(&p,1);
  p.layout.status_page_abi=1;
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==-22&&maps==0);
  init_packet(&p,1);
  p.layout.page_bytes=1234;
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==-22);
  init_packet(&p,1);
  p.layout.status_lock=32;
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==-22);
  CHECK(page()->sequence==6&&maps==0);
  return 0;
 }
 if(!strcmp(c,"non-root")){
  setup(0);
  set_page(1,6,1,1,1);
  init_packet(&p,1);
  uid=10123;
  CHECK(maplesu_status_control((uptr)&p)==-1&&!p.acknowledged);
  CHECK(page()->sequence==6&&maps==0);
  return 0;
 }
 if(!strcmp(c,"query-set")){
  setup(0);
  set_page(1,4,1,1,1);
  query_packet(&p);
  CHECK(maplesu_status_control((uptr)&p)==0&&p.available&&!p.initialized);
  init_packet(&p,1);
  CHECK(maplesu_status_control((uptr)&p)==0&&p.initialized&&p.effective);
  p.command=MSU_STATUS_SET;p.requested=0;p.acknowledged=0;
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==0&&!p.effective);
  CHECK(page()->sequence==4);
  p.command=MSU_STATUS_SET;p.requested=1;p.acknowledged=0;
  CHECK(maplesu_status_control((uptr)&p)==0&&p.effective);
  CHECK(page()->sequence==4&&page()->enforcing==1&&page()->policyload==1);
  print_page();
  return 0;
 }
 if(!strcmp(c,"settle-stock")){
  setup(0);
  set_page(1,6,1,1,1);
  maplesu_status_settle();
  CHECK(page()->sequence==4);
  print_page();
  return 0;
 }
 if(!strcmp(c,"settle")){
  setup(0);
  set_page(1,6,1,1,1);
  maplesu_status_settle();
  CHECK(page()->sequence==4&&maps==1);
  set_page(1,5,1,1,1);           /* a later stray notification must not be masked */
  maplesu_status_settle();
  CHECK(page()->sequence==5);
  print_page();
  return 0;
 }
 if(!strcmp(c,"settle-window")){
  setup(0);
  set_page(1,5,0,1,1);
  maplesu_status_settle();
  CHECK(page()->sequence==5&&page()->enforcing==0);
  CHECK(maplesu_status_settled==0);
  return 0;
 }
 if(!strcmp(c,"abi-argument")){
  setup(1);
  set_page(1,6,1,1,1);
  init_packet(&p,1);
  CHECK(maplesu_status_control((uptr)&p)==0&&p.result==0);
  CHECK(page()->sequence==4);
  print_page();
  return 0;
 }
 fprintf(stderr,"unknown case %s\n",c);
 return 2;
}
"""

NONE_HARNESS = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef unsigned char u8;
typedef unsigned int u32;
typedef uint64_t u64;
typedef uintptr_t uptr;
#define MAPLESU_NULL ((void*)0)
#define MAPLESU_NOCFI
#define MAPLESU_L3_STATUS_VIEW 0
#define MAPLESU_ENOSYS 38
#define MAPLESU_TAG "test: "
struct kprobe; struct pt_regs;
struct maplesu_pt_regs { u64 regs[31]; u64 sp,pc,pstate; };
static void *maplesu_selinux = 0;
char __this_module[1];
static unsigned char page_bytes[64];
static uptr maplesu_sym(const char *n){(void)n;return 0;}
static void _printk(const char*f,...){(void)f;}
static uptr maplesu_current_task(void){return 1;}
static int maplesu_root_subject(uptr t){(void)t;return 1;}
#include "maplesu_selinux_hide.h"
int main(void)
{
 struct maplesu_pt_regs args;
 memset(&args,0,sizeof(args));
 args.regs[0]=4;args.regs[1]=MSU_STATUS_OP;
 args.regs[2]=MSU_STATUS_TAG_LO;args.regs[3]=MSU_STATUS_TAG_HI;
 if(maplesu_status_matches(&args)) return 1;
 if(maplesu_status_control((uptr)&args)!=-38) return 2;
 maplesu_status_settle();
 maplesu_status_init();
 maplesu_status_cleanup();
 (void)page_bytes;
 return 0;
}
"""


def build(source, define=None, prefix="msu-status-oneshot-"):
    compiler = host_compiler()
    if compiler is None:
        raise unittest.SkipTest("host compiler unavailable")
    tmp = tempfile.TemporaryDirectory(prefix=prefix)
    folder = Path(tmp.name)
    path = folder / "status.c"
    path.write_text(source, encoding="utf-8")
    binary = folder / ("status.exe" if os.name == "nt" else "status")
    result = subprocess.run(
        [str(compiler), "-std=c11", "-Wno-unused-function",
         "-I", str(ROOT / "jailbreak-providers/root-loader/module"),
         str(path), "-o", str(binary)],
        capture_output=True, text=True)
    if result.returncode:
        tmp.cleanup()
        raise AssertionError(result.stderr)
    return binary, tmp


class OneShotStatusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary, cls.tmp = build(HARNESS)
        cls.addClassCleanup(cls.tmp.cleanup)

    def run_case(self, case):
        result = subprocess.run([str(self.binary), case], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def page_of(self, case):
        stdout = self.run_case(case)
        for line in stdout.splitlines():
            if line.startswith("PAGE "):
                return [int(value) for value in line.split()[1:]]
        if case in ("bad-layout", "non-root", "settle-window"):
            return None
        raise AssertionError("no PAGE line for " + case + ":\n" + stdout)

    def test_module_init_touches_no_page_and_installs_no_hook(self):
        # init-no-touch: no page accessor, no mapping, no mutex before a control op
        self.run_case("init-no-touch")

    def test_window_leftover_is_normalized_exactly_once(self):
        # 5 (odd, window-owned) -> 4 after the enforcing restore; fields preserved
        self.assertEqual([1, 4, 1, 1, 1], self.page_of("window-leftover"))

    def test_stock_page_is_not_written(self):
        self.assertEqual([1, 4, 1, 1, 1], self.page_of("stock"))

    def test_legacy_page_uses_the_unloaded_stock_counter(self):
        self.assertEqual([1, 0, 1, 0, 1], self.page_of("legacy"))

    def test_exact_snapshot_and_window_baselines(self):
        self.assertEqual([1, 4, 1, 1, 1], self.page_of("snapshot"))
        self.assertEqual([1, 4, 1, 1, 1], self.page_of("window"))

    def test_invalid_baseline_or_layout_fails_closed(self):
        self.run_case("snapshot-mismatch")
        self.run_case("bad-layout")
        self.run_case("non-root")

    def test_query_and_both_switch_states_share_one_page(self):
        self.assertEqual([1, 4, 1, 1, 1], self.page_of("query-set"))

    def test_opportunistic_settle_is_one_shot_and_defers_open_windows(self):
        # settle: 6 -> 4 once, then a later stray value 5 is NOT masked
        self.assertEqual([1, 5, 1, 1, 1], self.page_of("settle"))
        self.run_case("settle-window")

    def test_state_argument_abi(self):
        self.assertEqual([1, 4, 1, 1, 1], self.page_of("abi-argument"))


class DiagnosticNoneBuildTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary, cls.tmp = build(NONE_HARNESS, prefix="msu-status-none-")
        cls.addClassCleanup(cls.tmp.cleanup)

    def test_status_path_is_compiled_out(self):
        result = subprocess.run([str(self.binary)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
