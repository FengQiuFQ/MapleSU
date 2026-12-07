"""Page-accessor anchor decoder regression for the one-shot status backend.

Only `selinux_kernel_status_page` is inspected. The two prologue word sequences
are the real ones captured from kernel images the product supports (6.1 passes
`struct selinux_state *`, 6.6/6.12/6.18 read the global). The decoder reports the
same status-mutex offset and call shape the native function uses, and rejects a
prologue or address relation it cannot prove.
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
typedef unsigned int u32;
typedef unsigned long long u64;
#define CHECK(x) do { if(!(x)){fprintf(stderr,"CHECK line=%d: %s\n",__LINE__,#x);return 1;} } while(0)
#include "selinux_hide_abi.h"

/* 6.12 global state: adrp x19; add x19,x19,#0x530; add x0,x19,#8; bl mutex_lock */
static const u32 global_page[MSU_STATUS_ANCHOR_WORDS] = {
    0xd503233f, 0xa9be7bfd, 0xa9014ff4, 0x910003fd, 0xf000f933, 0x9114c273,
    0x91002260, 0x94000000, 0xf9400273, 0xb5000413, 0xd503201f, 0x5281b800,
    0x2a1f03e1, 0x2a1f03e2, 0xaa1f03e3, 0x97e1624d
};
/* 6.1 state argument: add x19,x0,#24; mov x20,x0; mov x0,x19; bl mutex_lock */
static const u32 argument_page[MSU_STATUS_ANCHOR_WORDS] = {
    0xd503233f, 0xa9bd7bfd, 0xf9000bf5, 0xa9024ff4, 0x910003fd, 0x91006013,
    0xaa0003f4, 0xaa1303e0, 0x94000000, 0xf9400a95, 0xb4000135, 0xaa1303e0,
    0x941d27cb, 0xaa1503e0, 0xa9424ff4, 0xf9400bf5
};

static void put_bl(u32 *code, unsigned index, unsigned long long from,
                   unsigned long long target)
{
    long long relative = (long long)(int)((target - (from + index * 4)) / 4);
    code[index] = 0x94000000u | (u32)(relative & 0x3ffffff);
}

int main(void)
{
    u32 code[MSU_STATUS_ANCHOR_WORDS];
    struct msu_selinux_anchors anchors;
    struct msu_selinux_layout layout;
    unsigned long long base = 0xffffffc080000000ULL;
    unsigned long long mutex = base + 0x1263e8cULL;
    unsigned long long page = base + 0x89f954ULL;
    unsigned long long state = base + 0x27c6520ULL;

    CHECK(msu_status_stock_sequence(0) == 0);
    CHECK(msu_status_stock_sequence(1) == 4);
    CHECK(msu_status_stock_sequence(7) == 4);

    /* 6.12: global accessor, real device text and address relation. */
    memset(&anchors, 0, sizeof(anchors));
    memcpy(code, global_page, sizeof(code));
    put_bl(code, 7, page, mutex);
    memcpy(anchors.page_code, code, sizeof(code));
    anchors.page_function = page;
    anchors.mutex_lock = mutex;
    anchors.state = state;
    CHECK(msu_status_layout_from_anchors(&anchors, 4096, &layout));
    CHECK(layout.status_lock == 24 && layout.status_page_abi == 0 &&
          layout.source == MSU_STATUS_RUNTIME_ANCHORS);
    CHECK(msu_status_layout_valid(&layout));
    /* Without the resolved state object the global offset cannot be proven. */
    anchors.state = 0;
    CHECK(!msu_status_layout_from_anchors(&anchors, 4096, &layout));

    /* 6.1: state argument, real device text. */
    memset(&anchors, 0, sizeof(anchors));
    memcpy(code, argument_page, sizeof(code));
    mutex = base + 0xfbfcacULL;
    page = base + 0x875e60ULL;
    put_bl(code, 8, page, mutex);
    memcpy(anchors.page_code, code, sizeof(code));
    anchors.page_function = page;
    anchors.mutex_lock = mutex;
    anchors.state = state;
    CHECK(msu_status_layout_from_anchors(&anchors, 4096, &layout));
    CHECK(layout.status_lock == 24 && layout.status_page_abi == 1);

    /* A call to a different function is not a status accessor prologue. */
    memcpy(code, argument_page, sizeof(code));
    put_bl(code, 8, page, mutex + 0x100);
    memcpy(anchors.page_code, code, sizeof(code));
    CHECK(!msu_status_layout_from_anchors(&anchors, 16512, &layout));
    /* A misaligned mutex offset is refused. */
    memcpy(code, argument_page, sizeof(code));
    code[5] = 0x91006413u;  /* add x19, x0, #25 */
    put_bl(code, 8, page, mutex);
    memcpy(anchors.page_code, code, sizeof(code));
    CHECK(!msu_status_layout_from_anchors(&anchors, 4096, &layout));
    /* An instruction outside the narrow decoder shape is refused. */
    memcpy(code, argument_page, sizeof(code));
    code[1] = 0x12345678u;
    memcpy(anchors.page_code, code, sizeof(code));
    CHECK(!msu_status_layout_from_anchors(&anchors, 4096, &layout));
    /* Missing accessor/mutex pointers are refused. */
    anchors.page_function = 0;
    CHECK(!msu_status_layout_from_anchors(&anchors, 4096, &layout));
    return 0;
}
"""


class PageAnchorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = host_compiler()
        if compiler is None:
            raise unittest.SkipTest("host compiler unavailable")
        cls.tmp = tempfile.TemporaryDirectory(prefix="msu-status-anchors-")
        cls.addClassCleanup(cls.tmp.cleanup)
        folder = Path(cls.tmp.name)
        source = folder / "anchors.c"
        source.write_text(HARNESS, encoding="utf-8")
        binary = folder / ("anchors.exe" if os.name == "nt" else "anchors")
        result = subprocess.run(
            [str(compiler), "-std=c11", "-I", str(ROOT / "jailbreak-providers/root-loader"),
             str(source), "-o", str(binary)],
            capture_output=True, text=True)
        if result.returncode:
            raise AssertionError(result.stderr)
        cls.binary = binary

    def test_real_page_prologues_and_rejections(self):
        result = subprocess.run([str(self.binary)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
