#!/usr/bin/env python3
"""Host test: the delivered client's endpoint-vs-kernel kill-resilience decision.

Three layers are checked, from the wire byte up:

  1. `classify_endpoint_reply` is driven with every byte the bootstrap can send.
     Only 'X' (endpoint unreachable) may reach the kernel fallback; 'D' (the
     endpoint's authoritative SecurityException refusal) and 'U' (a non-security
     endpoint failure) are final. This is the property that keeps a live Manager's
     decision from being overruled by the boot-scoped allowlist.
  2. `request_kernel_direct_root` is driven against a fake `prctl`/`getuid`
     boundary: identity guards, exact ABI arguments, no token, and the rule that
     success is the credential (`getuid()==0`) and never the syscall return value.
  3. Source-shape assertions tie the decision to `su_main.cpp` and
     `NativeSuBootstrap.java`: the fallback is only after the endpoint switch, the
     'X' byte is only written by the discovery failure in the bootstrap, and the
     ABI constants agree across the client header, the kernel source and the
     builder table.

No device, no Binder and no kernel are involved; the device acceptance items are
in DEVICE-RUNBOOK.md.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLIENT = ROOT / 'runtime/src/su_main.cpp'
CLIENT_ABI = ROOT / 'runtime/src/l3_su_abi.h'
BOOTSTRAP = ROOT / 'manager/src/main/java/dev/maplesu/manager/runtime/NativeSuBootstrap.java'
L3_SOURCE = ROOT / 'jailbreak-providers/root-loader/module/maplesu_l3.c'
JNI_SOURCE = ROOT / 'manager/src/main/cpp/maplesu_su.c'
START = '/* MSU_KILL_RESILIENCE_BLOCK_START'
END = '/* MSU_KILL_RESILIENCE_BLOCK_END */'

sys.path.insert(0, str(ROOT / 'jailbreak-providers/dirtyfrag/tests'))
sys.path.insert(0, str(ROOT / 'jailbreak-providers/root-loader'))
from test_l3_arm import host_compiler, c_define        # noqa: E402
import build_root_module as builder                    # noqa: E402

FIXTURE = r"""
#include <cstdint>
#include <cstdarg>
#include <cstdio>
#include <cstring>

#include "l3_su_abi.h"

static unsigned long fake_uid = 10123u;
static unsigned long fake_euid = 10123u;
static int fake_prctl_result = -1;
static bool fake_grant = false;
static bool fake_partial_grant = false;
static unsigned prctl_calls = 0;
static std::uintptr_t last_args[5];
/* The op-6 claim write (the kernel writes the recorded application uid into the
 * user pointer in arg5); 0 means "no record". */
static unsigned fake_claim_origin = 0u;
static bool fail_setresgid = false;
static bool fail_setresuid = false;

extern "C" int prctl(int option, ...) {
    va_list arguments;
    va_start(arguments, option);
    last_args[0] = static_cast<std::uintptr_t>(option);
    for (int index = 1; index < 4; ++index)
        last_args[index] = va_arg(arguments, unsigned long);
    /* The 5th argument carries the op-6 user pointer; it is pointer-width in both
     * the LP64 production client and this LLP64 host fixture (L3PrctlWord). */
    last_args[4] = static_cast<std::uintptr_t>(va_arg(arguments, maplesu::L3PrctlWord));
    va_end(arguments);
    ++prctl_calls;
    if (option == static_cast<int>(maplesu::L3_PRCTL_OPTION) &&
        last_args[1] == static_cast<unsigned long>(maplesu::L3_OP_CLAIM_ORIGIN) &&
        last_args[2] == static_cast<unsigned long>(maplesu::L3_ORIGIN_TAG_LO) &&
        last_args[3] == static_cast<unsigned long>(maplesu::L3_ORIGIN_TAG_HI)) {
        if (fake_claim_origin && last_args[4])
            *reinterpret_cast<unsigned int *>(static_cast<uintptr_t>(last_args[4])) =
                fake_claim_origin;
        return fake_prctl_result;
    }
    if (fake_grant) {
        fake_uid = 0u;
        fake_euid = 0u;
    } else if (fake_partial_grant) {
        fake_uid = 0u;      /* real uid changed, effective did not: no grant */
    }
    return fake_prctl_result;
}
extern "C" unsigned int getuid(void) { return static_cast<unsigned int>(fake_uid); }
extern "C" unsigned int geteuid(void) { return static_cast<unsigned int>(fake_euid); }
/* The escape restore path; the kernel call is modeled by the fixture's uid pair. */
extern "C" int setresgid(unsigned int, unsigned int, unsigned int) {
    return fail_setresgid ? -1 : 0;
}
extern "C" int setresuid(unsigned int real, unsigned int effective, unsigned int) {
    if (fail_setresuid) return -1;
    fake_uid = real;
    fake_euid = effective;
    return 0;
}

#include "kill_resilience_block.inc"

static unsigned checks, failures;
#define CHECK(value) do { ++checks; if (!(value)) { ++failures; \
    std::fprintf(stderr, "line %d: %s\n", __LINE__, #value); } } while (0)

static void reset(unsigned long uid, unsigned long euid) {
    fake_uid = uid; fake_euid = euid;
    fake_grant = false; fake_partial_grant = false;
    fake_prctl_result = -1;
    prctl_calls = 0;
    fake_claim_origin = 0u;
    fail_setresgid = false;
    fail_setresuid = false;
    std::memset(last_args, 0, sizeof last_args);
}

static maplesu::AppSuAdmission admit(void) {
    return maplesu::request_kernel_direct_root(
        static_cast<unsigned>(fake_uid), static_cast<unsigned>(fake_euid));
}

int main(void) {
    using maplesu::EndpointReply;

    /* 1. Every endpoint byte maps to exactly one action; only X is a fallback. */
    CHECK(maplesu::classify_endpoint_reply('R') == EndpointReply::Ready);
    CHECK(maplesu::classify_endpoint_reply('D') == EndpointReply::Denied);
    CHECK(maplesu::classify_endpoint_reply('X') == EndpointReply::Unavailable);
    CHECK(maplesu::classify_endpoint_reply('U') == EndpointReply::Broken);
    CHECK(maplesu::classify_endpoint_reply('E') == EndpointReply::Broken);
    CHECK(maplesu::classify_endpoint_reply('\0') == EndpointReply::Broken);
    CHECK(maplesu::classify_endpoint_reply('X') != EndpointReply::Denied);
    CHECK(maplesu::classify_endpoint_reply('D') != EndpointReply::Unavailable);
    CHECK(maplesu::classify_endpoint_reply('U') != EndpointReply::Unavailable);

    /* 2. Non-application identities are refused before the prctl call. */
    reset(0u, 0u);
    CHECK(admit() == maplesu::AppSuAdmission::NotAnApplication);
    CHECK(prctl_calls == 0);
    reset(1000u, 1000u);
    CHECK(admit() == maplesu::AppSuAdmission::NotAnApplication);
    CHECK(prctl_calls == 0);
    reset(9999u, 9999u);
    CHECK(admit() == maplesu::AppSuAdmission::NotAnApplication);
    CHECK(prctl_calls == 0);
    reset(100000u, 100000u);
    CHECK(admit() == maplesu::AppSuAdmission::NotAnApplication);
    CHECK(prctl_calls == 0);
    reset(10123u, 10124u);
    CHECK(admit() == maplesu::AppSuAdmission::NotAnApplication);
    CHECK(prctl_calls == 0);

    /* 3. An app uid asks with exactly the ABI v3 op-5 arguments. */
    reset(10123u, 10123u);
    fake_grant = true;
    CHECK(admit() == maplesu::AppSuAdmission::Granted);
    CHECK(prctl_calls == 1);
    CHECK(last_args[0] == static_cast<unsigned long>(maplesu::L3_PRCTL_OPTION));
    CHECK(last_args[1] == static_cast<unsigned long>(maplesu::L3_OP_APP_SU));
    CHECK(last_args[2] == static_cast<unsigned long>(maplesu::L3_APP_SU_TAG_LO));
    CHECK(last_args[3] == static_cast<unsigned long>(maplesu::L3_APP_SU_TAG_HI));
    CHECK(last_args[4] == 0u);
    CHECK(maplesu::L3_PRCTL_OPTION == 4);         /* PR_SET_DUMPABLE */
    CHECK(maplesu::L3_OP_APP_SU == 5);
    CHECK(maplesu::L3_APP_SU_TAG_LO == 0x53555041u);
    CHECK(maplesu::L3_APP_SU_TAG_HI == 0x4d535533u);
    CHECK(maplesu::L3_APP_UID_MIN == 10000u);
    CHECK(maplesu::L3_APP_UID_MAX == 100000u);
    CHECK(maplesu::L3_ABI_VERSION == 4u);

    /* 4. The boundary uids are still applications and are decided by the kernel. */
    reset(10000u, 10000u);
    fake_grant = true;
    CHECK(admit() == maplesu::AppSuAdmission::Granted);
    CHECK(prctl_calls == 1);
    reset(99999u, 99999u);
    fake_grant = true;
    CHECK(admit() == maplesu::AppSuAdmission::Granted);

    /* 5. A refusal is a refusal, whatever prctl returned: the credential is the proof. */
    reset(10123u, 10123u);
    fake_prctl_result = 0;                        /* "success" with no credential */
    CHECK(admit() == maplesu::AppSuAdmission::Refused);
    CHECK(prctl_calls == 1);
    reset(10123u, 10123u);
    fake_prctl_result = -22;                      /* EINVAL is the ABI's expected answer */
    fake_grant = true;
    CHECK(admit() == maplesu::AppSuAdmission::Granted);
    CHECK(prctl_calls == 1);
    /* Half a credential (real uid only) is not a grant. */
    reset(10123u, 10123u);
    fake_partial_grant = true;
    CHECK(admit() == maplesu::AppSuAdmission::Refused);

    /* 6. The KSU pre-exec escape claim (ABI v4 op 6): the kernel writes the
     * recorded application uid only for the escaped task, so success is the
     * written value - prctl's -EINVAL is the expected syscall answer. */
    CHECK(maplesu::L3_ABI_VERSION == 4u);
    CHECK(maplesu::L3_OP_CLAIM_ORIGIN == 6u);
    CHECK(maplesu::L3_ORIGIN_TAG_LO == 0x4f524947u);
    CHECK(maplesu::L3_ORIGIN_TAG_HI == 0x2d33554du);
    {
        unsigned origin = 0;
        reset(0u, 0u);
        fake_claim_origin = 10123u;
        CHECK(maplesu::claim_kernel_escape_origin(origin));
        CHECK(origin == 10123u);
        CHECK(prctl_calls == 1);
        CHECK(last_args[0] == static_cast<unsigned long>(maplesu::L3_PRCTL_OPTION));
        CHECK(last_args[1] == static_cast<unsigned long>(maplesu::L3_OP_CLAIM_ORIGIN));
        CHECK(last_args[2] == static_cast<unsigned long>(maplesu::L3_ORIGIN_TAG_LO));
        CHECK(last_args[3] == static_cast<unsigned long>(maplesu::L3_ORIGIN_TAG_HI));
        CHECK(last_args[4] != 0u);           /* the kernel's one user write */
    }
    /* No record (ordinary root process, an old module, an ungranted caller):
     * nothing is written and the claim is refused. */
    {
        unsigned origin = 0;
        reset(0u, 0u);
        CHECK(!maplesu::claim_kernel_escape_origin(origin));
        CHECK(origin == 0u);
        /* A written value outside the application range is not a caller uid. */
        fake_claim_origin = 0u;             /* root is not an application uid */
        CHECK(!maplesu::claim_kernel_escape_origin(origin));
        fake_claim_origin = 100000u;        /* above the ABI range */
        CHECK(!maplesu::claim_kernel_escape_origin(origin));
        fake_claim_origin = 0u;
    }

    /* 7. Restoring the escaped client's application identity: gid first (the
     * capability is dropped with the uid), then the uid pair; a failure on either
     * step is reported and leaves the caller fail-closed. */
    reset(0u, 0u);
    CHECK(maplesu::restore_application_identity(10123u));
    CHECK(getuid() == 10123u && geteuid() == 10123u);
    reset(0u, 0u);
    fail_setresgid = true;
    CHECK(!maplesu::restore_application_identity(10123u));
    CHECK(getuid() == 0u && geteuid() == 0u);   /* the uid was never touched */
    reset(0u, 0u);
    fail_setresuid = true;
    CHECK(!maplesu::restore_application_identity(10123u));

    std::printf("{\"checks\":%u,\"failures\":%u}\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
"""


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


class ClientKillResilienceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.base = Path(cls.tmp.name)
        source = CLIENT.read_text(encoding='utf-8')
        start = source.index(START)
        end = source.index(END) + len(END)
        cls.block = source[start:end]
        (cls.base / 'kill_resilience_block.inc').write_text(cls.block + '\n',
                                                             encoding='utf-8')
        shutil.copyfile(CLIENT_ABI, cls.base / 'l3_su_abi.h')
        (cls.base / 'fixture.cpp').write_text(FIXTURE, encoding='utf-8')
        cls.client_text = source
        cls.cc = host_compiler()
        if cls.cc is None:
            raise unittest.SkipTest('host C compiler missing')
        os.environ['PATH'] = str(cls.cc.parent) + os.pathsep + os.environ.get('PATH', '')
        # The block is C++ but uses no C++-standard headers beyond the C ones, so
        # build it with the matching C++ driver of whichever host compiler the
        # repository resolves (llvm-mingw clang or an MSYS gcc).
        name = str(cls.cc)
        candidates = [
            Path(name.replace('gcc.exe', 'g++.exe')),
            Path(name.replace('-clang.exe', '-clang++.exe')),
            Path(name.replace('clang.exe', 'clang++.exe')),
        ]
        cxx = next((candidate for candidate in candidates if candidate.is_file()), None)
        if cxx is None:
            raise unittest.SkipTest('host C++ compiler missing next to ' + name)
        cls.binary = cls.base / ('client-decision.exe' if os.name == 'nt' else 'client-decision')
        command = [str(cxx), '-std=c++20', '-Wall', '-Wextra', '-Werror',
                   '-I' + str(cls.base), str(cls.base / 'fixture.cpp'),
                   '-o', str(cls.binary)]
        compiled = subprocess.run(command, capture_output=True, text=True, timeout=180)
        if compiled.returncode:
            raise AssertionError((compiled.stdout or '') + (compiled.stderr or ''))
        cls.result = subprocess.run([str(cls.binary)], capture_output=True,
                                    text=True, timeout=120)
        cls.receipt = json.loads(cls.result.stdout.strip().splitlines()[-1])
        (cls.base / 'RESULT.json').write_text(json.dumps({
            'schema': 'maplesu-su-client-kill-resilience-host-v1',
            'blockSha256': __import__('hashlib').sha256(
                cls.block.encode('utf-8')).hexdigest(),
            'exit': cls.result.returncode,
            'stdout': cls.result.stdout, 'stderr': cls.result.stderr,
            'checks': cls.receipt,
        }, indent=2) + '\n', encoding='utf-8')

    def test_decision_matrix_passes(self):
        self.assertEqual(self.result.returncode, 0, self.result.stdout + self.result.stderr)
        self.assertEqual(self.receipt['failures'], 0)
        self.assertGreaterEqual(self.receipt['checks'], 40)

    def test_fallback_block_carries_no_token_or_exec(self):
        code = strip_comments(self.block)
        lowered = code.lower()
        for needle in ('token', 'sutoken', 'secret', 'nonce'):
            self.assertNotIn(needle, lowered,
                             'the kernel-direct request must carry no secret')
        # It only asks for credentials; execution stays in the existing root path.
        for needle in ('execv(', 'execl(', 'system(', 'fork('):
            self.assertNotIn(needle, code)

    def test_endpoint_refusal_is_authoritative_before_the_fallback(self):
        source = self.client_text
        denied = source.index('case maplesu::EndpointReply::Denied:')
        denied_body = source[denied:denied + 400]
        self.assertIn('return fail("request denied", 77);', denied_body,
                      'a live endpoint denial must return before any kernel call')
        broken = source.index('case maplesu::EndpointReply::Broken:')
        self.assertIn('return fail("runtime unavailable");',
                      source[broken:broken + 400],
                      'a non-security endpoint failure must fail closed')
        fallback = source.index('request_kernel_direct_root(caller_uid')
        self.assertLess(denied, fallback)
        self.assertLess(broken, fallback)
        self.assertEqual(source.count('request_kernel_direct_root(caller_uid'), 1,
                         'exactly one kernel-direct call site')
        # The fallback happens after the endpoint transport scope closes.
        self.assertLess(source.index('if (!bootstrap.start('),
                        source.index('request_kernel_direct_root(caller_uid'))

    def test_bootstrap_only_reports_endpoint_unavailability_as_x(self):
        bootstrap = BOOTSTRAP.read_text(encoding='utf-8')
        # 'X' is only written by the pre-request bootstrap catch, and it is separate
        # from the session-path classification ('D' security, 'U' other). Everything
        # in that catch runs before the request is read, so a failure there means no
        # request was sent and no authoritative decision exists.
        self.assertEqual(bootstrap.count("writeByte('X')"), 1)
        pre_request_catch = bootstrap.index('catch (Exception | LinkageError unavailable)')
        x_at = bootstrap.index("writeByte('X')")
        self.assertGreater(x_at, pre_request_catch)
        section = bootstrap[pre_request_catch - 1600:pre_request_catch]
        self.assertIn('discover(callerUid)', section)
        self.assertIn('System.load(args[5])', section)
        # The catch sits before the request is read: no byte was consumed/sent when
        # it fires, which is exactly what makes the kernel fallback safe.
        self.assertLess(pre_request_catch, bootstrap.index('input.readInt()'))
        self.assertIn("error instanceof SecurityException ? 'D' : 'U'", bootstrap)
        # A re-discovery after the classification would defeat the point.
        self.assertEqual(bootstrap.count('discover(callerUid)'), 1)

    def test_client_abi_agrees_with_kernel_and_builder(self):
        abi = CLIENT_ABI.read_text(encoding='utf-8')
        kernel = strip_comments(L3_SOURCE.read_text(encoding='utf-8'))
        jni = JNI_SOURCE.read_text(encoding='utf-8')
        expected = builder.L3_ABI
        client_values = {
            'option': int(re.search(r'L3_PRCTL_OPTION\s*=\s*(\d+)', abi).group(1)),
            'op': int(re.search(r'L3_OP_APP_SU\s*=\s*(\d+)u', abi).group(1)),
            'tagLo': int(re.search(r'L3_APP_SU_TAG_LO\s*=\s*(0x[0-9a-fA-F]+)u',
                                   abi).group(1), 16),
            'tagHi': int(re.search(r'L3_APP_SU_TAG_HI\s*=\s*(0x[0-9a-fA-F]+)u',
                                   abi).group(1), 16),
            'opOrigin': int(re.search(r'L3_OP_CLAIM_ORIGIN\s*=\s*(\d+)u', abi).group(1)),
            'originLo': int(re.search(r'L3_ORIGIN_TAG_LO\s*=\s*(0x[0-9a-fA-F]+)u',
                                      abi).group(1), 16),
            'originHi': int(re.search(r'L3_ORIGIN_TAG_HI\s*=\s*(0x[0-9a-fA-F]+)u',
                                      abi).group(1), 16),
            'version': int(re.search(r'L3_ABI_VERSION\s*=\s*(\d+)u', abi).group(1)),
        }
        self.assertEqual(client_values['option'], expected['option'])
        self.assertEqual(client_values['op'], expected['opAppSu'])
        self.assertEqual(client_values['tagLo'], expected['appSuTagLo'])
        self.assertEqual(client_values['tagHi'], expected['appSuTagHi'])
        self.assertEqual(client_values['opOrigin'], expected['opOrigin'])
        self.assertEqual(client_values['originLo'], expected['originTagLo'])
        self.assertEqual(client_values['originHi'], expected['originTagHi'])
        self.assertEqual(client_values['version'], expected['version'])
        # The kernel source states the same numbers.
        self.assertEqual(int(c_define(kernel, 'MAPLESU_L3_OPTION').rstrip('u')),
                         expected['option'])
        self.assertEqual(int(c_define(kernel, 'MAPLESU_L3_OP_APP_SU').rstrip('u')),
                         expected['opAppSu'])
        self.assertEqual(int(c_define(kernel, 'MAPLESU_L3_APP_SU_TAG_LO').rstrip('uU'), 0),
                         expected['appSuTagLo'])
        self.assertEqual(int(c_define(kernel, 'MAPLESU_L3_APP_SU_TAG_HI').rstrip('uU'), 0),
                         expected['appSuTagHi'])
        self.assertEqual(int(c_define(kernel, 'MAPLESU_L3_OP_ORIGIN').rstrip('u')),
                         expected['opOrigin'])
        self.assertEqual(int(c_define(kernel, 'MAPLESU_L3_ORIGIN_TAG_LO').rstrip('uU'), 0),
                         expected['originTagLo'])
        self.assertEqual(int(c_define(kernel, 'MAPLESU_L3_ORIGIN_TAG_HI').rstrip('uU'), 0),
                         expected['originTagHi'])
        # The Manager's own JNI client keeps the same option and the v2 SU op; the
        # new op is new, so an old JNI client keeps working unchanged.
        self.assertIn('#define MSU_PRCTL_OPTION PR_SET_DUMPABLE', jni)
        self.assertIn('#define MSU_OP_SU 1', jni)
        # The boot-SDK accessor is the declared name on both sides.
        self.assertIn(builder.L3_APP_SU_ACCESSOR, kernel)


if __name__ == '__main__':
    unittest.main()
