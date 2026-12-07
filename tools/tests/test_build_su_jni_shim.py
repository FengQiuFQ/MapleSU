"""Host tests for tools/build_su_jni_shim.py.

The builder is the single compile implementation behind both
``tools/build_su_client.sh`` and the Gradle task ``buildVerifiedSuShimJni``. These
tests pin the toolchain contract without requiring an NDK (``--dry-run``), run the
real compile when the pinned NDK r28c is present, and prove that the checked-in
source-built reference in ``manager/src/main/jniLibs`` is reproducible from
``manager/src/main/cpp/maplesu_su.c``.
"""
import importlib.util
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
ROOT = TOOLS.parent
REFERENCE = ROOT / 'manager/src/main/jniLibs/arm64-v8a/libmaplesu_l3_su.so'
BUILDER = TOOLS / 'build_su_jni_shim.py'

spec = importlib.util.spec_from_file_location('build_su_jni_shim', BUILDER)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def local_ndk():
    """The NDK the builder defaults to, or None when this host has no Android NDK."""
    value = os.environ.get('MAPLESU_NDK') or os.environ.get('MAPLESU_PROVIDER_NDK')
    if not value:
        sdk = os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT')
        value = str(Path(sdk) / 'ndk' / builder.PROVIDER_NDK_VERSION) if sdk else None
    if not value:
        return None
    ndk = Path(value)
    return ndk if builder.clang_path(ndk).is_file() else None


class BuilderContractTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def dry_run(self, ndk):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = builder.main(['--dry-run', '--ndk', str(ndk),
                                 '--output', str(self.root / 'out.so'),
                                 '--provenance', str(self.root / 'build.json')])
        self.assertEqual(code, 0)
        return stdout.getvalue().strip(), json.loads((self.root / 'build.json').read_text())

    def test_dry_run_states_the_whole_toolchain_contract(self):
        command, provenance = self.dry_run(self.root / 'fixture-ndk')
        self.assertIn('--target=aarch64-linux-android21', command)
        # 16 KB alignment must be a statement, not an inherited default.
        self.assertIn('-Wl,-z,max-page-size=16384', command)
        for flag in ('-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror'):
            self.assertIn(flag, command)
        self.assertIn('maplesu_su.c', command)
        self.assertEqual(provenance['target'], 'aarch64-linux-android21')
        self.assertEqual(provenance['maxPageSize'], 16384)
        self.assertIn('--target=aarch64-linux-android21', provenance['command'])

    def test_api_level_is_selectable_for_the_target_triple(self):
        with patch.dict(os.environ, {'MAPLESU_SU_API': '31'}):
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                builder.main(['--dry-run', '--ndk', str(self.root / 'fixture-ndk'),
                              '--output', str(self.root / 'out.so')])
        self.assertIn('--target=aarch64-linux-android31', stdout.getvalue())

    def test_ndk_precedence_is_explicit_and_fails_closed(self):
        with patch.dict(os.environ, {'MAPLESU_NDK': '/fixture/maple-ndk'}, clear=False):
            self.assertEqual(builder.resolve_ndk(None, require_tools=False),
                             Path('/fixture/maple-ndk'))
            self.assertEqual(builder.resolve_ndk('/explicit/ndk', require_tools=False),
                             Path('/explicit/ndk'))
        with patch.dict(os.environ, {'ANDROID_HOME': '/sdk'}, clear=False):
            os.environ.pop('MAPLESU_NDK', None)
            os.environ.pop('MAPLESU_PROVIDER_NDK', None)
            self.assertEqual(builder.resolve_ndk(None, require_tools=False),
                             Path('/sdk/ndk/' + builder.PROVIDER_NDK_VERSION))
        # An explicitly selected NDK that lacks the host clang is a hard error, not
        # a silent fallback to another toolchain.
        with self.assertRaises(SystemExit):
            builder.resolve_ndk(str(self.root / 'absent-ndk'), require_tools=True)

    def test_missing_source_is_a_hard_error(self):
        with self.assertRaises(SystemExit):
            builder.main(['--dry-run', '--source', str(self.root / 'absent.c'),
                          '--ndk', str(self.root / 'fixture-ndk')])

    def test_wrapper_delegates_to_the_shared_builder(self):
        wrapper = (TOOLS / 'build_su_client.sh').read_text(encoding='utf-8')
        self.assertIn('tools/build_su_jni_shim.py', wrapper)
        self.assertIn('MAPLESU_PYTHON', wrapper)

    def test_real_build_reproduces_the_checked_in_reference(self):
        ndk = local_ndk()
        if ndk is None:
            self.skipTest('Android NDK r28c is not installed on this host')
        output = self.root / 'libmaplesu_l3_su.so'
        provenance = self.root / 'build.json'
        result = subprocess.run([sys.executable, str(BUILDER), '--ndk', str(ndk),
                                 '--output', str(output), '--provenance', str(provenance)],
                                capture_output=True, text=True, encoding='utf-8')
        self.assertEqual(result.returncode, 0, result.stderr)
        # Deterministic: two builds of the same source/toolchain are identical.
        second = self.root / 'second.so'
        subprocess.run([sys.executable, str(BUILDER), '--ndk', str(ndk), '--output', str(second)],
                       check=True, capture_output=True)
        self.assertEqual(output.read_bytes(), second.read_bytes())
        self.assertEqual(output.read_bytes(), REFERENCE.read_bytes(),
                         'manager/src/main/cpp/maplesu_su.c + NDK r28c must reproduce the '
                         'checked-in source-built reference')
        self.assertEqual(json.loads(provenance.read_text())['output']['sha256'],
                         builder.sha256_file(output))


if __name__ == '__main__':
    unittest.main()
