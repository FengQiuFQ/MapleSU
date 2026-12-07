"""Host tests for the packaged-shim provenance gate (tools/check_su_jni_shim.py).

The gate exists because a pinned Manager input archive shipped a stale
``libmaplesu_l3_su.so`` without the ``NativeSuControl.apply`` JNI export; the APK
packaged it and the device failed with
``HOOK_SU_COMPAT_NATIVE_FAILED:UnsatisfiedLinkError``. These tests prove the gate
fails on exactly that artifact class and passes on the source-built shim.
"""
import hashlib
import importlib.util
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import tempfile
import unittest
import zipfile

TOOLS = Path(__file__).resolve().parents[1]
ROOT = TOOLS.parent
REFERENCE = ROOT / 'manager/src/main/jniLibs/arm64-v8a/libmaplesu_l3_su.so'
SOURCE = ROOT / 'manager/src/main/cpp/maplesu_su.c'
APK_ENTRY = 'lib/arm64-v8a/libmaplesu_l3_su.so'
MATERIALIZE = b'Java_dev_maplesu_manager_runtime_NativeSuControl_apply'
STALE_NAME = b'Java_dev_maplesu_manager_runtime_NativeSuControl_applx'

spec = importlib.util.spec_from_file_location('check_su_jni_shim', TOOLS / 'check_su_jni_shim.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def run(*argv):
    """Run the gate in-process and return (exit code, stdout, stderr)."""
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = gate.main([str(value) for value in argv])
    return code, stdout.getvalue(), stderr.getvalue()


class ShimFixtures:
    """Byte-level mutations of the real source-built shim (no compiler needed)."""

    @staticmethod
    def reference():
        return REFERENCE.read_bytes()

    @classmethod
    def symbol_less(cls):
        # The exact stale-archive failure mode: the JNI export is not in .dynsym.
        data = cls.reference()
        assert MATERIALIZE in data
        return data.replace(MATERIALIZE, STALE_NAME)

    @classmethod
    def text_tampered(cls):
        data = bytearray(cls.reference())
        data[gate.Elf(bytes(data), 'fixture').sections['.text']['offset']] ^= 0xFF
        return bytes(data)

    @classmethod
    def misaligned(cls):
        import struct
        data = bytearray(cls.reference())
        phoff, = struct.unpack_from('<Q', data, 32)
        phentsize, phnum = struct.unpack_from('<HH', data, 54)
        for index in range(phnum):
            base = phoff + index * phentsize
            if struct.unpack_from('<I', data, base)[0] == gate.PT_LOAD:
                data[base + 48:base + 56] = (0x1000).to_bytes(8, 'little')
                break
        return bytes(data)

    @staticmethod
    def apk(directory, shim):
        path = Path(directory, 'fixture.apk')
        with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as output:
            output.writestr(APK_ENTRY, shim)
            output.writestr('classes.dex', b'fixture')
        return path


class ShimGateTest(ShimFixtures, unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_source_declares_every_expected_jni_export(self):
        expected = gate.source_exports(SOURCE)
        self.assertEqual(len(expected), 7, expected)
        for name in gate.MANDATORY_EXPORTS:
            self.assertIn(name, expected)
        real = gate.Elf(self.reference(), 'reference')
        self.assertEqual(set(real.exports()), set(expected))

    def test_real_source_built_shim_passes(self):
        code, out, err = run('--shim', REFERENCE)
        self.assertEqual(code, 0, err)
        self.assertIn('SU_SHIM_GATE_OK', out)

    def test_deliberately_symbol_less_shim_fails(self):
        # The archived stale build: right ELF, right arch, 16 KB aligned, but the
        # NativeSuControl.apply JNI entry is missing. This is the device failure.
        shim = self.write('symbol-less.so', self.symbol_less())
        code, out, err = run('--shim', shim)
        self.assertEqual(code, 1, out)
        self.assertIn('missing JNI exports', err)
        self.assertIn('NativeSuControl_apply', err)

    def test_shim_whose_text_differs_from_the_source_build_fails(self):
        shim = self.write('tampered.so', self.text_tampered())
        code, out, err = run('--shim', shim, '--reference', REFERENCE)
        self.assertEqual(code, 1, out)
        self.assertIn('.text', err)
        self.assertIn('not produced from the current maplesu_su.c', err)

    def test_misaligned_shim_fails(self):
        shim = self.write('misaligned.so', self.misaligned())
        code, out, err = run('--shim', shim)
        self.assertEqual(code, 1, out)
        self.assertIn('below 16 KB', err)

    def test_non_elf_and_truncated_inputs_fail_closed(self):
        for name, data in [('short.so', b''), ('magic.so', b'\x7fELF')]:
            with self.subTest(name=name):
                shim = self.write(name, data)
                code, out, err = run('--shim', shim)
                self.assertEqual(code, 1, out)

    def test_apk_with_the_source_built_shim_passes(self):
        apk = ShimFixtures.apk(self.root, self.reference())
        code, out, err = run('--apk', apk, '--reference', REFERENCE)
        self.assertEqual(code, 0, err)
        self.assertIn(APK_ENTRY, out)

    def test_apk_with_a_symbol_less_shim_fails(self):
        apk = ShimFixtures.apk(self.root, self.symbol_less())
        code, out, err = run('--apk', apk, '--reference', REFERENCE)
        self.assertEqual(code, 1, out)
        self.assertIn('NativeSuControl_apply', err)

    def test_apk_without_the_shim_entry_fails(self):
        apk = Path(self.root, 'empty.apk')
        with zipfile.ZipFile(apk, 'w') as output:
            output.writestr('classes.dex', b'fixture')
        code, out, err = run('--apk', apk)
        self.assertEqual(code, 1, out)
        self.assertIn('no ' + APK_ENTRY, err)

    def test_source_derived_expectations_catch_a_missing_source_export(self):
        source = (self.root / 'maplesu_su.c')
        source.write_text(SOURCE.read_text(encoding='utf-8') +
                          '\nJNIEXPORT void JNICALL Java_dev_maplesu_manager_runtime_NativeSu_bogus(void) {}\n',
                          encoding='utf-8')
        code, out, err = run('--shim', REFERENCE, '--expected-from-source', source)
        self.assertEqual(code, 1, out)
        self.assertIn('NativeSu_bogus', err)

    def test_report_records_the_strip_invariant_digests(self):
        report = self.root / 'report.json'
        apk = ShimFixtures.apk(self.root, self.reference())
        code, out, err = run('--apk', apk, '--reference', REFERENCE, '--report', report)
        self.assertEqual(code, 0, err)
        value = json.loads(report.read_text(encoding='utf-8'))
        self.assertTrue(value['passed'])
        self.assertEqual(value['input']['entry'], APK_ENTRY)
        reference_text = hashlib.sha256(
            gate.Elf(REFERENCE.read_bytes(), 'reference').text).hexdigest()
        self.assertEqual(value['elf']['textSha256'], reference_text)
        self.assertEqual(value['reference']['sha256'],
                         hashlib.sha256(REFERENCE.read_bytes()).hexdigest())
        names = {check['name'] for check in value['checks']}
        self.assertEqual(names, {'elf64-aarch64', 'page-alignment-16k', 'jni-exports',
                                 'jni-exports-match-source-build', 'text-matches-source-build'})


if __name__ == '__main__':
    unittest.main()
