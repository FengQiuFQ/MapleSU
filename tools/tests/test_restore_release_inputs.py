import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile

MODULE = Path(__file__).resolve().parents[1] / 'restore_release_inputs.py'
spec = importlib.util.spec_from_file_location('restore_release_inputs', MODULE)
restore = importlib.util.module_from_spec(spec)
spec.loader.exec_module(restore)


class ReleaseInputsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.checkout = self.root / 'different-checkout'
        self.checkout.mkdir()

    def bundle(self, extra=None):
        archive = self.root / 'inputs.zip'
        with zipfile.ZipFile(archive, 'w') as output:
            output.writestr('sdk/lib/arm64-v8a/libkernel_module_kit_static.a', b'current-sdk')
            output.writestr('normal/arm64-v8a/libksud_ksu.so', b'normal-jni')
            # A pinned archive may still carry the shim. The Manager build compiles
            # it from manager/src/main/cpp/maplesu_su.c, so restoring this stale copy
            # would put a hand-staged artifact back on the packaging path.
            output.writestr('normal/arm64-v8a/libmaplesu_l3_su.so', b'stale-archived-shim')
            output.writestr('assets/ultra-init-bridge/catalog-kmi.json', b'current-components')
            output.writestr('assets/ultra-manager-claim/manifest.json', b'current-claim')
            if extra:
                output.writestr(extra, b'bad-path')
        lock = dict(bytes=archive.stat().st_size, sha256=restore.file_sha256(archive))
        return archive, lock

    def test_restores_relative_inputs_without_original_build_tree(self):
        archive, lock = self.bundle()
        restored = restore.restore(archive, lock, self.checkout)
        self.assertEqual((restored / 'sdk/lib/arm64-v8a/libkernel_module_kit_static.a').read_bytes(), b'current-sdk')
        self.assertEqual((restored / 'normal/arm64-v8a/libksud_ksu.so').read_bytes(), b'normal-jni')
        self.assertEqual((self.checkout / 'manager/src/main/assets/ultra-manager-claim/manifest.json').read_bytes(), b'current-claim')

    def test_never_restores_the_source_built_shim(self):
        archive, lock = self.bundle()
        restored = restore.restore(archive, lock, self.checkout)
        self.assertFalse((restored / 'normal/arm64-v8a/libmaplesu_l3_su.so').exists(),
                         'the archived L3 SU shim must not be staged; it is built from source')

    def test_removes_a_stale_shim_left_by_an_earlier_restore(self):
        archive, lock = self.bundle()
        stale = self.checkout / '.build/manager-inputs/normal/arm64-v8a/libmaplesu_l3_su.so'
        stale.parent.mkdir(parents=True)
        stale.write_bytes(b'stale-hand-staged-shim')
        restore.restore(archive, lock, self.checkout)
        self.assertFalse(stale.exists(), 'a pre-existing staged L3 SU shim must be removed')

    def test_refreshes_selected_assets_and_preserves_other_checkout_files(self):
        archive, lock = self.bundle()
        assets = self.checkout / 'manager/src/main/assets'
        old = assets / 'ultra-manager-claim/stale.bin'
        old.parent.mkdir(parents=True)
        old.write_bytes(b'old')
        source = self.checkout / 'manager/source.kt'
        source.write_bytes(b'local-source')
        restore.restore(archive, lock, self.checkout)
        self.assertFalse(old.exists())
        self.assertEqual(source.read_bytes(), b'local-source')
        self.assertEqual((assets / 'ultra-init-bridge/catalog-kmi.json').read_bytes(), b'current-components')

    def test_rejects_wrong_archive_before_writing(self):
        archive, lock = self.bundle()
        lock['sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            restore.restore(archive, lock, self.checkout)
        self.assertEqual(list(self.checkout.iterdir()), [])

    def test_rejects_path_escape_before_writing(self):
        for path in ('../outside', 'sdk/../../outside', 'C:/outside', r'sdk\..\outside'):
            with self.subTest(path=path):
                archive, lock = self.bundle(path)
                with self.assertRaises(ValueError):
                    restore.restore(archive, lock, self.checkout)
                self.assertEqual(list(self.checkout.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
