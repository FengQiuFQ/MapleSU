"""Fixture-only archive/path regressions; real r48 replay is a separate job step."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile

spec = importlib.util.spec_from_file_location('restore_assets', Path(__file__).with_name('restore_next_native_assets.py'))
subject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(subject)


class RestoreAssets(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.archive = self.root / 'inputs.zip'
        self.manifest = b'{"fixture": "manifest"}'
        self.catalog = b'{"fixture": "catalog"}'
        self.members = [('assets/ultra-manager-claim/manifest.json', self.manifest),
                        ('assets/ultra-manager-claim/test/claim.so', b'claim'),
                        ('assets/ultra-init-bridge/catalog-kmi.json', self.catalog),
                        ('assets/ultra-init-bridge/test/bridge.ko', b'bridge'),
                        ('sdk/SDK-RELEASE.json', b'not copied')]
        self.publication = self.root / 'NATIVE-PUBLICATION.json'
        self.publication.write_text(json.dumps(dict(passed=True, commit=subject.SOURCE,
            moduleSourceRun='50486045186', manifest=subject.identity(self.manifest),
            catalog=subject.identity(self.catalog))), encoding='utf-8')
        patch = mock.patch.object(subject, 'PUBLICATION', subject.identity(self.publication.read_bytes()))
        patch.start()
        self.addCleanup(patch.stop)
        self.pack()

    def pack(self, members=None, link=False):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(self.archive, 'w') as packed:
                for name, raw in self.members if members is None else members:
                    item = zipfile.ZipInfo(name)
                    if item.filename != name:
                        print('Fixture writer normalization:', repr(name), repr(item.filename))
                    # Serialize the intended malformed name, including on Windows.
                    item.filename = item.orig_filename = name
                    if link:
                        item.external_attr = 0o120777 << 16
                    packed.writestr(item, raw)
        self.lock = dict(asset='inputs.zip', **subject.identity(self.archive.read_bytes()))

    def run_restore(self):
        return subject.restore(self.archive, self.lock, self.publication, self.root)

    def test_exact_publication_and_native_bytes_only(self):
        result = self.run_restore()
        output = self.root / '.build/ultra-native-cloud'
        self.assertEqual(len(result['assets']), 4)
        self.assertEqual((output / 'NATIVE-PUBLICATION.json').read_bytes(), self.publication.read_bytes())
        self.assertEqual((output / 'catalog/test/bridge.ko').read_bytes(), b'bridge')
        self.assertEqual((output / 'assets/ultra-manager-claim/test/claim.so').read_bytes(), b'claim')
        self.assertFalse((output / 'sdk').exists())
        self.assertFalse(result['nativeRecompiled'])
        self.assertFalse(result['deliverableAccepted'])

    def test_archive_tampering_is_rejected(self):
        with self.archive.open('ab') as stream:
            stream.write(b'changed')
        with self.assertRaises(AssertionError):
            self.run_restore()
        self.assertFalse((self.root / '.build').exists())

    def test_original_publication_tampering_is_rejected(self):
        self.publication.write_bytes(self.publication.read_bytes() + b' ')
        with self.assertRaises(AssertionError):
            self.run_restore()
        self.assertFalse((self.root / '.build').exists())

    def test_manifest_and_catalog_are_bound_to_original_publication(self):
        for index in (0, 2):
            with self.subTest(index=index):
                members = list(self.members)
                members[index] = (members[index][0], b'changed')
                self.pack(members)
                with self.assertRaises(AssertionError):
                    self.run_restore()
                self.assertFalse((self.root / '.build').exists())

    def test_invalid_names_duplicates_and_links_are_rejected(self):
        for name in ('../escape', '/absolute', 'C:/drive', 'assets\\bad',
                     'assets/ultra-manager-claim/./bad', self.members[0][0]):
            with self.subTest(name=name):
                self.pack(self.members + [(name, b'bad')])
                with self.assertRaises(AssertionError):
                    self.run_restore()
                self.assertFalse((self.root / '.build').exists())
        self.pack(link=True)
        with self.assertRaises(AssertionError):
            self.run_restore()

    def test_existing_output_is_never_overwritten(self):
        self.run_restore()
        with self.assertRaises(AssertionError):
            self.run_restore()


if __name__ == '__main__':
    unittest.main()
