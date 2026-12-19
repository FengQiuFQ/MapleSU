"""Receipt adapter tests only; real SDK validation remains in the frozen producer."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import package_next_sdk_inputs as package


class ReceiptAdapter(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.root_patch = patch.object(package, 'ROOT', self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.output = self.root / 'output'
        self.output.mkdir()
        self.archive = self.output / 'candidate.zip'
        self.archive.write_bytes(b'immutable SDK package fixture')
        self.candidate = dict(status='PACKAGED_CANDIDATE', deliverableAccepted=False,
            sdkRecompiled=True, sdkHelperBackendUnchanged=False, inheritedKernelRecompiled=False,
            strictDeliveryBefore=dict(passed=True, members=260),
            strictDeliveryAfter=dict(passed=True, members=260),
            inheritedNativeAcceptance=dict(passed=True), newArchive=package.record(self.archive),
            originalLock=dict(schema='fixture-schema', tag='r48'))
        self.save()

    def save(self):
        raw = (json.dumps(self.candidate, indent=2) + '\n').encode()
        (self.output / 'PACKAGE.json').write_bytes(raw)
        return raw

    def test_preserves_candidate_and_does_not_create_acceptance(self):
        original = self.save()
        result = package.finalize_package(self.output, '49')
        self.assertEqual(result['status'], 'PACKAGED')
        self.assertFalse(result['deliverableAccepted'])
        self.assertEqual((self.output / 'PACKAGE-CANDIDATE.json').read_bytes(), original)
        self.assertEqual(self.archive.read_bytes(), b'immutable SDK package fixture')
        final = self.output / 'MapleSU-5.2.1-manager-inputs-r49.zip'
        self.assertEqual(final.read_bytes(), self.archive.read_bytes())
        lock = json.loads((self.output / 'release-inputs.json').read_bytes())
        self.assertEqual(lock['asset'], final.name)
        self.assertEqual(lock['bytes'], len(final.read_bytes()))
        self.assertEqual(lock['sha256'], hashlib.sha256(final.read_bytes()).hexdigest())
        self.assertNotIn('acceptance', lock)
        self.assertEqual(list(self.output.glob('*ACCEPTED*')), [])

    def test_rejects_changed_archive_before_writing(self):
        self.archive.write_bytes(b'changed')
        with self.assertRaises(AssertionError):
            package.finalize_package(self.output, '49')
        self.assertFalse((self.output / 'release-inputs.json').exists())

    def test_requires_new_paired_sdk_and_verified_native(self):
        original = copy.deepcopy(self.candidate)
        changes = [dict(status='ACCEPTED'), dict(deliverableAccepted=True),
                   dict(sdkRecompiled=False), dict(sdkHelperBackendUnchanged=True),
                   dict(inheritedKernelRecompiled=True),
                   dict(strictDeliveryAfter=dict(passed=True, members=259)),
                   dict(strictDeliveryBefore=dict(passed=False), strictDeliveryAfter=dict(passed=False)),
                   dict(inheritedNativeAcceptance=dict(passed=False))]
        for change in changes:
            with self.subTest(change=change):
                self.candidate = dict(original, **change)
                self.save()
                with self.assertRaises(AssertionError):
                    package.finalize_package(self.output, '49')
                self.assertFalse((self.output / 'release-inputs.json').exists())

    def test_rejects_source_outside_owned_output(self):
        external = self.root / 'external.zip'
        external.write_bytes(self.archive.read_bytes())
        self.candidate['newArchive'] = package.record(external)
        self.save()
        with self.assertRaises(AssertionError):
            package.finalize_package(self.output, '49')
        self.assertEqual(external.read_bytes(), self.archive.read_bytes())

    def test_rejects_link_even_when_target_is_inside_output(self):
        link = self.output / 'linked.zip'
        try:
            link.symlink_to(self.archive)
        except OSError as error:
            self.skipTest(str(error))
        row = package.record(self.archive)
        row['path'] = link.relative_to(self.root).as_posix()
        self.candidate['newArchive'] = row
        self.save()
        with self.assertRaises(AssertionError):
            package.finalize_package(self.output, '49')

    def test_repeat_does_not_replay_finalization(self):
        package.finalize_package(self.output, '49')
        lock = (self.output / 'release-inputs.json').read_bytes()
        candidate = (self.output / 'PACKAGE-CANDIDATE.json').read_bytes()
        with self.assertRaises(AssertionError):
            package.finalize_package(self.output, '49')
        self.assertEqual((self.output / 'release-inputs.json').read_bytes(), lock)
        self.assertEqual((self.output / 'PACKAGE-CANDIDATE.json').read_bytes(), candidate)


if __name__ == '__main__':
    unittest.main()
