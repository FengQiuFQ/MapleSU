import importlib.util
from datetime import datetime, timezone, timedelta
import json
import hashlib
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_su_jni_shim as shim_gate  # noqa: E402

spec = importlib.util.spec_from_file_location('publish_nightly', Path(__file__).parents[1] / 'publish_nightly.py')
nightly = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nightly)
SHA = '12345678' + 'a' * 32
#: The checked-in source-built reference shim (same bytes the Gradle build generates).
SU_SHIM = Path('manager/src/main/jniLibs/arm64-v8a/libmaplesu_l3_su.so')


class FakeGitHub:
    def __init__(self, corrupt=False):
        self.releases = {}
        self.events = []
        self.corrupt = corrupt
        self.tags = {}

    def release(self, tag, optional=False):
        value = self.releases.get(tag)
        if value is None and not optional:
            raise ValueError('Missing release')
        return None if value is None else {key: item for key, item in value.items() if key != 'files'}

    def current(self):
        value = self.releases.get('update')
        return None if value is None else json.loads(value['files']['update.json'])

    def tag_sha(self, tag, optional=False):
        return self.tags.get(tag)

    def create_tag(self, tag, sha):
        if tag in self.tags:
            raise AssertionError('Tag overwrite')
        self.tags[tag] = sha

    def create_release(self, tag, sha, title, notes, draft=False):
        args = ['--target', sha, '--title', title, '--notes', notes, '--prerelease', '--latest=false']
        if draft:
            args.append('--draft')
        self.command('create', tag, *args)
        return self.release(tag)

    def command(self, action, tag, *args):
        self.events.append((action, tag))
        if action == 'create':
            self.releases[tag] = dict(id=len(self.releases)+1, draft='--draft' in args, prerelease='--prerelease' in args,
                                     target_commitish=args[args.index('--target') + 1], assets=[], files={})
        elif action == 'upload':
            release = self.releases[tag]
            for path in args:
                if str(path).startswith('--'):
                    continue
                path = Path(path)
                release['files'][path.name] = path.read_bytes()
            release['assets'] = [dict(name=name) for name in release['files']]
        elif action == 'edit':
            self.releases[tag]['draft'] = False
        else:
            raise AssertionError(action)

    def download(self, tag, name, directory):
        self.events.append(('download', tag))
        value = self.releases[tag]['files'][name]
        return value + b'corrupted' if self.corrupt and name.endswith('.apk') else value


class NightlyPublicationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.apk = self.root / 'original.apk'
        self.apk.write_bytes(b'signed-apk-fixture')
        self.out = self.root / 'publication'
        self.out.mkdir()
        self.version = nightly.identity(SHA, 800, datetime(2026, 12, 5, tzinfo=timezone.utc))

    def git(self, *args):
        return '800' if args[1] == 'rev-list' else SHA

    def test_version_uses_utc_and_commit_count(self):
        actual = nightly.identity(SHA, 801, datetime(2026, 12, 6, 1, tzinfo=timezone(timedelta(hours=8))))
        self.assertEqual(actual['versionName'], 'Beta-2026-12-05-12345678')
        self.assertEqual(actual['releaseTag'], 'nightly-2026-12-05-12345678')
        self.assertEqual(actual['versionCode'], 100801)
        self.assertGreater(actual['versionCode'], 50201)

    def test_invalid_source_count_and_android_overflow(self):
        for sha, count in [('abc', 800), (SHA, 0), (SHA, 2_100_000_000)]:
            with self.subTest(sha=sha, count=count), self.assertRaises(ValueError):
                nightly.identity(sha, count, datetime.now(timezone.utc))

    def test_channel_version_strictly_increases(self):
        for code in [100800, 100801, '100799', True]:
            with self.subTest(code=code), self.assertRaises(ValueError):
                nightly.require_newer(dict(versionCode=code), self.version)
        nightly.require_newer(dict(versionCode=100799), self.version)
        nightly.require_newer(None, self.version)

    def test_pointer_published_after_public_archive_readback(self):
        github = FakeGitHub()
        with patch.object(nightly, 'run', side_effect=self.git):
            value = nightly.publish(github, self.version, self.apk, self.out)
        self.assertEqual(github.current(), value)
        self.assertEqual(github.events[-1], ('upload', 'update'))
        tag = value['releaseTag']
        self.assertEqual(github.events.count(('download', tag)), 4)
        self.assertLess(github.events.index(('edit', tag)), github.events.index(('create', 'update')))
        self.assertEqual(value['apk']['sizeBytes'], len(b'signed-apk-fixture'))
        self.assertTrue(json.loads((self.out / 'PUBLICATION.json').read_text())['pointerReadback'])

    def test_archive_readback_failure_never_updates_channel(self):
        github = FakeGitHub(corrupt=True)
        with patch.object(nightly, 'run', side_effect=self.git), self.assertRaises(ValueError):
            nightly.publish(github, self.version, self.apk, self.out)
        self.assertNotIn('update', github.releases)
        self.assertTrue(github.releases[self.version['releaseTag']]['draft'])

    def test_same_commit_rerun_never_replaces_archive(self):
        github = FakeGitHub()
        github.releases[self.version['releaseTag']] = dict(draft=True)
        with patch.object(nightly, 'run', side_effect=self.git), self.assertRaises(ValueError):
            nightly.publish(github, self.version, self.apk, self.out)
        self.assertEqual(github.events, [])

    def test_tampered_version_stops_before_any_publish(self):
        github = FakeGitHub()
        self.version['versionCode'] += 1
        with patch.object(nightly, 'run', side_effect=self.git), self.assertRaises(ValueError):
            nightly.publish(github, self.version, self.apk, self.out)
        self.assertEqual(github.events, [])

    def test_apk_metadata_failure_stops_before_signer(self):
        with patch.object(nightly, 'run', return_value="package: name='dev.maplesu.manager' versionCode='50201' versionName='5.2.1'") as run:
            with self.assertRaises(ValueError):
                nightly.verify_apk(self.apk, self.version, self.root)
        self.assertEqual(run.call_count, 1)

    def test_wrong_actual_tag_stops_before_publication(self):
        github = FakeGitHub()
        original = github.tag_sha
        github.tag_sha = lambda tag, optional=False: original(tag, optional) if optional else 'b' * 40
        with patch.object(nightly, 'run', side_effect=self.git), self.assertRaises(ValueError):
            nightly.publish(github, self.version, self.apk, self.out)
        self.assertNotIn('update', github.releases)
        self.assertTrue(github.releases[self.version['releaseTag']]['draft'])

    def packaged_fixture(self, changed=False, packaged_shim=None):
        archive = self.root / 'inputs.zip'
        lock = self.root / 'lock.json'
        sdk = dict(appVersion='5.2.1', versionCode=50201, sdkBuildId='selected-sdk',
                   environmentPolicyBoot=dict(backend=dict(size=7, sha256=hashlib.sha256(b'backend').hexdigest())))
        claim = json.dumps(dict(appVersion='5.2.1', versionCode=50201)).encode()
        assets = {'assets/ultra-manager-claim/manifest.json': claim,
                  'assets/ultra-init-bridge/fixture.bin': b'original-component'}
        with zipfile.ZipFile(archive, 'w') as output:
            output.writestr('sdk/SDK-RELEASE.json', json.dumps(sdk))
            output.writestr('sdk/helper/autorun_bootstrap', b'helper')
            output.writestr('sdk/assets/su.bin', b'su-payload')
            output.writestr('normal/arm64-v8a/libksud_ksu.so', b'normal-retained')
            # A pinned archive may carry a stale L3 SU shim; it must be ignored, not
            # packaged. The delivered APK's shim comes from the source build below.
            output.writestr('normal/arm64-v8a/libmaplesu_l3_su.so', b'stale-archived-shim')
            for name, raw in assets.items():
                output.writestr(name, raw)
        shim = packaged_shim if packaged_shim is not None else SU_SHIM.read_bytes()
        with zipfile.ZipFile(self.apk, 'w') as output:
            for name, raw in assets.items():
                output.writestr(name, raw + b'changed' if changed else raw)
            output.writestr('lib/arm64-v8a/libmaplesu_policy_boot.so', b'backend')
            output.writestr('lib/arm64-v8a/libmaplesu_ultra_bridge.so', b'helper|su-payload|selected-sdk')
            output.writestr('lib/arm64-v8a/libksud_ksu.so', b'normal-retained')
            output.writestr('lib/arm64-v8a/libmaplesu_l3_su.so', shim)
            output.writestr('classes.dex', b'selected-sdk')
        nightly.write_json(lock, dict(bytes=archive.stat().st_size, sha256=hashlib.sha256(archive.read_bytes()).hexdigest()))
        return archive, lock

    @staticmethod
    def symbol_less_shim():
        data = SU_SHIM.read_bytes()
        needle = b'Java_dev_maplesu_manager_runtime_NativeSuControl_apply'
        return data.replace(needle, b'Java_dev_maplesu_manager_runtime_NativeSuControl_applx')

    @staticmethod
    def text_tampered_shim():
        data = bytearray(SU_SHIM.read_bytes())
        data[shim_gate.Elf(bytes(data), 'fixture').sections['.text']['offset']] ^= 0xFF
        return bytes(data)

    def test_packaged_inputs_preserve_original_component_identity(self):
        archive, lock = self.packaged_fixture()
        value = nightly.verify_packaged_inputs(self.apk, archive, lock, su_shim_reference=SU_SHIM)
        self.assertEqual(value['componentVersionCode'], 50201)
        self.assertEqual(value['componentAppVersion'], '5.2.1')
        self.assertEqual(value['exactComponentAssets'], 2)
        self.assertEqual(value['retainedNormalLibraries'], 1)
        self.assertEqual(value['suShim']['packaged']['sha256'],
                         hashlib.sha256(SU_SHIM.read_bytes()).hexdigest())
        self.assertEqual(value['suShim']['packaged']['textSha256'],
                         value['suShim']['reference']['textSha256'])
        self.assertFalse(value['deviceAccepted'])

    def test_archived_stale_shim_is_ignored_when_packaged_shim_is_source_built(self):
        # The archive member and the packaged shim differ on purpose: the pinned
        # archive copy is excluded from the packaging path, so it must not fail the
        # release binding (the old verifier compared it to the packaged bytes).
        archive, lock = self.packaged_fixture()
        with zipfile.ZipFile(archive) as selected:
            self.assertEqual(selected.read('normal/arm64-v8a/libmaplesu_l3_su.so'),
                             b'stale-archived-shim')
        value = nightly.verify_packaged_inputs(self.apk, archive, lock, su_shim_reference=SU_SHIM)
        self.assertEqual(value['retainedNormalLibraries'], 1)

    def test_symbol_less_packaged_shim_stops_before_publication(self):
        archive, lock = self.packaged_fixture(packaged_shim=self.symbol_less_shim())
        with self.assertRaisesRegex(ValueError, 'missing JNI exports'):
            nightly.verify_packaged_inputs(self.apk, archive, lock, su_shim_reference=SU_SHIM)

    def test_foreign_packaged_shim_stops_before_publication(self):
        archive, lock = self.packaged_fixture(packaged_shim=self.text_tampered_shim())
        with self.assertRaisesRegex(ValueError, r'\.text'):
            nightly.verify_packaged_inputs(self.apk, archive, lock, su_shim_reference=SU_SHIM)

    def test_missing_packaged_shim_stops_before_publication(self):
        archive, lock = self.packaged_fixture()
        with zipfile.ZipFile(self.apk) as source:
            entries = {name: source.read(name) for name in source.namelist()}
        entries.pop('lib/arm64-v8a/libmaplesu_l3_su.so')
        with zipfile.ZipFile(self.apk, 'w') as output:
            for name, raw in entries.items():
                output.writestr(name, raw)
        with self.assertRaisesRegex(ValueError, 'packages no L3 SU shim'):
            nightly.verify_packaged_inputs(self.apk, archive, lock, su_shim_reference=SU_SHIM)

    def test_missing_source_built_shim_reference_stops_publication(self):
        archive, lock = self.packaged_fixture()
        with self.assertRaisesRegex(ValueError, 'source-built L3 SU shim reference is required'):
            nightly.verify_packaged_inputs(self.apk, archive, lock)
        with self.assertRaisesRegex(ValueError, 'reference is missing'):
            nightly.verify_packaged_inputs(self.apk, archive, lock,
                                           su_shim_reference=self.root / 'absent-sham.so')

    def test_changed_component_bytes_stop_before_publication(self):
        archive, lock = self.packaged_fixture(changed=True)
        with self.assertRaisesRegex(ValueError, 'component bytes mismatch'):
            nightly.verify_packaged_inputs(self.apk, archive, lock, su_shim_reference=SU_SHIM)

    def test_draft_resolves_authenticated_exact_release_id(self):
        draft = dict(id=42, tag_name='nightly-fixture', draft=True, assets=[])
        github = nightly.GitHub()
        failure = SimpleNamespace(returncode=1, stderr='gh: Not Found (HTTP 404)', stdout='')
        with patch.object(nightly.subprocess, 'run', return_value=failure), patch.object(
                nightly, 'run', side_effect=[json.dumps([[draft]]), json.dumps(draft), json.dumps(draft)]) as run:
            self.assertEqual(github.release('nightly-fixture'), draft)
            self.assertEqual(github.release('nightly-fixture'), draft)
        self.assertEqual(github.draft_ids['nightly-fixture'], 42)
        self.assertIn('/releases/42', run.call_args.args[-1])

    def test_draft_asset_download_uses_exact_asset_id(self):
        github = nightly.GitHub()
        with patch.object(github, 'release', return_value=dict(assets=[dict(id=81, name='app.apk')])), patch.object(
                nightly.subprocess, 'check_output', return_value=b'original-apk') as call:
            self.assertEqual(github.download('nightly-fixture', 'app.apk', self.root), b'original-apk')
        self.assertTrue(any('/releases/assets/81' in item for item in call.call_args.args[0]))

    def test_created_draft_uses_creation_id_without_tag_or_listing_reads(self):
        draft = dict(id=42, tag_name='nightly-fixture', target_commitish=SHA,
                     draft=True, prerelease=True, assets=[])
        github = nightly.GitHub()
        with patch.object(nightly, 'run', side_effect=[json.dumps(draft), json.dumps(draft)]) as run, patch.object(
                nightly.subprocess, 'run', side_effect=AssertionError('No tag or list lookup after create')):
            self.assertEqual(github.create_release('nightly-fixture', SHA, 'Fixture', 'Notes', draft=True), draft)
            self.assertEqual(github.release('nightly-fixture'), draft)
        self.assertEqual(github.draft_ids['nightly-fixture'], 42)
        self.assertIn('/releases/42', run.call_args.args[2])
        self.assertEqual(run.call_count, 2)

    def test_created_release_mismatch_stops_without_caching_an_id(self):
        valid = dict(id=42, tag_name='nightly-fixture', target_commitish=SHA,
                     draft=True, prerelease=True, assets=[])
        for changed in [dict(id=True), dict(id=0), dict(tag_name='other-tag'), dict(target_commitish='b' * 40),
                        dict(draft=False), dict(prerelease=False)]:
            with self.subTest(changed=changed):
                github = nightly.GitHub()
                with patch.object(nightly, 'run', return_value=json.dumps(dict(valid, **changed))) as run:
                    with self.assertRaisesRegex(ValueError, 'Created release identity'):
                        github.create_release('nightly-fixture', SHA, 'Fixture', 'Notes', draft=True)
                self.assertEqual(github.draft_ids, {})
                self.assertEqual(run.call_count, 1)

    def test_created_pointer_receipt_keeps_typed_prerelease_flags(self):
        release = dict(id=43, tag_name='update', target_commitish=SHA,
                       draft=False, prerelease=True, assets=[])
        github = nightly.GitHub()
        with patch.object(nightly, 'run', return_value=json.dumps(release)) as run:
            self.assertEqual(github.create_release('update', SHA, 'Nightly updates', 'Notes'), release)
        self.assertEqual(github.draft_ids['update'], 43)
        argv = run.call_args.args
        self.assertIn(('-F', 'draft=false'), list(zip(argv, argv[1:])))
        self.assertIn(('-F', 'prerelease=true'), list(zip(argv, argv[1:])))
        self.assertIn(('-f', 'make_latest=false'), list(zip(argv, argv[1:])))

    def test_create_receipt_loss_is_not_replayed(self):
        github = nightly.GitHub()
        for response in ['{broken-json', None]:
            with self.subTest(response=response), patch.object(nightly, 'run', side_effect=(
                    RuntimeError('create receipt missing') if response is None else [response])) as run:
                with self.assertRaises((RuntimeError, json.JSONDecodeError)):
                    github.create_release('nightly-fixture', SHA, 'Fixture', 'Notes', draft=True)
            self.assertEqual(github.draft_ids, {})
            self.assertEqual(run.call_count, 1)

    def test_actual_v2_and_numbered_certificate_output(self):
        digest = json.loads(Path('third_party/kernelsu/ksu-payload.json').read_text(encoding='utf-8-sig'))['identity']['expectedHash']
        badging = f"package: name='dev.maplesu.manager' versionCode='{self.version['versionCode']}' versionName='{self.version['versionName']}'"
        for label in ['V2 Signer:', 'Signer #1']:
            with self.subTest(label=label), patch.object(nightly, 'run', side_effect=[
                    badging, f'Verifies\r\nNumber of signers: 1\r\n{label} certificate SHA-256 digest: {digest}\r\n']):
                self.assertEqual(nightly.verify_apk(self.apk, self.version, self.root)['versionCode'], '100800')

    def test_v2_certificate_mismatch_and_multiple_signers_still_fail(self):
        digest = json.loads(Path('third_party/kernelsu/ksu-payload.json').read_text(encoding='utf-8-sig'))['identity']['expectedHash']
        badging = f"package: name='dev.maplesu.manager' versionCode='{self.version['versionCode']}' versionName='{self.version['versionName']}'"
        for signature in [f'Number of signers: 1\nV2 Signer: certificate SHA-256 digest: {"0" * 64}',
                          f'Number of signers: 2\nV2 Signer: certificate SHA-256 digest: {digest}']:
            with self.subTest(signature=signature), patch.object(nightly, 'run', side_effect=[badging, signature]), self.assertRaises(ValueError):
                nightly.verify_apk(self.apk, self.version, self.root)


if __name__ == '__main__':
    unittest.main()
