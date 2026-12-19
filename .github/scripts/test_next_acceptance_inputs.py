"""Signed-candidate input boundary units; no keystore, real SDK or device execution."""
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import next_acceptance_inputs as candidate


class CandidateInputs(unittest.TestCase):
    source = 'a' * 40

    def test_source_guard_requires_the_explicit_dispatch(self):
        env = dict(GITHUB_REPOSITORY=candidate.REPOSITORY, GITHUB_EVENT_NAME='workflow_dispatch',
                   GITHUB_REF_NAME='main-next-acceptance-fixture', GITHUB_SHA=self.source)
        with patch.dict(os.environ, env, clear=True), patch.object(candidate.subprocess, 'check_output',
                return_value=self.source + '\n') as git:
            candidate.guard(self.source)
            git.assert_called_once()
        for key, value in [('GITHUB_REPOSITORY', 'other/repo'), ('GITHUB_EVENT_NAME', 'push'),
                           ('GITHUB_REF_NAME', 'main'), ('GITHUB_SHA', 'b' * 40)]:
            with self.subTest(key=key), patch.dict(os.environ, dict(env, **{key: value}), clear=True), \
                    patch.object(candidate.subprocess, 'check_output') as git:
                with self.assertRaises(AssertionError):
                    candidate.guard(self.source)
                git.assert_not_called()

    def test_invalid_source_never_invokes_git(self):
        for value in ['a' * 39, 'a' * 41, 'x' * 40, 'a' * 39 + '\n']:
            with self.subTest(value=value), patch.object(candidate.subprocess, 'check_output') as git:
                with self.assertRaises(AssertionError):
                    candidate.guard(value)
                git.assert_not_called()

    def test_artifact_member_names_are_single_safe_leaves(self):
        self.assertEqual(candidate.member_name('inputs.zip'), 'inputs.zip')
        for value in ['', '.', '..', '../inputs.zip', '/inputs.zip', 'dir/file', 'dir\\file',
                      'C:inputs.zip', 'file\n.zip', 'file\r.zip', 'file\x00.zip']:
            with self.subTest(value=value), self.assertRaises(AssertionError):
                candidate.member_name(value)

    def test_exact_size_and_digest_are_required(self):
        raw = b'identity fixture'
        row = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        candidate.checked(raw, row)
        for value in [dict(row, bytes=len(raw) + 1), dict(row, sha256='0' * 64)]:
            with self.subTest(value=value), self.assertRaises(AssertionError):
                candidate.checked(raw, value)

    def fixture(self, root):
        inputs = b'not-a-real-SDK-unit-fixture'
        accepted = dict(schema='maplesu-native-release-acceptance/1', status='ACCEPTED',
                        sourceCommit='b' * 40, runs=[dict(role='acceptance', id='123')])
        acceptance = json.dumps(accepted).encode()
        lock = dict(asset='inputs.zip', bytes=len(inputs), sha256=hashlib.sha256(inputs).hexdigest(),
                    acceptance=dict(asset='ACCEPTED.json', bytes=len(acceptance),
                                    sha256=hashlib.sha256(acceptance).hexdigest()))
        (root / '.github').mkdir()
        (root / '.github/release-inputs.json').write_text(json.dumps(lock))
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('inputs.zip', inputs)
            archive.writestr('ACCEPTED.json', acceptance)
        raw = stream.getvalue()
        run = dict(status='completed', conclusion='success', path='.github/workflows/source.yml',
                   head_sha='b' * 40)
        artifact = dict(expired=False, size_in_bytes=len(raw),
                        digest='sha256:' + hashlib.sha256(raw).hexdigest(),
                        workflow_run=dict(id=123, head_sha='b' * 40))
        return raw, run, artifact

    def test_restore_binds_artifact_to_completed_acceptance(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            raw, run, artifact = self.fixture(root)
            env = root / 'github-env'
            def download(*args, **kwargs):
                kwargs['stdout'].write(raw)
            with patch.object(candidate, 'ROOT', root), patch.object(candidate, 'guard'), \
                    patch.object(candidate, 'github', side_effect=[run, artifact]), \
                    patch.object(candidate.subprocess, 'run', side_effect=download):
                candidate.restore(self.source, '123', '456', root / 'output', env)
            result = json.loads((root / 'output/INPUTS-RESTORED.json').read_text())
            self.assertFalse(result['published'])
            self.assertEqual(result['acceptanceSource'], run['head_sha'])
            self.assertIn('MAPLESU_RELEASE_ACCEPTANCE=', env.read_text())

    def test_wrong_run_or_artifact_rejected_before_download(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            _, run, artifact = self.fixture(root)
            cases = [(dict(run, conclusion='failure'), artifact),
                     (run, dict(artifact, expired=True)),
                     (run, dict(artifact, workflow_run=dict(id=999, head_sha='b' * 40))),
                     (run, dict(artifact, workflow_run=dict(id=123, head_sha='c' * 40)))]
            for index, (observed_run, observed_artifact) in enumerate(cases):
                with self.subTest(index=index), patch.object(candidate, 'ROOT', root), \
                        patch.object(candidate, 'guard'), \
                        patch.object(candidate, 'github', side_effect=[observed_run, observed_artifact]), \
                        patch.object(candidate.subprocess, 'run') as download:
                    with self.assertRaises(AssertionError):
                        candidate.restore(self.source, '123', '456', root / f'output-{index}', root / 'env')
                    download.assert_not_called()
                    self.assertFalse((root / f'output-{index}').exists())

    def test_modified_artifact_rejected_without_environment_publication(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            raw, run, artifact = self.fixture(root)
            def download(*args, **kwargs):
                kwargs['stdout'].write(raw[:-1] + bytes([raw[-1] ^ 1]))
            with patch.object(candidate, 'ROOT', root), patch.object(candidate, 'guard'), \
                    patch.object(candidate, 'github', side_effect=[run, artifact]), \
                    patch.object(candidate.subprocess, 'run', side_effect=download):
                with self.assertRaises(AssertionError):
                    candidate.restore(self.source, '123', '456', root / 'output', root / 'env')
            self.assertFalse((root / 'env').exists())


if __name__ == '__main__':
    unittest.main()
