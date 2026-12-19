"""Narrow real producer/consumer provider boundaries; linker and later ABI phase are fixtures."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SDK = ROOT / 'runtime/maplesu-sdk/sdk'
sys.path[:0] = [str(SDK / 'tools'), str(ROOT / 'scripts')]
import source_sdk_delivery as D
import source_provenance as P
spec = importlib.util.spec_from_file_location('next_provider_boundary_builder', SDK / 'build.py')
B = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = B
spec.loader.exec_module(B)


class ReachedSymbols(Exception):
    pass


class ProviderTraceBoundaryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='next-provider-boundary-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.ndk = self.root / 'Program Files (x86)/ndk'
        self.archive = self.write('build/libskroot.a', 'archive fixture')
        self.bare = self.write('Program Files (x86)/ndk/lib/libc.so', 'provider fixture')
        self.provider_archive = self.write('Program Files (x86)/ndk/lib/libcompiler_rt.a', 'archive provider fixture')
        self.tools = {name: self.write('Program Files (x86)/ndk/bin/' + name, 'tool fixture ' + name)
                      for name in ('clang++', 'ld.lld', 'llvm-nm')}
        self.tc = SimpleNamespace(ndk=self.ndk, tool=self.tools.__getitem__)
        self.lines = [*(str(self.archive) + '(member' + str(i) + '.o)' for i in range(260)),
                      str(self.bare), str(self.provider_archive) + '(builtins.o)']

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding='utf-8')
        return path

    def producer(self):
        def link(stage, name, argv, log, code):
            Path(argv[argv.index('-o') + 1]).write_text('linked fixture')
            Path(next(arg.split('=', 1)[1] for arg in argv if arg.startswith('-Wl,-Map='))).write_text('map fixture')
            return SimpleNamespace(returncode=0, stdout='\n'.join(self.lines) + '\n')
        symbols = SimpleNamespace(defined=set(), undefined=set(), weak_defined=set(), weak_undefined=set())
        report = {}
        with patch.multiple(B, LINK_DIR=self.root / 'link', ARCHIVE_OUT=self.archive), \
                patch.object(B.S, 'REPO_ROOT', self.root), patch.object(B, 'run_checked', link), \
                patch.object(B.S, 'nm_symbols', return_value=symbols):
            B.stage_source_validation_archive(self.tc, report)
        return report

    def consumer_report(self):
        report = self.producer()
        validation = report['source_validation']
        # The real producer above is independently asserted in its own tests.
        # Consumer negatives start with a complete, strictly bound provider list.
        validation['link']['providers'] = [P.file_record(path, self.root) for path in (self.bare, self.provider_archive)]
        raw = self.write('raw-gate.json', json.dumps(dict(status='PASS', summary={}, inputs=dict(new=dict(
            sha256=D.sha(self.archive), bytes=self.archive.stat().st_size)))))
        validation.update(raw_gate=P.file_record(raw, self.root))
        gate = dict(status='PASS', exit_code=0, problems=[], reference_equivalence=False, runtime_acceptance=False,
                    historical_reference=dict(status='PASS', summary={}), complete_archive_link=validation['link'])
        report.update(source_selection=True, gate=gate, final_archive_stability=dict(passed=True), stages_run=['pack'],
                      pack=dict(archive=validation['archive']['path'], bytes=validation['archive']['size'],
                                sha256=validation['archive']['sha256']),
                      provenance=dict(toolchain=dict(ndk_root=str(self.ndk))))
        self.write('gate-tools/keyless_gate.py', 'def structural_problems(raw):\n    return []\n')
        return report

    def consume(self, report):
        original_checked = D.checked
        def checked(item, root, build_root=None, bundle_inputs=None):
            if item is report['source_validation']['symbols']:
                raise ReachedSymbols('real provider boundary passed; later ABI is outside this narrow fixture')
            return original_checked(item, root, build_root, bundle_inputs)
        members = dict(members=[dict(name='member' + str(i) + '.o') for i in range(260)])
        with patch.object(D, 'checked', checked), patch.object(D, 'parse_ar', return_value=members):
            D.verify_keyless_source_gate(report, self.root, self.root / 'build', gate_tools=self.root / 'gate-tools')

    def test_producer_keeps_bare_parentheses_path_and_archive_member(self):
        report = self.producer()
        self.assertEqual({(self.root / row['path']).resolve() for row in report['source_validation']['link']['providers']},
                         {self.bare, self.provider_archive})

    def test_producer_plain_paths_are_unchanged(self):
        plain = self.write('plain-ndk/lib/libc.so', 'plain provider')
        self.tc.ndk = self.root / 'plain-ndk'
        self.lines = [str(self.archive) + '(member0.o)', str(plain)]
        report = self.producer()
        self.assertEqual([row['path'] for row in report['source_validation']['link']['providers']], ['plain-ndk/lib/libc.so'])

    def test_consumer_matches_exact_provider_set(self):
        with self.assertRaises(ReachedSymbols):
            self.consume(self.consumer_report())

    def test_consumer_rejects_unknown_existing_provider(self):
        report = self.consumer_report()
        extra = self.write('Program Files (x86)/ndk/lib/unlisted.so', 'unknown provider')
        trace = self.root / report['source_validation']['link']['trace']['path']
        trace.write_text('\n'.join([*self.lines, str(extra)]) + '\n')
        report['source_validation']['link']['trace'] = P.file_record(trace, self.root)
        with self.assertRaisesRegex(AssertionError, 'SOURCE_SDK_KEYLESS_LINK_PROVIDERS'):
            self.consume(report)

    def test_consumer_rejects_empty_provider_list(self):
        report = self.consumer_report()
        report['source_validation']['link']['providers'] = []
        with self.assertRaisesRegex(AssertionError, 'SOURCE_SDK_KEYLESS_LINK_PROVIDERS'):
            self.consume(report)

    def test_consumer_rejects_provider_bytes_drift(self):
        report = self.consumer_report()
        self.bare.write_text('changed bytes')
        with self.assertRaisesRegex(AssertionError, 'SOURCE_SDK_KEYLESS_TOOL'):
            self.consume(report)

    def test_producer_rejects_provider_outside_ndk(self):
        self.lines.append(str(self.write('other/provider.so', 'external provider')))
        with self.assertRaisesRegex(B.StageError, 'selected an external provider'):
            self.producer()


if __name__ == '__main__':
    unittest.main(verbosity=2)
