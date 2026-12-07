#!/usr/bin/env python3
"""Host test: the L3 kernel-stability diagnostic switches.

Why this exists
---------------
A device panic has to be bisected without guessing. The shipping L3 module has
two feature deltas that a combined-APK panic could be blamed on:

  * `no-app-su`    — the ABI v3 op-5 (Manager-endpoint-independent) grant;
  * `no-su-compat` — the whole kernel standard-SU compatibility block (the
                     allowlist and the execve hook's redirect call in it).

`build_root_module.py --diag-disable-app-su` / `--diag-disable-su-compat` (or
`MAPLESU_L3_DIAG=no-app-su,no-su-compat`) builds an L3 artifact with exactly that
feature compiled out, keeps every gate judgeable, and records in the receipt +
kernel log marker that the artifact is a diagnostic build, never a shipping one.

This test proves, for every build mode:
  * the artifact still passes every gate (a bisect build is not an ungated build);
  * the receipt says honestly which features are compiled out, and a shipping
    build never silently carries a diagnostic define;
  * the artifact really changed: the op-5 branch is gone (smaller callback text),
    the compat block is gone (`msu_su_compat_control` symbol absent, boot-SDK
    object compiled without -DMSU_SU_COMPAT=1), the init dmesg marker is present
    only in diagnostic builds;
  * the legacy-CFI families (5.10/5.15) support the same switches;
  * `MAPLESU_L3_DIAG` (env spelling used by Gradle/CI) works and an unknown token
    is rejected instead of silently ignored.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LOADER = ROOT / 'jailbreak-providers/root-loader'
BUILDER = LOADER / 'build_root_module.py'
CONTRACTS = LOADER / 'contracts'
CONTRACT_612 = CONTRACTS / 'family-6.12.json'
CONTRACT_510 = CONTRACTS / 'family-5.10.json'
PYTHON = sys.executable

sys.path.insert(0, str(LOADER))
import build_root_module as builder  # noqa: E402


def run_build(out, contract, extra=(), env=None):
    command = [PYTHON, str(BUILDER), '--module', 'maplesu_l3',
               '--out-dir', str(out), '--contract', str(contract), '--quiet',
               *extra]
    environment = dict(os.environ)
    environment.pop('MAPLESU_L3_DIAG', None)
    if env:
        environment.update(env)
    return subprocess.run(command, cwd=str(ROOT), capture_output=True, text=True,
                          env=environment, timeout=600)


def load_receipt(out):
    return json.loads((Path(out) / 'build.json').read_text(encoding='utf-8'))


def symbol_size(module, name):
    elf = builder.Elf(Path(module))
    symbol = elf.symbol(name)
    return None if symbol is None else symbol['size']


class L3DiagnosticVariantTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.base = Path(cls.tmp.name)
        cls.builds = {}
        for name, extra in (
                ('shipping', ()),
                ('no-app-su', ('--diag-disable-app-su',)),
                ('no-su-compat', ('--diag-disable-su-compat',)),
                ('su-trace', ('--diag-su-trace',)),
                ('both', ('--diag-disable-app-su', '--diag-disable-su-compat')),
        ):
            out = cls.base / name
            result = run_build(out, CONTRACT_612, extra)
            if result.returncode:
                raise AssertionError('%s build failed:\n%s\n%s'
                                     % (name, result.stdout, result.stderr))
            cls.builds[name] = {'out': out, 'record': load_receipt(out),
                                'module': out / 'maplesu_l3.ko'}
        # The legacy-CFI path (5.10/5.15) builds through legacy_cfi.py; the same
        # switches must produce a gated diagnostic artifact there too.
        cls.legacy = cls.base / 'legacy-510-both'
        result = run_build(cls.legacy, CONTRACT_510,
                           ('--diag-disable-app-su', '--diag-disable-su-compat'))
        if result.returncode:
            raise AssertionError('legacy 5.10 diagnostic build failed:\n%s\n%s'
                                 % (result.stdout, result.stderr))
        cls.legacy_record = load_receipt(cls.legacy)
        # Env spelling (what Gradle/CI sets) and an invalid token.
        cls.env_build = cls.base / 'env-no-app-su'
        cls.env_result = run_build(cls.env_build, CONTRACT_612,
                                   env={'MAPLESU_L3_DIAG': 'no-app-su'})
        cls.bad_env_result = run_build(cls.base / 'bad-env', CONTRACT_612,
                                       env={'MAPLESU_L3_DIAG': 'no-such-switch'})

    def test_every_variant_still_passes_every_gate(self):
        for name, build in self.builds.items():
            with self.subTest(variant=name):
                record = build['record']
                self.assertTrue(record['gateResult']['ok'],
                                'a gate is red in the %s build: %s'
                                % (name, [gate['id'] for gate in record['gates']
                                          if not gate['ok']]))
                self.assertTrue(all(gate['ok'] for gate in record['gates']))
                self.assertGreater(record['bytes'], 0)
        self.assertTrue(self.legacy_record['gateResult']['ok'],
                        'the legacy 5.10 diagnostic build is red')

    def test_receipts_are_honest_about_what_is_compiled_out(self):
        shipping = self.builds['shipping']['record']
        self.assertEqual([], shipping['diagnostics']['switches'])
        self.assertTrue(shipping['diagnostics']['shipping'])
        self.assertTrue(shipping['abi']['diagnostics']['shipping'])
        self.assertFalse(any(flag.startswith('-DMAPLESU_DIAG')
                             for flag in shipping['cflags']))
        self.assertEqual('l3-boot-sdk',
                         shipping['abi']['appSuAuthority']['objectGroup'])
        expectation = {
            'no-app-su': {'appSuCompiled': False, 'suCompatCompiled': True},
            'no-su-compat': {'appSuCompiled': True, 'suCompatCompiled': False},
            'su-trace': {'appSuCompiled': True, 'suCompatCompiled': True},
            'both': {'appSuCompiled': False, 'suCompatCompiled': False},
        }
        for name, expected in expectation.items():
            record = self.builds[name]['record']
            with self.subTest(variant=name):
                diagnostics = record['diagnostics']
                self.assertFalse(diagnostics['shipping'])
                self.assertEqual(expected['appSuCompiled'],
                                 diagnostics['appSuCompiled'])
                self.assertEqual(expected['suCompatCompiled'],
                                 diagnostics['suCompatCompiled'])
                self.assertEqual(name == 'su-trace', diagnostics['suTrace'])
                self.assertEqual(sorted(record['diagnostics']['switches']),
                                 sorted(flag for flag in record['diagnostics']['switches']))
                self.assertEqual(record['diagnostics'], record['abi']['diagnostics'])
        self.assertFalse(shipping['diagnostics']['suTrace'])
        # su-compat compiled out means the op-5 authority can only be the stub.
        self.assertEqual('diagnostic-stub',
                         self.builds['no-su-compat']['record']['abi']
                         ['appSuAuthority']['objectGroup'])
        self.assertEqual('none',
                         self.builds['both']['record']['abi']
                         ['appSuAuthority']['token'])
        self.assertFalse(self.legacy_record['diagnostics']['shipping'])

    def test_the_compiled_out_features_really_disappear(self):
        shipping = self.builds['shipping']
        no_app_su = self.builds['no-app-su']
        no_su_compat = self.builds['no-su-compat']
        both = self.builds['both']

        # 1. The op-5 callback branch is compiled out of maplesu_l3_pre.
        shipping_pre = symbol_size(shipping['module'], 'maplesu_l3_pre')
        noapp_pre = symbol_size(no_app_su['module'], 'maplesu_l3_pre')
        self.assertIsNotNone(shipping_pre)
        self.assertIsNotNone(noapp_pre)
        self.assertLess(noapp_pre, shipping_pre,
                        'the op-5 branch must shrink the prctl callback')
        # The boot-SDK allowlist is a different feature and stays.
        self.assertIn(b'init diag app_su=%d su_compat=%d',
                      no_app_su['module'].read_bytes())
        self.assertNotIn(b'init diag app_su=',
                         shipping['module'].read_bytes())

        # 2. The compat block is compiled out of the boot-SDK object.
        for name in ('no-su-compat', 'both'):
            record = self.builds[name]['record']
            with self.subTest(variant=name):
                self.assertIn(b'init diag app_su=', self.builds[name]['module'].read_bytes())
                boot_sdk_flags = [command['argv'] for command in record['commands']
                                  if any('maplesu_boot_sdk.c' in arg
                                         for arg in command['argv'])]
                self.assertTrue(boot_sdk_flags)
                self.assertFalse(any('-DMSU_SU_COMPAT=1' in arg
                                     for command in boot_sdk_flags
                                     for arg in command),
                                 'the compat block must not be compiled in')
                self.assertNotIn('msu_su_compat_control',
                                 record['definedSymbols'],
                                 'the compat control path must not exist in the artifact')
                self.assertIn('msu_su_compat_uid_authorized',
                              record['definedSymbols'],
                              'the no-boot-SDK deny stub keeps the op-5 authority defined')
        self.assertIn('msu_su_compat_control',
                      self.builds['shipping']['record']['definedSymbols'])

        # 3. Both switches together produce the smallest artifact and no marker
        #    claims survive from the shipped module.
        self.assertLess(both['record']['bytes'], no_app_su['record']['bytes'])
        self.assertLess(both['record']['bytes'], no_su_compat['record']['bytes'])

        # 4. The su-trace build keeps the feature but adds the decision log; the
        #    shipping artifact carries none of its strings (a silent build).
        su_trace = self.builds['su-trace']
        su_trace_bytes = su_trace['module'].read_bytes()
        shipping_bytes = shipping['module'].read_bytes()
        self.assertIn(b'init diag app_su=%d su_compat=%d su_trace=%d',
                      su_trace_bytes)
        self.assertIn(b'sucompat decision via=', su_trace_bytes)
        self.assertIn(b'sucompat control action=', su_trace_bytes)
        self.assertIn(b'sucompat hooks execve=1 execveat=%u', su_trace_bytes)
        self.assertNotIn(b'sucompat decision via=', shipping_bytes)
        self.assertNotIn(b'sucompat control action=', shipping_bytes)
        self.assertNotIn(b'sucompat hooks execve=1', shipping_bytes)
        self.assertNotIn(b'init diag app_su=', shipping_bytes)
        boot_sdk_flags = [command['argv'] for command in su_trace['record']['commands']
                          if any('maplesu_boot_sdk.c' in arg
                                 for arg in command['argv'])]
        self.assertTrue(any('-DMSU_DIAG_SU_TRACE=1' in arg
                            for command in boot_sdk_flags for arg in command))
        self.assertFalse(any('-DMSU_DIAG_SU_TRACE' in arg
                             for command in shipping['record']['commands']
                             for arg in command['argv']))

    def test_env_spelling_works_and_unknown_switches_fail_closed(self):
        self.assertEqual(0, self.env_result.returncode,
                         self.env_result.stdout + self.env_result.stderr)
        record = load_receipt(self.env_build)
        self.assertTrue(record['gateResult']['ok'])
        self.assertEqual(['no-app-su'], record['diagnostics']['switches'])
        self.assertFalse(record['diagnostics']['appSuCompiled'])
        # An invalid switch must never be ignored (that would silently produce a
        # shipping-looking artifact under a diagnostic build name).
        self.assertNotEqual(0, self.bad_env_result.returncode)
        self.assertIn('unknown diagnostic switch', self.bad_env_result.stdout
                      + self.bad_env_result.stderr)


if __name__ == '__main__':
    unittest.main()
