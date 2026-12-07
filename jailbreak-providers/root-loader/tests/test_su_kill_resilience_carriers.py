#!/usr/bin/env python3
"""Host test: the kill-resilient standard-SU mechanism on all three carriers.

The user contract this test encodes: 93260, GhostLock and DirtyFrag share ONE
standard-SU mechanism, and a kernel family that cannot host it fails closed
instead of pretending.

Three statements are checked:

  1. **Carrier mapping.** Every Ultra/hook carrier stages the same L3 asset for
     its own kernel release (`IrImages.stageHookModule`), and the Manager's SU
     publication/endpoint/delivery code has no carrier branch: the same
     `HookSuCompat` publication, the same `HookSuEndpoint` decision, the same
     delivered `maplesu-su` client. Per carrier the test records the measured
     kernel release(s), the KMI the L3 inventory selects, and whether that KMI's
     L3 module carries the boot SDK (the object group that owns the standard-SU
     allowlist and the execve redirect). The table is printed as a JSON matrix.
  2. **Kernel-family capability.** The standard-SU kernel half is compiled only
     into the L3 boot-SDK object group (`-DMSU_SU_COMPAT=1`). Families without a
     boot SDK (5.10/5.15) therefore have no redirect and no op-5 authority: an
     authorised app keeps the device baseline `ENOENT`, fail closed. That is the
     documented unsupported state, not a silent failure.
  3. **Built artifacts (when MAPLESU_L3_FAMILIES_DIR is set).** Every rebuilt
     family module must have passed every gate, speak ABI v3 with op 5, and carry
     (boot-SDK families) or omit (other families) the
     `msu_su_compat_uid_authorized` accessor exactly as its object group says.

No device, image or partition operation is involved.
"""

import json
import os
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LOADER = ROOT / 'jailbreak-providers/root-loader'
CONTRACTS = LOADER / 'contracts'
IR_IMAGES = ROOT / 'manager/src/main/java/dev/maplesu/manager/jailbreak/IrImages.kt'
GHOSTLOCK_HANDOVER = ROOT / 'manager/src/main/java/dev/maplesu/manager/jailbreak/GhostlockHandover.kt'
JAILBREAK_EXECUTOR = ROOT / 'manager/src/main/java/dev/maplesu/manager/jailbreak/JailbreakExecutor.kt'
MAPLESU_93260 = ROOT / 'manager/src/main/java/dev/maplesu/manager/jailbreak/MapleSu93260Attempt.kt'
DIRTYFRAG_ATTEMPT = ROOT / 'jailbreak-providers/android/src/main/java/dev/maplesu/manager/jailbreak/DirtyfragAttempt.java'
HOOK_SU_COMPAT = ROOT / 'manager/src/main/java/dev/maplesu/manager/runtime/HookSuCompat.kt'
HOOK_SU_ENDPOINT = ROOT / 'manager/src/main/java/dev/maplesu/manager/runtime/HookSuEndpoint.kt'
HOOK_SU_COMPATIBILITY = ROOT / 'manager/src/main/java/dev/maplesu/manager/runtime/HookSuCompatibility.kt'
SU_DELIVERY = ROOT / 'manager/src/main/java/dev/maplesu/manager/runtime/SuDelivery.kt'
RUNTIME_DEPLOYMENT = ROOT / 'manager/src/main/java/dev/maplesu/manager/runtime/RuntimeDeployment.kt'
BUILD_ROOT_MODULE = LOADER / 'build_root_module.py'
CLIENT_SOURCE = ROOT / 'runtime/src/su_main.cpp'

sys.path.insert(0, str(LOADER))
import build_root_module as builder                                   # noqa: E402

# The product's carrier decision, at the measured kernel releases this round has
# evidence for. `bootSdkSupported` is what makes the standard-SU kernel half
# possible; it is asserted against build receipts when they are available.
CARRIERS = (
    {
        'carrier': 'MapleSu_93260',
        'releases': ['6.6.89-android15-8-g7e1f3c083cc6-abogki467167594-4k'],
        'expectedKmi': ['android15-6.6'],
        'bootSdkSupported': True,
    },
    {
        'carrier': 'GhostLock',
        'releases': [
            '6.6.89-android15-8-g7e1f3c083cc6-abogki467167594-4k',
            '6.18.21-android17-5-gf957accaf563-ab15926176-4k',
        ],
        'expectedKmi': ['android15-6.6', 'android17-6.18'],
        'bootSdkSupported': True,
    },
    {
        'carrier': 'DirtyFrag',
        # 6.6.66 is the target device this round; the family asset it selects is
        # the same android15-6.6 L3 module, built from the measured 6.6.66 contract
        # for that device.
        'releases': ['6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k'],
        'expectedKmi': ['android15-6.6'],
        'bootSdkSupported': True,
    },
    {
        'carrier': 'DirtyFrag',
        # The same carrier on a KMI whose L3 has no boot SDK: standard SU cannot
        # exist there (no execve redirect, no allowlist, no op-5 authority).
        'releases': ['5.10.226-android12-9-o-gb4f7990ee2d5'],
        'expectedKmi': ['android12-5.10'],
        'bootSdkSupported': False,
        'unsupportedReason': 'L3 family has no boot SDK: no standard-SU redirect',
    },
)


def read(path: Path) -> str:
    return path.read_text(encoding='utf-8')


def kmi_of(release: str):
    """The exact selection rule of `IrImages.l3For` (mirrored, not re-invented)."""
    version = re.match(r'^(\d+\.\d+)', release)
    if not version:
        return None
    android = re.search(r'android(\d+)', release)
    if not android:
        return None
    return 'android%s-%s' % (android.group(1), version.group(1))


class CarrierKillResilienceMatrixTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contracts = {}
        for path in sorted(CONTRACTS.glob('*.json')):
            body = json.loads(read(path))
            cls.contracts[body['kernelRelease']] = (path, body)
        cls.ir_images = read(IR_IMAGES)
        cls.families_dir = os.environ.get('MAPLESU_L3_FAMILIES_DIR', '').strip()
        # family -> build.json (only when the rebuilt artifacts are supplied)
        cls.receipts = {}
        if cls.families_dir:
            for directory in sorted(Path(cls.families_dir).iterdir()):
                receipt = directory / 'build.json'
                if receipt.is_file():
                    cls.receipts[directory.name] = json.loads(read(receipt))
        matrix = []
        for carrier in CARRIERS:
            for release in carrier['releases']:
                contract_path, contract = cls.contracts[release]
                matrix.append({
                    'carrier': carrier['carrier'],
                    'release': release,
                    'kmi': kmi_of(release),
                    'expectedKmi': carrier['expectedKmi'],
                    'contract': str(contract_path.relative_to(ROOT)),
                    'bootSdkRequiredForStandardSu': True,
                    'bootSdkCapable': carrier['bootSdkSupported'],
                    'mechanism': ('execve redirect + HookSuEndpoint; kernel-direct '
                                  'op-5 fallback when the endpoint is gone'
                                  if carrier['bootSdkSupported']
                                  else 'unsupported: fail closed (device baseline ENOENT)'),
                    'unsupportedReason': carrier.get('unsupportedReason'),
                })
        cls.matrix = matrix
        (Path(cls.families_dir) / 'CARRIER-MATRIX.json').write_text(
            json.dumps({'schema': 'maplesu-su-kill-resilience-matrix-v1',
                        'matrix': matrix}, indent=2) + '\n',
            encoding='utf-8') if cls.families_dir else None

    def test_every_carrier_stages_the_shared_l3_module(self):
        """All three carriers feed the same `stageHookModule`, so one mechanism serves them."""
        handover = read(GHOSTLOCK_HANDOVER)
        self.assertIn('IrImages.stageHookModule(context, directory)', handover)
        # GhostLock and 93260 go through GhostlockHandover.stage...
        self.assertIn('GhostlockHandover.stage(', read(JAILBREAK_EXECUTOR))
        self.assertIn('GhostlockHandover.stage(context, request)', read(MAPLESU_93260))
        # ...and DirtyFrag stages the same asset directly.
        self.assertIn('IrImages.stageHookModule(context, directory)',
                      read(DIRTYFRAG_ATTEMPT))
        # The selection rule itself is release -> KMI, with no carrier input.
        selection = self.ir_images[self.ir_images.index('fun l3For('):
                                   self.ir_images.index('fun clear(')]
        self.assertIn('l3Modules["android$android-$version"]', selection)
        self.assertNotIn('carrier', selection.lower())

    def test_carrier_matrix_maps_to_measured_contracts(self):
        for row in self.matrix:
            with self.subTest(carrier=row['carrier'], release=row['release']):
                self.assertIn(row['release'], self.contracts,
                              'the carrier release has no measured contract')
                self.assertIn(row['kmi'], row['expectedKmi'],
                              'the release must select one of the carrier KMIs')
                self.assertTrue(row['contract'].endswith('.json'))
        # 6.6.66 and 6.6.89 are separate measured contracts of the same family.
        self.assertEqual(kmi_of('6.6.66-android15-8-g29d86c5fc9dd-abogki428889875-4k'),
                         'android15-6.6')
        self.assertEqual(kmi_of('6.6.89-android15-8-g7e1f3c083cc6-abogki467167594-4k'),
                         'android15-6.6')
        self.assertEqual(kmi_of('5.10.226-android12-9-o-gb4f7990ee2d5'),
                         'android12-5.10')
        # The two boot-SDK families the carriers use are measured in this tree.
        self.assertIn('6.18.21-android17-5-gf957accaf563-ab15926176-4k', self.contracts)
        self.assertIn('5.10.226-android12-9-o-gb4f7990ee2d5', self.contracts)

    def test_su_publication_and_endpoint_have_no_carrier_branch(self):
        """The mechanism is shared: one publication, one endpoint, one client."""
        # The generic units must not know the carriers at all.
        for path in (HOOK_SU_COMPATIBILITY, SU_DELIVERY, RUNTIME_DEPLOYMENT):
            body = read(path).lower()
            for carrier in ('dirtyfrag', 'ghostlock', '93260', 'maplesu_93260'):
                self.assertNotIn(carrier, body,
                                 '%s must not branch on the carrier' % path.name)
        # The publication/endpoint may read shared boot evidence, but must not
        # dispatch on the carrier (that would be a second mechanism).
        for path in (HOOK_SU_COMPAT, HOOK_SU_ENDPOINT):
            body = read(path)
            for needle in ('when (request.carrier', 'request.carrier ==',
                           'JailbreakAdmission.', 'carrier ==', 'when (carrier'):
                self.assertNotIn(needle, body,
                                 '%s must not dispatch on the carrier' % path.name)
        # Exactly one publication implementation, called from the shared deploy path.
        self.assertIn('HookSuCompat.publish(app)', read(HOOK_SU_COMPATIBILITY))
        self.assertIn('HookSuCompatibility.publish(', read(RUNTIME_DEPLOYMENT))
        # Every carrier gets the same delivered client image.
        self.assertIn('libmaplesu_su.so', read(SU_DELIVERY))
        # The client itself is carrier independent.
        self.assertNotIn('carrier', read(CLIENT_SOURCE).lower())

    def test_standard_su_kernel_half_is_boot_sdk_only(self):
        """The redirect/allowlist/op-5 authority exist only where the boot SDK does."""
        build = read(BUILD_ROOT_MODULE)
        boot_group = build[build.index('if module == L3_MODULE and l3_facts.get("bootSdk")'):
                          build.index('assembled = out_dir')]
        self.assertIn('maplesu_boot_sdk.c', boot_group)
        self.assertIn('-DMSU_SU_COMPAT=1', boot_group)
        # No other object group compiles the compatibility block.
        before = build[:build.index('if module == L3_MODULE and l3_facts.get("bootSdk")')]
        self.assertNotIn('MSU_SU_COMPAT', before)
        kernel = read(LOADER / 'module/maplesu_l3.c')
        # The op-5 authority is behind the boot-SDK define; the other branch is a
        # refuse-everything stub (no silent undefined symbol).
        self.assertIn('#ifdef MAPLESU_L3_BOOT_SDK\nextern int msu_su_compat_uid_authorized',
                      kernel)
        self.assertIn('#else\nstatic int msu_su_compat_uid_authorized', kernel)

    @unittest.skipUnless(os.environ.get('MAPLESU_L3_FAMILIES_DIR', '').strip(),
                         'set MAPLESU_L3_FAMILIES_DIR to the rebuilt family artifacts')
    def test_rebuilt_family_artifacts_match_the_matrix(self):
        # Six family artifacts plus the second 6.6 contract (6.6.66, the
        # DirtyFrag target device): both 6.6 KMI builds carry the boot SDK, and
        # 5.10/5.15 do not (documented unsupported for standard SU).
        expected = {
            '5.10': False, '5.15': False, '6.1': True,
            '6.6': True, '6.12': True, '6.18': True, '6.6.66': True,
        }
        found = {}
        for family, receipt in self.receipts.items():
            key = family if family in expected else family.split('-')[0]
            if key not in expected:
                continue
            found[key] = receipt
            with self.subTest(family=family):
                gates = receipt['gateResult']
                self.assertTrue(gates['ok'], 'a gate is red in ' + family)
                # The L3-7 gate extras carry the ABI record for every family (the
                # legacy-CFI families publish a reduced top-level receipt).
                l3_abi_gate = next(gate for gate in receipt['gates']
                                   if gate.get('id') == 'L3-7')
                self.assertTrue(l3_abi_gate['ok'], 'L3-7 is red in ' + family)
                abi = l3_abi_gate['extras']['abi']
                self.assertEqual(4, abi['version'])
                self.assertEqual('maplesu-l3-abi/4', abi['schema'])
                self.assertEqual(5, abi['opAppSu'])
                self.assertEqual(6, abi['opOrigin'])
                object_group = abi['appSuAuthority']['objectGroup']
                boot_sdk = object_group == 'l3-boot-sdk'
                self.assertEqual(expected[key], boot_sdk,
                                 'the family boot-SDK expectation must match the build')
                self.assertEqual('none', abi['appSuAuthority']['token'],
                                 'the op-5 authority carries no token')
                elf = builder.Elf(Path(self.families_dir) / family / 'maplesu_l3.ko')
                symbol = elf.symbol('msu_su_compat_uid_authorized')
                if boot_sdk:
                    self.assertIsNotNone(symbol,
                                         'the boot-SDK artifact carries the op-5 authority')
                    self.assertEqual('.text', elf.symbol_section(symbol)['name'])
                else:
                    self.assertTrue(symbol is None or symbol['shndx'] == 0,
                                    'a non-boot-SDK artifact must not export the authority')
        # Every family built this round must be present.
        self.assertEqual(set(expected), set(found))

    def test_three_carrier_matrix_is_printed(self):
        """Machine-readable matrix for the evidence bundle (also in CARRIER-MATRIX.json)."""
        payload = json.dumps({'schema': 'maplesu-su-kill-resilience-matrix-v1',
                              'matrix': self.matrix}, indent=2)
        self.assertIn('"carrier"', payload)
        self.assertEqual(5, len(self.matrix), 'three carriers, four release rows')
        print('\n' + payload)


if __name__ == '__main__':
    unittest.main()
