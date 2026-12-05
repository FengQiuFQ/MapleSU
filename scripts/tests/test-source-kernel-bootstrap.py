"""Check kernel build orchestration with isolated file fixtures and recorded commands."""
import argparse
import copy
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'runtime/maplesu-sdk/sdk/tools'))
sys.path.insert(0, str(ROOT / 'scripts'))
import source_backend as SB
from policy_config_profiles import required_profiles

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--json', type=Path)
args = parser.parse_args()
cases = []


def passed(name):
    cases.append(dict(name=name, passed=True))


def rejects(name, action, message):
    try:
        action()
    except ValueError as exc:
        assert message in str(exc), (name, str(exc))
    else:
        raise AssertionError(name + ' accepted invalid input')
    passed(name)


policy = json.loads((ROOT / 'runtime/ultra/policy/kernel_compatibility_profiles.json').read_text())
consumed = {'CONFIG_LTO': 'n', 'CONFIG_LTO_CLANG': 'n',
            'CONFIG_PAGE_BLOCK_ORDER': '11', 'CONFIG_TRIM_UNUSED_KSYMS': 'n'}
requirements = required_profiles(policy, dict(config=consumed))
assert len(requirements) == 7 and sum(is_payload for _, is_payload in requirements) == 4
for identity in ('unlisted-family', 'another-family', ''):
    assert required_profiles(policy, dict(config=consumed, kernelSeries=identity,
        device=identity, release=identity, buildId=identity)) == requirements
passed('consumed configuration selects the same proofs without kernel or device identity')
for missing in consumed:
    partial = {key: value for key, value in consumed.items() if key != missing}
    assert not required_profiles(policy, dict(config=partial))
passed('incomplete consumed configuration does not inherit an unrelated proof matrix')
assert not required_profiles(policy, dict(config=dict(consumed, CONFIG_LTO='y', CONFIG_LTO_CLANG='y',
    CONFIG_PAGE_BLOCK_ORDER='n', CONFIG_TRIM_UNUSED_KSYMS='y')))
passed('a matching reference needs no redundant config proof')
invalid_policy = copy.deepcopy(policy)
invalid_policy['configProfiles'][0]['payloadVariants'].append({'CONFIG_UNDECLARED': 'y'})
rejects('undeclared configuration override', lambda: required_profiles(invalid_policy, dict(config=consumed)),
        'undeclared fields')


assert SB.compiler_target([{'command': 'clang --target=aarch64-none-linux-android31 -c a.cpp'}] * 10) == 'aarch64-none-linux-android31'
passed('backend target comes from all actual API31 compiler commands')
for name, rows in (
        ('empty compiler commands', []),
        ('missing compiler target', [{'command': 'clang -c a.cpp'}]),
        ('mixed compiler targets', [{'command': 'clang --target=aarch64-linux-android21'},
                                    {'command': 'clang --target=aarch64-none-linux-android31'}])):
    rejects(name, lambda rows=rows: SB.compiler_target(rows), 'single compiler target')

work = ROOT / '.tmp/source-kernel-bootstrap-tests'
work.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix='run-', dir=work) as raw:
    directory = Path(raw)
    prepared = directory / 'prepared'
    prepared.mkdir()
    with patch.object(SB.S, 'run') as runner:
        rejects('missing explicit 6.18 preparation paths', lambda: SB.build_kernel_bundle(
            directory / 'missing', source_618=None, objtree_618=None, toolchain_618=None),
            '--kernel-source-618, --kernel-objtree-618, --kernel-toolchain-618')
        runner.assert_not_called()

    source = directory / 'fixture.c'
    assembly = directory / 'fixture.S'
    source.write_text('/* Test fixture, not a kernel program. */\n', encoding='utf-8')
    assembly.write_text('// Test fixture, not a kernel program.\n', encoding='utf-8')
    source_hashes = {SB.S.rel(path): SB.S.sha256_file(path) for path in (source, assembly)}
    families = ['android12-5.10', 'android13-5.15', 'android14-6.1',
                'android15-6.6', 'android16-6.12', 'android17-6.18']
    commands = []

    def write(path, value):
        path.write_text(json.dumps(value), encoding='utf-8')

    def execute(argv, **kwargs):
        argv = list(map(str, argv))
        commands.append(argv)
        script = Path(argv[1]).name
        if script == 'test-ultra-policy-kernel.py':
            assert not set(families).intersection(argv), 'production must use maintained default targets'
            output = Path(argv[argv.index('--output') + 1])
            results = []
            for family in families:
                target = output / family
                target.mkdir(parents=True)
                for name in ('policy-view.so', 'compiled-layout.json', 'target-identity.json',
                             'System.map', 'target.config', 'fixture.c', 'fixture.S',
                             '.fixture.o.cmd', 'maplesu_policy_view.mod'):
                    (target / name).write_text('fixture ' + name, encoding='utf-8')
                if family != 'android12-5.10':
                    (target / 'vmlinux.btf').write_bytes(b'fixture BTF')
                image = target / 'policy-view.so'
                results.append(dict(kernel=family, exitCode=0, picPayload=dict(
                    passed=True, bytes=image.stat().st_size, sha256=SB.S.sha256_file(image))))
            write(Path(argv[argv.index('--save') + 1]), dict(sourcesUnchanged=True,
                hostTests=dict(exitCode=0), results=results, sourceSha256=source_hashes))
        elif script == 'build-ultra-policy-config-declarations.py':
            assert Path(argv[2]).name != 'android17-6.18'
            assert (Path(argv[2]) / 'kernel-compatibility.json').is_file(), 'declarations consume the existing compatibility imports'
            write(Path(argv[2]) / 'config-declarations.json', dict(fixture=True))
        elif script == 'build-ultra-policy-compatibility.py':
            target = Path(argv[2])
            series = target.name.split('-')[-1]
            policy = json.loads((ROOT / 'runtime/ultra/policy/kernel_compatibility_profiles.json').read_text())
            variants = policy['profilesBySeries'].get(series, [])
            write(target / 'kernel-compatibility.json', dict(kernelSeries=series,
                config={key: 'y' for profile in variants for key in profile},
                equivalentConfigs=variants, inputSha256={'policy-view.so': SB.S.sha256_file(target / 'policy-view.so')}))
        elif script == 'build-ultra-policy-bundles.py':
            output = Path(argv[-1])
            output.write_text('// Generated fixture bundle, not a deliverable.\n', encoding='utf-8')
            write(output.with_suffix('.json'), dict(generatedSourceSha256=SB.S.sha256_file(output),
                generatorSha256=SB.S.sha256_file(ROOT / 'scripts/build-ultra-policy-bundles.py'),
                profilePolicySha256=SB.S.sha256_file(ROOT / 'runtime/ultra/policy/kernel_compatibility_profiles.json'),
                profileSelectorSha256=SB.S.sha256_file(ROOT / 'scripts/policy_config_profiles.py'),
                kernelSourceSha256=source_hashes, bundles=[dict(directory=str(Path(path)),
                    sourceSha256={name: SB.S.sha256_file(Path(path) / name) for name in (
                        'policy-view.so', 'compiled-layout.json', 'target-identity.json', 'System.map', 'target.config')})
                    for path in argv[2:argv.index('--output')]]))
        elif script == 'collect-ultra-policy-kbuild-inputs.py':
            output = Path(argv[argv.index('--output') + 1])
            write(output, dict(schema='maplesu-kernel-kbuild-inputs/1',
                inputs=[SB.P.file_record(source, ROOT), SB.P.file_record(assembly, ROOT)]))
        else:
            raise AssertionError(script)
        return SimpleNamespace(returncode=0, stdout='fixture command passed\n', stderr='')

    with patch.object(SB.S, 'run', execute):
        report = SB.build_kernel_bundle(directory / 'kernel', source_618=prepared,
                                       objtree_618=prepared, toolchain_618=prepared)
    bundle = ROOT / report['bundle']
    metadata = json.loads(bundle.with_suffix('.json').read_text())
    inputs = SB.bundle_inputs(bundle)
    assert all(any(path.name == name for path, role in inputs) for name in (
        'kernel-build.json', 'kernel-contracts.json', 'kernel-build-inputs.json',
        'fixture.c', 'fixture.S', '.fixture.o.cmd'))
    assert len(metadata['bundles']) == 6
    passed('default six-family orchestration closes source commands and contracts')
    assert not any(Path(cmd[1]).name == 'build-ultra-policy-config-declarations.py' and
                   Path(cmd[2]).name == 'android17-6.18' for cmd in commands)
    passed('6.18 uses its compatibility tool without DDK declaration path')
    assert [Path(cmd[1]).name for cmd in commands if len(cmd) == 3 and
            Path(cmd[2]).name == 'android13-5.15'] == [
        'build-ultra-policy-compatibility.py', 'build-ultra-policy-config-declarations.py',
        'build-ultra-policy-compatibility.py']
    passed('declaration imports come from base compatibility then refresh the final contract')

    def change_metadata(change):
        changed = copy.deepcopy(metadata)
        change(changed)
        write(bundle.with_suffix('.json'), changed)
        try:
            SB.bundle_inputs(bundle)
        finally:
            write(bundle.with_suffix('.json'), metadata)

    for name, mutate, expected in (
            ('generator drift', lambda m: m.update(generatorSha256='0' * 64), 'generator changed'),
            ('profile policy drift', lambda m: m.update(profilePolicySha256='0' * 64), 'profile policy changed'),
            ('profile selector drift', lambda m: m.update(profileSelectorSha256='0' * 64), 'profile selector changed'),
            ('missing actual Kbuild receipt', lambda m: m.pop('kernelBuildReceipt'), 'kernelBuildReceipt'),
            ('missing actual contract receipt', lambda m: m.pop('kernelContractReceipt'), 'kernelContractReceipt'),
            ('missing sixth family', lambda m: m['bundles'].pop(), 'family coverage differs'),
            ('kernel receipt identity drift', lambda m: m['kernelBuildReceipt'].update(sha256='0' * 64), 'receipt input changed')):
        rejects(name, lambda mutate=mutate: change_metadata(mutate), expected)

    def change_receipt(key, change, expected):
        path = ROOT / metadata[key]['path']
        original = path.read_bytes()
        receipt = json.loads(original)
        change(receipt)
        write(path, receipt)
        changed = copy.deepcopy(metadata)
        changed[key] = SB.P.file_record(path, ROOT)
        write(bundle.with_suffix('.json'), changed)
        try:
            rejects(key + ' ' + expected, lambda: SB.bundle_inputs(bundle), expected)
        finally:
            path.write_bytes(original)
            write(bundle.with_suffix('.json'), metadata)

    change_receipt('kernelBuildReceipt', lambda r: r.update(sourcesUnchanged=False), 'successful six-family')
    change_receipt('kernelBuildReceipt', lambda r: r['results'][0].update(exitCode=1), 'successful six-family')
    change_receipt('kernelBuildReceipt', lambda r: r['results'][0]['picPayload'].update(sha256='0' * 64), 'actual Kbuild payload')
    change_receipt('kernelContractReceipt', lambda r: r['commands'][0].update(exitCode=1), 'command receipt')
    change_receipt('kernelContractReceipt', lambda r: r['inputs'][0].update(sha256='0' * 64), 'receipt input changed')
    change_receipt('kernelContractReceipt', lambda r: r.pop('dependencyReceipt'), 'compiler dependency receipt')
    assert SB.bundle_inputs(bundle)


    assert set(SB.BUNDLE_HOST_REVALIDATABLE_SOURCES) == {
        'runtime/ultra/policy/kernel_payload_loader.cpp',
        'runtime/ultra/policy/kernel_payload_loader.h'}
    passed('host drift exception covers only the executed production loader pair')
    host_source = directory / 'host-loader.cpp'
    host_source.write_text('fixture host before\n', encoding='utf-8')
    host_name = SB.S.rel(host_source)
    built_path = ROOT / metadata['kernelBuildReceipt']['path']
    retained_build = json.loads(built_path.read_text())
    retained_build['sourceSha256'][host_name] = SB.S.sha256_file(host_source)
    write(built_path, retained_build)
    retained_metadata = copy.deepcopy(metadata)
    retained_metadata['kernelBuildReceipt'] = SB.P.file_record(built_path, ROOT)
    original_bundle = bundle.parent / 'retained-policy-bundles.cpp'
    original_bundle.write_bytes(bundle.read_bytes())
    write(original_bundle.with_suffix('.json'), retained_metadata)
    host_source.write_text('fixture host current\n', encoding='utf-8')
    replay_directory = directory / 'host-replay'
    replay_directory.mkdir()
    host_report_path = replay_directory / 'loader-host.json'
    host_receipt_path = replay_directory / 'host-revalidation.json'
    host_report = dict(passed=True, exitCode=0, inputsUnchanged=True,
        sourceSha256={host_name: SB.S.sha256_file(host_source)},
        payloadSha256={row['kernel']: row['picPayload']['sha256'] for row in retained_build['results']},
        layoutSha256={}, btfSha256={family: SB.S.sha256_file(bundle.parent / family / 'vmlinux.btf')
            for family in families if (bundle.parent / family / 'vmlinux.btf').is_file()},
        dynamicPayload={family: False for family in families}, sanitizers=['ASan', 'UBSan'])
    write(host_report_path, host_report)
    for name in ('stdout.log', 'stderr.log'):
        (replay_directory / name).write_text('fixture replay log\n', encoding='utf-8')
    host_receipt = dict(schema='maplesu-policy-bundle-host-revalidation/1', exitCode=0,
        inputsUnchanged=True, originalBundle=SB.P.file_record(original_bundle, ROOT),
        originalMetadata=SB.P.file_record(original_bundle.with_suffix('.json'), ROOT),
        kernelBuildReceipt=retained_metadata['kernelBuildReceipt'],
        kernelContractReceipt=retained_metadata['kernelContractReceipt'],
        dependencyReceipt=json.loads((ROOT / retained_metadata['kernelContractReceipt']['path']).read_text())['dependencyReceipt'],
        sourceSha256={name: SB.S.sha256_file(ROOT / name) for name in retained_build['sourceSha256']},
        producer=SB.P.file_record(ROOT / 'scripts/revalidate-ultra-policy-bundle-host.py', ROOT),
        testProducer=SB.P.file_record(ROOT / 'scripts/tests/test-ultra-policy-loader.py', ROOT),
        python=SB.P.file_record(Path(sys.executable).resolve(), ROOT),
        hostReport=SB.P.file_record(host_report_path, ROOT),
        stdout=SB.P.file_record(replay_directory / 'stdout.log', ROOT),
        stderr=SB.P.file_record(replay_directory / 'stderr.log', ROOT))
    host_receipt['command'] = [str(Path(sys.executable).resolve()), '-B', '-X', 'utf8',
        str(ROOT / 'scripts/tests/test-ultra-policy-loader.py'), '--payloads', str(original_bundle.parent),
        '--output', str(host_report_path)]

    def install_host_fixture(receipt=host_receipt, report=host_report):
        write(host_report_path, report)
        updated_receipt = copy.deepcopy(receipt)
        updated_receipt['hostReport'] = SB.P.file_record(host_report_path, ROOT)
        write(host_receipt_path, updated_receipt)
        updated = dict(retained_metadata, hostRevalidation=SB.P.file_record(host_receipt_path, ROOT))
        write(bundle.with_suffix('.json'), updated)

    with patch.object(SB, 'BUNDLE_HOST_TEST_SOURCES', (host_name,)), \
         patch.object(SB, 'BUNDLE_HOST_REVALIDATABLE_SOURCES', (host_name,)):
        write(bundle.with_suffix('.json'), retained_metadata)
        rejects('host drift without current replay', lambda: SB.bundle_inputs(bundle), 'Kbuild source changed')
        install_host_fixture()
        assert SB.bundle_inputs(bundle)
        passed('current host replay inherits exact unchanged six-family payloads')
        for name, mutate, message in (
                ('failed replay', lambda r: r.update(exitCode=1), 'revalidation is incomplete'),
                ('unstable replay', lambda r: r.update(inputsUnchanged=False), 'revalidation is incomplete'),
                ('wrong invocation', lambda r: r['command'].append('--unexpected'), 'producer differs'),
                ('stale source map', lambda r: r['sourceSha256'].update({host_name: '0' * 64}), 'source coverage differs'),
                ('wrong retained receipt', lambda r: r['kernelBuildReceipt'].update(sha256='0' * 64), 'inheritance differs')):
            changed = copy.deepcopy(host_receipt)
            mutate(changed)
            install_host_fixture(changed)
            rejects(name, lambda: SB.bundle_inputs(bundle), message)
        for name, mutate, message in (
                ('failed host result', lambda r: r.update(exitCode=1), 'source/payload/result differs'),
                ('missing family', lambda r: r['payloadSha256'].pop(families[-1]), 'source/payload/result differs'),
                ('wrong payload', lambda r: r['payloadSha256'].update({families[0]: '0' * 64}), 'source/payload/result differs'),
                ('uncovered host input', lambda r: r['sourceSha256'].update({host_name: '0' * 64}), 'source/payload/result differs'),
                ('missing dynamic family', lambda r: r['dynamicPayload'].pop(families[0]), 'source/payload/result differs'),
                ('wrong BTF', lambda r: r['btfSha256'].update({families[-1]: '0' * 64}), 'layout/BTF differs')):
            changed = copy.deepcopy(host_report)
            mutate(changed)
            install_host_fixture(report=changed)
            rejects(name, lambda: SB.bundle_inputs(bundle), message)
        install_host_fixture()
        prior_source = source.read_bytes()
        source.write_text('changed actual kernel input\n', encoding='utf-8')
        rejects('host replay never overrides kernel compiler drift', lambda: SB.bundle_inputs(bundle), 'receipt input changed')
        source.write_bytes(prior_source)
        prior_log = (replay_directory / 'stdout.log').read_bytes()
        (replay_directory / 'stdout.log').write_text('changed evidence\n', encoding='utf-8')
        rejects('host replay log identity drift', lambda: SB.bundle_inputs(bundle), 'receipt input changed')
        (replay_directory / 'stdout.log').write_bytes(prior_log)
        assert SB.bundle_inputs(bundle)

result = dict(passed=True, cases=cases, deviceAccess=False, kernelCompiled=False,
              scope='Isolated fixture files and mocked Kbuild commands; no runtime or actual Kbuild acceptance')
output = args.json or work / 'test-result.json'
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
print(f'{len(cases)} source kernel bootstrap checks PASS')
