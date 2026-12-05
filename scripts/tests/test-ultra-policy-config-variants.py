"""Test compiler-bound config payloads, packaging rejection and real loader selection."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--btf', type=Path, help='Optional second captured BTF for the same family')
    args = parser.parse_args()
    reference = args.reference.resolve()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    proof = json.loads((reference / 'config-variants.json').read_text())
    profile = proof['profiles'][0]
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in reference.iterdir() if p.is_file()}
    results = []
    with tempfile.TemporaryDirectory(prefix='policy-variant-tests-') as temporary:
        work = Path(temporary)

        def run(name, mutate, tool, expected):
            directory = work / name / reference.name
            shutil.copytree(reference, directory)
            mutate(directory)
            command = [sys.executable, str(ROOT / 'scripts' / tool), str(directory)]
            if tool == 'build-ultra-policy-bundles.py':
                command += ['--output', str(directory.parent / 'bundles.cpp')]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            passed = result.returncode == 0 if expected is None else result.returncode != 0 and expected in result.stderr
            results.append(dict(name=name, passed=passed, exitCode=result.returncode))
            if not passed:
                raise AssertionError(name + ': ' + result.stdout + result.stderr)

        def change_json(directory, filename, mutate):
            path = directory / filename
            data = json.loads(path.read_text())
            mutate(data)
            path.write_text(json.dumps(data))

        def corrupt_payload(directory):
            path = directory / profile['payload']
            data = bytearray(path.read_bytes()); data[-1] ^= 1
            path.write_bytes(data)

        run('valid-proof', lambda p: None, 'build-ultra-policy-compatibility.py', None)
        run('payload-changed', corrupt_payload, 'build-ultra-policy-compatibility.py', 'Config variant payload changed')
        run('layout-changed', lambda p: change_json(p, profile['layout'], lambda x: x[0].update(size=x[0]['size'] + 1)),
            'build-ultra-policy-compatibility.py', 'Config equivalence layout differs')
        run('layout-required', lambda p: change_json(p, 'config-variants.json', lambda x: x['profiles'][0].pop('layout')),
            'build-ultra-policy-compatibility.py', 'Config variant requires compiled layout')
        run('source-required', lambda p: change_json(p, 'config-variants.json', lambda x: x['profiles'][0].update(sourceSha256={})),
            'build-ultra-policy-compatibility.py', 'Config variant requires compiled source inputs')
        run('header-changed', lambda p: (p / profile['header']).write_text('#undef CONFIG_OTHER\n'),
            'build-ultra-policy-compatibility.py', 'Config equivalence header differs')
        run('valid-package', lambda p: None, 'build-ultra-policy-bundles.py', None)
        run('variant-dropped', lambda p: change_json(p, 'kernel-compatibility.json', lambda x: x.update(payloadVariants=[])),
            'build-ultra-policy-bundles.py', 'missing compiler-verified payload variant')
        run('stale-package', corrupt_payload, 'build-ultra-policy-bundles.py', 'stale compatibility contract')
        bundle = work / 'valid-package/bundles.cpp'
        flags = ['-std=c++20', '-UNDEBUG', '-Wall', '-Wextra', '-Werror',
                 '-fsanitize=address,undefined', '-fno-omit-frame-pointer', *shlex.split(os.environ.get('CPPFLAGS', ''))]
        command = [os.environ.get('CXX', 'c++'), *flags, '-I' + str(ROOT / 'runtime/ultra/policy'),
                   '-I' + str(ROOT / 'runtime/tests'),
                   *[str(ROOT / 'runtime/ultra/policy' / name) for name in
                     ('kernel_payload.cpp', 'kernel_layout.cpp', 'kernel_payload_loader.cpp')],
                   str(ROOT / 'runtime/tests/kernel_policy_config_variant_test.cpp'), str(bundle),
                   '-o', str(work / 'selection-test')]
        subprocess.run(command, check=True, timeout=120)
        for name, btf in [('reference-btf', reference / 'vmlinux.btf'), ('captured-btf', args.btf)]:
            if btf is None:
                continue
            result = subprocess.run([str(work / 'selection-test'), str(btf)], capture_output=True, text=True, timeout=60)
            results.append(dict(name=name, passed=result.returncode == 0, exitCode=result.returncode, output=result.stdout + result.stderr))
            if result.returncode:
                raise AssertionError(name + ': ' + result.stdout + result.stderr)
    after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in reference.iterdir() if p.is_file()}
    record = dict(passed=all(r['passed'] for r in results) and before == after, results=results,
                  referenceUnchanged=before == after, sanitizers=['ASan', 'UBSan'], deviceAccess=False, kernelIoSimulated=True)
    args.output.write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps(record, indent=2))
    return 0 if record['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
