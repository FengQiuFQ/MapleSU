#!/usr/bin/env python3
"""Exercise the complete OEM producer with host kernel/service failure seams."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[4]
KERNEL = HERE.parent


def strip_includes(source):
    return re.sub(r'^#include[^\n]*\n', '', source, flags=re.MULTILINE)


def definition(source, signature):
    start = source.index(signature)
    cursor = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[cursor] == '{') - (source[cursor] == '}')
        cursor += 1
    return source[start:cursor] + ';\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--source', type=Path, default=KERNEL / 'manager_early_oem.c')
    parser.add_argument('--cc', default=os.environ.get('MAPLESU_HOST_CC') or shutil.which('cc') or
                        shutil.which('gcc') or 'C:/msys64/ucrt64/bin/gcc.exe')
    parser.add_argument('--baseline', type=Path)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    inputs = [args.source, KERNEL / 'manager_early_oem.h', KERNEL / 'manager_early_fixed.h',
              KERNEL / 'manager_deployment_namespace.h', KERNEL / 'manager_management.h',
              KERNEL / 'manager_su_gate.h', KERNEL / 'manager_su_gate.c',
              ROOT / 'runtime/ultra/authorization/request_protocol.h',
              HERE / 'oem_diagnostics_fixture.c', Path(__file__)]
    hashes = {}
    source_paths = {}
    for path in inputs:
        relative = path.resolve().relative_to(ROOT) if path.resolve().is_relative_to(ROOT) else Path(path.name)
        destination = out / 'inputs' / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        data = path.read_bytes()
        destination.write_bytes(data)
        hashes[str(relative)] = hashlib.sha256(data).hexdigest()
        source_paths[str(relative)] = path
    types = ''.join(strip_includes((KERNEL / name).read_text(encoding='utf-8')) + '\n' for name in
                    ('manager_early_fixed.h', 'manager_deployment_namespace.h', 'manager_su_gate.h',
                     'manager_early_oem.h'))
    management = (KERNEL / 'manager_management.h').read_text(encoding='utf-8')
    types += definition(management, 'enum msu_runtime_service_kind {')
    types += definition(management, 'struct msu_runtime_service_descriptor {')
    source = strip_includes(args.source.read_text(encoding='utf-8'))
    # The kernel uses LP64; the Windows test compiler uses LLP64.
    if os.name == 'nt':
        source = re.sub(r'\bunsigned long\b(?! long)', 'uintptr_t', source)
        types = re.sub(r'\bunsigned long\b(?! long)', 'uintptr_t', types)
    (out / 'types.inc').write_text(types, encoding='utf-8')
    (out / 'oem.inc').write_text(source, encoding='utf-8')
    (out / 'gate.inc').write_text(strip_includes((KERNEL / 'manager_su_gate.c').read_text(encoding='utf-8')),
                                encoding='utf-8')
    fixture = out / 'inputs' / (HERE / 'oem_diagnostics_fixture.c').relative_to(ROOT)
    executable = out / ('oem-diagnostics.exe' if os.name == 'nt' else 'oem-diagnostics')
    command = [args.cc, '-std=gnu11', '-O1', '-Wall', '-Wextra', '-Werror',
               '-Wno-unused-parameter', '-falign-functions=4', '-I' + str(out),
               '-I' + str(out / 'inputs/runtime/ultra/authorization'), str(fixture), '-o', str(executable)]
    environment = dict(os.environ)
    environment['PATH'] = str(Path(args.cc).resolve().parent) + os.pathsep + environment.get('PATH', '')
    built = subprocess.run(command, capture_output=True, text=True, env=environment, timeout=45)
    (out / 'compile.log').write_text(built.stdout + built.stderr, encoding='utf-8')
    results = []
    if not built.returncode:
        listed = subprocess.run([str(executable), '--list'], capture_output=True, text=True,
                                env=environment, check=True, timeout=5)
        for case in listed.stdout.splitlines():
            ran = subprocess.run([str(executable), case], capture_output=True, text=True,
                                 env=environment, timeout=5)
            output = ran.stdout + ran.stderr
            (out / (case + '.log')).write_text(output, encoding='utf-8')
            semantic = next((json.loads(line[8:]) for line in ran.stdout.splitlines()
                             if line.startswith('RECEIPT ')), None)
            results.append({'case': case, 'command': [str(executable), case],
                            'exitCode': ran.returncode, 'semantic': semantic})
            print(f'{case}: exit={ran.returncode}')
    passed = not built.returncode and bool(results) and all(not row['exitCode'] for row in results)
    comparison = None
    if args.baseline:
        baseline = json.loads(args.baseline.read_text(encoding='utf-8'))
        before = {row['case']: row['semantic'] for row in baseline['cases']}
        after = {row['case']: row['semantic'] for row in results}
        comparison = all(name in after and after[name] == semantic for name, semantic in before.items())
        passed &= comparison
    ending_hashes = {name: hashlib.sha256(path.read_bytes()).hexdigest()
                     for name, path in source_paths.items()}
    source_stable = ending_hashes == hashes
    passed &= source_stable
    receipt = {'passed': passed, 'compileExit': built.returncode, 'compileCommand': command,
               'cases': results, 'sourceSha256': hashes, 'baselineSemanticMatch': comparison,
               'endingSourceSha256': ending_hashes, 'sourceHashesStable': source_stable,
               'scope': 'Complete production OEM translation unit and real gate emitter; kernel reads/writes, locks, '
                        'symbol resolution and runtime services are host fixtures. Failure errno is Linux-native. '
                        'No ARM instruction execution, hardware PAC/BTI/CFI, concurrency, device or APK qualification.',
               'deviceOperations': False, 'formalArtifactBuilt': False}
    (out / 'RESULT.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    if built.returncode:
        print(built.stdout + built.stderr, end='')
    print(f'passed={passed} cases={len(results)} baselineSemanticMatch={comparison}')
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
