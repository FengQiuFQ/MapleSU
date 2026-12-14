"""Linux regression for first-boot paired-backend delivery, atomicity and loading.

Run as root (or with sudo). Only generated paths below --out are modified.
security.selinux is modeled by a user xattr; the DSO, loader, byte comparisons,
private publisher, nofollow walks, fork, interrupted process and fsync are real.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'runtime/maplesu-sdk/sdk/tools'))
import build_helper as H

SCENARIOS = ['fresh', 'idempotent', 'truncated', 'same_note_changed_bytes', 'short_write',
             'write_failure', 'label_failure', 'file_sync_failure', 'directory_sync_failure',
             'rename_failure', 'readback_corruption', 'readback_access_failure', 'power_loss', 'symlink_parent',
             'unsafe_parent', 'symlink_file', 'hardlink', 'nonroot']


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--loader-source', type=Path,
                        default=ROOT / 'runtime/ultra/policy/environment_loader.c')
    parser.add_argument('--publisher-source', type=Path,
                        default=ROOT / 'runtime/ultra/policy/environment_backend_publish.cpp')
    parser.add_argument('--scenario', action='append', choices=SCENARIOS)
    args = parser.parse_args()
    if os.name != 'posix' or os.geteuid() != 0:
        parser.error('Run this Linux filesystem regression as root or with sudo')
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    policy = out / 'policy-root'
    pairing = out / 'pairing'
    pairing.mkdir()
    backend = pairing / 'fixture.so'
    commands, tests, errors = [], [], []
    loader = args.loader_source.resolve()
    publisher = args.publisher_source.resolve()
    seeds = [Path(__file__).resolve(), Path(H.__file__), loader,
             publisher,
             ROOT / 'runtime/ultra/upgrade/executable_publish.cpp',
             ROOT / 'runtime/ultra/upgrade/executable_publish.h',
             ROOT / 'runtime/tests/policy_boot_backend_test.cpp',
             ROOT / 'runtime/maplesu-sdk/include/module_err_def.h']
    before = {str(p): sha(p) for p in seeds}

    def run(name, command, test=False):
        done = subprocess.run(list(map(str, command)), cwd=ROOT, capture_output=True,
                              text=True, encoding='utf-8', errors='replace', timeout=90)
        commands.append({'name': name, 'argv': list(map(str, command)), 'exitCode': done.returncode})
        (out / (name + '.log')).write_text(done.stdout + done.stderr, encoding='utf-8')
        print(name, done.returncode, done.stdout + done.stderr, flush=True)
        if test:
            tests.append({'name': name, 'passed': done.returncode == 0})
        elif done.returncode:
            raise RuntimeError(name + ' failed')
        return done

    try:
        source = out / 'backend.c'
        source.write_text('#include <stdio.h>\n'
            '__attribute__((constructor)) static void start(void){FILE*f=fopen(' + json.dumps(str(policy / 'constructor')) +
            ',"w");if(f)fclose(f);}\nint maplesu_environment_policy_start(void){return 0;}\n', encoding='utf-8')
        run('backend-compile', ['gcc', '-shared', '-fPIC', '-Wl,--build-id=sha1', source, '-o', backend])
        image = backend.read_bytes()
        named_backend = pairing / ('fixture.' + sha(backend) + '.so')
        backend.rename(named_backend)
        backend = named_backend
        phoff, = struct.unpack_from('<Q', image, 32)
        phentsize, phnum = struct.unpack_from('<HH', image, 54)
        offset = next(struct.unpack_from('<Q', image, phoff + i * phentsize + 8)[0]
                      for i in range(phnum) if struct.unpack_from('<I', image, phoff + i * phentsize)[0] == 4)
        namesz, descsz, _ = struct.unpack_from('<III', image, offset)
        note = image[offset:offset + 12 + ((namesz + 3) & ~3) + ((descsz + 3) & ~3)]
        header = pairing / 'environment_backend_identity.h'
        header.write_text('#pragma once\n#define MAPLESU_POLICY_BACKEND_FILE "' + backend.name + '"\n'
            + f'#define MAPLESU_POLICY_BACKEND_SIZE {len(image)}\n#define MAPLESU_POLICY_BACKEND_NOTE_OFFSET {offset}\n'
            + 'static const unsigned char maplesu_policy_backend_note[] = {' + ','.join(map(str, note)) + '};\n', encoding='utf-8')
        assembly = out / 'paired_backend.S'
        H.write_paired_backend_source(assembly, backend)
        includes = ['-I' + str(pairing), '-I' + str(ROOT / 'runtime/maplesu-sdk/include'),
                    '-I' + str(ROOT / 'runtime/ultra/policy')]
        instrument = ['-UNDEBUG', '-Wall', '-Wextra', '-Werror', '-O1', '-g',
                      '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-fno-pie']
        define = '-DMAPLESU_POLICY_DIRECTORY=' + json.dumps(str(policy))
        loader_object = out / 'loader.o'
        run('loader-compile', ['gcc', '-std=c11', '-D_GNU_SOURCE', '-DMAPLESU_SOURCE_HELPER=1',
             *instrument, *includes, define, '-c', loader, '-o', loader_object])
        binary = out / 'boot-backend-test'
        run('entry-compile', ['c++', '-std=c++20', *instrument, *includes, define,
             publisher,
             ROOT / 'runtime/ultra/upgrade/executable_publish.cpp',
             ROOT / 'runtime/tests/policy_boot_backend_test.cpp', assembly, loader_object,
             '-Wl,--wrap=write,--wrap=fsync,--wrap=fsetxattr,--wrap=fgetxattr,--wrap=renameat',
             '-Wl,--wrap=getuid,--wrap=geteuid', '-no-pie', '-ldl', '-o', binary])
        for scenario in args.scenario or SCENARIOS:
            run(scenario, [binary, scenario], test=True)

        # The actual build entry rejects wrong digest/size/note before a compiler
        # can embed a DSO, even if its generated filename/header looks plausible.
        (pairing / 'backend-identity.json').write_text(json.dumps({
            'fileName': backend.name, 'size': len(image), 'sha256': '0' * 64,
            'noteOffset': offset, 'noteHex': note.hex()}), encoding='utf-8')
        archive = out / 'fixture.a'
        archive.write_bytes(b'fixture archive; rejection precedes link')
        rejected = False
        try:
            H.build_helper(None, out / 'never-built', sdk_archive=archive, backend_identity=header)
        except H.HelperBuildError as error:
            rejected = error.code == H.EXIT_MANIFEST and 'paired backend input invalid' in str(error)
        tests.append({'name': 'build-entry-rejects-wrong-digest', 'passed': rejected})
        print('build-entry-rejects-wrong-digest', rejected, flush=True)
    except Exception as error:
        errors.append(str(error))
    after = {str(p): sha(p) for p in seeds}
    result = {'passed': not errors and before == after and all(row['passed'] for row in tests),
              'recordedAt': datetime.now(timezone.utc).isoformat(), 'commands': commands,
              'tests': tests, 'errors': errors, 'sourceSha256': before, 'sourceUnchanged': before == after,
              'deviceAccess': False, 'sanitizers': ['ASan', 'UBSan'],
              'scope': 'Actual first-boot loader, embedded paired DSO and shared atomic writer; host ELF and user xattr stand in for Android DSO/SELinux. No device effect claimed.'}
    (out / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'passed': result['passed'], 'tests': len(tests), 'errors': errors}), flush=True)
    raise SystemExit(0 if result['passed'] else 1)


if __name__ == '__main__':
    main()
