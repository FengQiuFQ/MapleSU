"""Run the real uninstall watchdog and process-bound SDK storage scope on Linux."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / 'android').mkdir(exist_ok=True)
    (out / 'android/log.h').write_text(
        '#pragma once\n#define ANDROID_LOG_WARN 5\n'
        'inline int __android_log_print(int, const char*, const char*, ...) { return 0; }\n')
    # The Linux runner is an ordinary user. Model the already elevated worker
    # only at getuid; no host credentials, namespaces or files are changed.
    (out / 'uid.cpp').write_text(
        '#include <sys/types.h>\nextern "C" uid_t __wrap_getuid() { return 0; }\n')
    sdk = ROOT / 'runtime/maplesu-sdk/sdk'
    fixture = sdk / 'tools/tests/module_state'
    common_sources = [ROOT / 'runtime/ultra/bridge/uninstall_callback_watchdog.cpp',
                      fixture / 'boundaries.cpp', sdk / 'src/module_base/module_base_disk_storage.cpp']
    sources = [*common_sources, ROOT / 'runtime/tests/ultra_uninstall_storage_scope_test.cpp',
               ROOT / 'runtime/tests/ultra_uninstall_watchdog_test.cpp',
               ROOT / 'runtime/tests/ultra_uninstall_callback_fixture.cpp']
    common_flags = [os.environ.get('CXX', 'c++'), '-std=c++20', '-O1', '-g', '-UNDEBUG',
               '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-fno-pie',
               '-ffunction-sections', '-fdata-sections', '-DMAPLESU_UNINSTALL_CALLBACK_TIMEOUT_MS=100',
               *['-I' + str(p) for p in (out, fixture / 'include', fixture,
                                        sdk / 'include', sdk.parent / 'include')]]
    common_link = [
               '-Wl,--gc-sections,--wrap=getuid,--wrap=fork,--wrap=chmod,--wrap=fchmod',
               '-Wl,--wrap=setxattr,--wrap=fsetxattr,--wrap=maplesu_module_uninstall_callback',
               '-no-pie']
    command = [*common_flags, *map(str, [sources[3], *common_sources]), str(out / 'uid.cpp'),
               *common_link, '-o', str(out / 'uninstall-storage')]
    watchdog_command = [*common_flags, *map(str, [*sources[4:], *common_sources]),
                        *common_link, '-o', str(out / 'uninstall-watchdog')]
    records = []
    for name, argv in [('compile', command), ('run', [str(out / 'uninstall-storage')]),
                       ('watchdog-compile', watchdog_command), ('watchdog-run', [str(out / 'uninstall-watchdog')])]:
        result = subprocess.run(argv, capture_output=True, timeout=120)
        (out / (name + '.stdout')).write_bytes(result.stdout)
        (out / (name + '.stderr')).write_bytes(result.stderr)
        records.append(dict(name=name, argv=argv, exitCode=result.returncode))
        print(result.stdout.decode(errors='replace') + result.stderr.decode(errors='replace'), end='', flush=True)
        if result.returncode:
            break
    passed = len(records) == 4 and all(row['exitCode'] == 0 for row in records)
    (out / 'RESULT.json').write_text(json.dumps(dict(passed=passed, commands=records,
        sources={p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
        kernelAuthenticationSimulated=True, deviceAccess=False,
        sanitizers=['ASan', 'UBSan']), indent=2) + '\n')
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
