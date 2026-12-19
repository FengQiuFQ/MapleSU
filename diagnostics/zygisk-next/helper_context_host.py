"""Execute existing Helper fixtures with the real WorkerScope/fork/exec chain on Actions."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
SDK = ROOT / 'runtime/maplesu-sdk/sdk'
TEST = SDK / 'tools/tests/p6_boot'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--out', type=Path, required=True)
args = parser.parse_args()
OUT = args.out.resolve()
OUT.mkdir(parents=True, exist_ok=False)
sources = [SDK / ('src/helper/' + name) for name in ('helper_boot.cpp', 'helper_session.cpp', 'helper_text.cpp')]
inputs = [*sources, *TEST.glob('*.cpp'), *TEST.glob('*.h'), Path(__file__),
    SDK / 'include/maplesu_storage_worker_private.h', ROOT / 'runtime/ultra/boot/bootstrap_finish.c']
before = {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}
commands, state, error = [], 'PREPARE', None


def run(name, command):
    started = time.monotonic()
    done = subprocess.run(list(map(str, command)), cwd=OUT, capture_output=True, timeout=90)
    (OUT / (name + '.log')).write_bytes(done.stdout + done.stderr)
    commands.append(dict(name=name, argv=list(map(str, command)), exitCode=done.returncode,
        elapsedSeconds=round(time.monotonic() - started, 3)))
    print(name, done.returncode, flush=True)
    if done.returncode:
        print((done.stdout + done.stderr).decode(errors='replace')[-6000:], flush=True)
        raise RuntimeError(name + ' exit=' + str(done.returncode))


base = ['g++', '-std=c++20', '-O1', '-Wall', '-Wextra', '-Werror',
    '-I' + str(SDK / 'src/helper'), '-I' + str(SDK / 'include'),
    '-I' + str(ROOT / 'runtime/maplesu-sdk/include'), '-I' + str(TEST)]
try:
    run('compiler', ['g++', '--version'])
    state = 'COMPILE_SESSION'
    run('compile-session', [*base, TEST / 'test_session_read.cpp', *sources[1:], '-o', OUT / 'session-read'])
    state = 'EXECUTE_SESSION'
    run('session', ['sudo', str(OUT / 'session-read')])
    state = 'COMPILE_BOOT'
    run('compile-finish', ['gcc', '-O1', '-Wall', '-Wextra', '-Werror', '-c',
        ROOT / 'runtime/ultra/boot/bootstrap_finish.c', '-o', OUT / 'finish.o'])
    run('compile-boot', [*base, TEST / 'test_boot.cpp', TEST / 'worker_boundary.cpp', *sources,
        OUT / 'finish.o', '-o', OUT / 'boot-test'])
    state = 'EXECUTE_BOOT'
    run('boot', ['sudo', str(OUT / 'boot-test')])
    state = 'PASSED'
except Exception as failure:
    error = str(failure)
finally:
    stable = all(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == value for name, value in before.items())
    result = dict(passed=state == 'PASSED' and stable, stage=state, error=error, inputs=before,
        sourceInputsStable=stable, commands=commands, deviceExecuted=False,
        actualProduct=['helper_boot.cpp', 'helper_session.cpp', 'WorkerScope', 'fork', 'exec', 'wait'],
        explicitBoundaryMocks=['kernel auth/Root/procattr', 'SELinux attr reads', 'bootstrap vendor/core'])
    (OUT / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n')
if not result['passed']:
    raise SystemExit(1)
