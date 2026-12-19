"""Run the real module launcher and original Next script; ARM64 Next entry is a recorder."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--out', type=Path, required=True)
args = parser.parse_args()
OUT = args.out.resolve()
OUT.mkdir(parents=True, exist_ok=False)
assert os.geteuid() == 0 and os.readlink('/proc/self/ns/mnt') != os.readlink('/proc/1/ns/mnt'), 'private root mount namespace required'
runner = ROOT / 'manager/src/main/assets/maplesu/modules/run.sh'
original = Path(__file__).with_name('original-next-post-fs-data.sh')
assert hashlib.sha256(original.read_bytes()).hexdigest() == '79bf060b5664feff0843ae66ec69cfe47c5be19db5809f0a602d47b33aa864d8'
commands, passed, failure = [], False, None


def run(name, command, **kwargs):
    done = subprocess.run(list(map(str, command)), capture_output=True, timeout=45, **kwargs)
    (OUT / (name + '.log')).write_bytes(done.stdout + done.stderr)
    commands.append(dict(name=name, argv=list(map(str, command)), exitCode=done.returncode))
    if done.returncode:
        raise RuntimeError(name + ': ' + (done.stdout + done.stderr).decode(errors='replace'))
    return done


def script(path, body):
    path.write_text(body)
    path.chmod(0o755)


try:
    run('private-mount', ['mount', '--make-rprivate', '/'])
    for target in ('/data', '/system', '/sys'):
        Path(target).mkdir(exist_ok=True)
        run('mount-' + target[1:], ['mount', '-t', 'tmpfs', '-o', 'size=8m', 'tmpfs', target])
    for target in ('/acct/cgroup.procs', '/dev/cg2_bpf/cgroup.procs', '/dev/memcg/apps/cgroup.procs'):
        assert not Path(target).exists(), 'unexpected live cgroup boundary: ' + target
    system = Path('/system/bin')
    system.mkdir()
    (system / 'sh').symlink_to('/bin/sh')
    script(system / 'getprop', '#!/bin/sh\ncase "$1" in ro.build.version.sdk) echo 36;; ro.config.per_app_memcg) echo false;; esac\n')
    binary = Path('/data/adb/maplesu/bin')
    binary.mkdir(parents=True)
    # Ubuntu's BusyBox omits flock. Keep real inherited-FD locking with util-linux
    # instead of treating that missing host applet as a completed module stage.
    assert Path('/usr/bin/flock').is_file(), 'host util-linux flock is required'
    script(binary / 'busybox', '#!/bin/sh\nif [ "$1" = flock ]; then shift; exec /usr/bin/flock "$@"; fi\nexec /usr/bin/busybox "$@"\n')
    script(binary / 'ui_print', '#!/bin/sh\nprintf "%s\\n" "$*"\n')
    for name in ('su', 'setcon', 'setexeccon', 'ksud', 'maplesu-tools'):
        script(binary / name, '#!/bin/sh\nprintf "%s\\n" "$0 $*" >> "$NEXT_EVIDENCE/unexpected-root"\nexit 99\n')
    module = Path('/data/adb/modules/zygisksu')
    (module / 'bin').mkdir(parents=True)
    (module / 'post-fs-data.sh').write_bytes(original.read_bytes())
    # Only the native executable is replaced, never the original script or runner.
    script(module / 'bin/zygiskd64', '#!/bin/sh\nprintf "%s\\n" "$@" > "$NEXT_EVIDENCE/argv"\npwd > "$NEXT_EVIDENCE/cwd"\ncat /proc/$$/attr/current > "$NEXT_EVIDENCE/context"\nprintf "%s\\n" "$KSU_MODULE|$KSU|$MAPLESU_RUNTIME_MODE" > "$NEXT_EVIDENCE/environment"\nprintf "%s\\n" "$$" >> "$NEXT_EVIDENCE/calls"\n')
    (module / 'bin/zygiskd').symlink_to('zygiskd64')
    before = Path('/proc/self/attr/current').read_bytes()
    env = dict(os.environ, NEXT_EVIDENCE=str(OUT), KSU_VER='fixture', KSU_VER_CODE='50201',
        KSU_KERNEL_VER_CODE='0', KSU_UAPI_VER='0', KSU_RUNTIME_MODE='lkm', MAPLESU_RUNTIME_MODE='boot')
    env.pop('KSU_FACT_SOURCE', None)
    env.pop('KSU_LATE_LOAD', None)
    for attempt in range(2):
        run('module-stage-' + str(attempt), ['/usr/bin/busybox', 'sh', runner, module, 'post-fs-data'], env=env)
    deadline = time.monotonic() + 5
    while not (OUT / 'calls').is_file() and time.monotonic() < deadline:
        time.sleep(.02)
    assert (OUT / 'argv').read_bytes() == b'daemon\n', 'final argv differs'
    assert (OUT / 'cwd').read_bytes() == b'/data/adb/modules/zygisksu\n', 'final cwd differs'
    assert (OUT / 'environment').read_bytes() == b'zygisksu|true|boot\n', 'final environment differs'
    assert (OUT / 'context').read_bytes() == before, 'host context transition differs'
    assert len((OUT / 'calls').read_text().splitlines()) == 1, 'same boot receipt must not replay Next'
    assert not (OUT / 'unexpected-root').exists(), 'launcher/script performed a second Root/context operation'
    passed = True
except Exception as error:
    failure = str(error)
finally:
    result = dict(passed=passed, failure=failure, commands=commands,
        observed={name: (OUT / name).read_text(errors='replace') for name in
            ('argv', 'cwd', 'environment', 'context', 'calls', 'unexpected-root') if (OUT / name).is_file()},
        actualSources={'moduleRunner': hashlib.sha256(runner.read_bytes()).hexdigest(),
            'originalNextPostFsData': hashlib.sha256(original.read_bytes()).hexdigest()},
        finalArgv=['daemon'], originalElfSha256='91817883ba31a758992ffb394ecb2bae8cffa5f754cd93db6455ef8e8dd41253',
        nativeElfExecuted=False, deviceExecuted=False, androidSelinuxTransitionsTested=False,
        hostAppletBoundary={'flock': '/usr/bin/flock', 'otherApplets': '/usr/bin/busybox'},
        scope='real launcher+original script+final exec contract/host context; native ARM64 Next is a recorder')
    (OUT / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2), flush=True)
if not passed:
    raise SystemExit(1)
