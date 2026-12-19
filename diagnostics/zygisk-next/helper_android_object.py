"""Compile the candidate Helper TU with its actual manifest flags and fixed NDK; not a linked SDK."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SDK = ROOT / 'runtime/maplesu-sdk/sdk'
OUT = ROOT / '.build/zygisk-next-android'
OUT.mkdir(parents=True, exist_ok=False)
sys.path.insert(0, str(SDK / 'tools'))
import sdk_common as S

manifest = json.loads((SDK / 'src/helper/manifest.json').read_bytes())
source = SDK / 'src/helper/helper_boot.cpp'
compiler = Path(os.environ['ANDROID_HOME']) / 'ndk/26.1.10909125/toolchains/llvm/prebuilt/linux-x86_64/bin/clang++'
flags = S.profile_flags(manifest['flagsProfile'], 'cxx', manifest['extraFlags'])
flags += ['-I' + str(SDK / name) for name in manifest['includeDirs']]
command = [str(compiler), *flags, '-Werror', '-c', str(source), '-o', str(OUT / 'helper_boot.o')]
version = subprocess.check_output([compiler, '--version']).decode()
done = subprocess.run(command, capture_output=True, timeout=120)
(OUT / 'compile.log').write_bytes(done.stdout + done.stderr)
result = dict(passed=done.returncode == 0, exitCode=done.returncode, argv=command,
    compilerVersion=version, ndkVersion='26.1.10909125',
    compilerSha256=hashlib.sha256(compiler.read_bytes()).hexdigest(),
    sourceSha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    flagsProfile=manifest['flagsProfile'], linkedSdk=False, deviceExecuted=False)
if result['passed']:
    result['objectSha256'] = hashlib.sha256((OUT / 'helper_boot.o').read_bytes()).hexdigest()
(OUT / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result, indent=2), flush=True)
raise SystemExit(done.returncode)
