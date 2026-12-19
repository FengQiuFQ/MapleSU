import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

ROOT = Path.cwd()
OUT = ROOT / '.build/zygisk-tracer-diagnostic'
OUT.mkdir(parents=True, exist_ok=True)
source = ROOT / 'tools/fixtures/zygisk-host-515-corresponding-source.zip'
expected = '219c07c034210e29ae35bf5d70bb785fa84070f8606211a6f7e704592691f291'
assert hashlib.sha256(source.read_bytes()).hexdigest() == expected
with zipfile.ZipFile(source) as archive:
    manifest = json.loads(archive.read('zygisk/SOURCE-DISTRIBUTION.json'))['files']
    for name, digest in manifest.items():
        assert hashlib.sha256(archive.read(name)).hexdigest() == digest, name
    for info in archive.infolist():
        parts = Path(info.filename).parts
        assert not Path(info.filename).is_absolute() and '..' not in parts
    archive.extractall(OUT / 'source')
logging = OUT / 'source/third_party/rezygisk/loader/src/include/logging.h'
original_logging = logging.read_bytes()
text = original_logging.decode()
index = text.rfind('#endif')
assert index >= 0
diagnostic = r'''
#include <stdio.h>
#include <unistd.h>
#undef LOGD
#undef LOGV
#undef LOGI
#undef LOGW
#undef LOGE
#undef LOGF
#define MAPLE_DIAG_LOG(level, fmt, ...) do { \
  int maple_saved_errno = errno; \
  dprintf(2, "[DEBUG-zgrt] pid=%d tag=%s level=%s fn=%s " fmt "\n", \
      getpid(), LOG_TAG, level, __func__, ##__VA_ARGS__); \
  errno = maple_saved_errno; \
} while (0)
#define LOGD(...) MAPLE_DIAG_LOG("D", __VA_ARGS__)
#define LOGV(...) MAPLE_DIAG_LOG("V", __VA_ARGS__)
#define LOGI(...) MAPLE_DIAG_LOG("I", __VA_ARGS__)
#define LOGW(...) MAPLE_DIAG_LOG("W", __VA_ARGS__)
#define LOGE(...) MAPLE_DIAG_LOG("E", __VA_ARGS__)
#define LOGF(...) MAPLE_DIAG_LOG("F", __VA_ARGS__)
'''
logging.write_text(text[:index] + diagnostic + text[index:], encoding='utf-8')
shutil.copyfile(ROOT / 'tools/fixtures/zygisk-tracer-diagnostic-CMakeLists.txt', OUT / 'CMakeLists.txt')
builds = []
for abi, suffix in [('arm64-v8a', '64'), ('armeabi-v7a', '32')]:
    build = OUT / ('build-' + abi)
    configure = ['cmake', '-S', str(OUT), '-B', str(build), '-G', 'Ninja',
                 '-DCMAKE_TOOLCHAIN_FILE=' + str(Path(os.environ['ANDROID_HOME']) / 'ndk/28.2.13676358/build/cmake/android.toolchain.cmake'),
                 '-DANDROID_ABI=' + abi, '-DANDROID_PLATFORM=android-26',
                 '-DCMAKE_BUILD_TYPE=Release', '-DANDROID_STL=c++_static']
    subprocess.run(configure, check=True)
    subprocess.run(['cmake', '--build', str(build), '--target', 'zygisk-ptrace', '-j2'], check=True)
    destination = OUT / ('zygisk-ptrace' + suffix + '-diagnostic')
    shutil.copyfile(build / 'zygisk-ptrace', destination)
    builds.append(dict(abi=abi, configure=configure, output=destination.name,
                       bytes=destination.stat().st_size,
                       sha256=hashlib.sha256(destination.read_bytes()).hexdigest()))
receipt = dict(sourceArchiveSha256=expected, verifiedDistributionInputs=len(manifest),
               originalLoggingSha256=hashlib.sha256(original_logging).hexdigest(),
               diagnosticLoggingSha256=hashlib.sha256(logging.read_bytes()).hexdigest(),
               sourceCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
               instrumentation='Only logging macros and version banner; original control/data paths retained',
               builds=builds)
(OUT / 'BUILD-RECEIPT.json').write_text(json.dumps(receipt, indent=2) + '\n')
print(json.dumps(receipt, indent=2))
