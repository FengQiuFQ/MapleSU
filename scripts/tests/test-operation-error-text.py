"""Run the real UI error formatter and verify it against the complete native SDK enum."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from native_toolchain import jdk_tool, ndk_home
sys.path.insert(0, str(ROOT / 'tools/specgen'))
from specgen.product import cached_jar


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    paths = ['manager/src/main/java/com/maplesu/core/ui/util/OperationErrorText.kt',
             'manager/src/test/java/com/maplesu/core/ui/util/OperationErrorTextTest.kt',
             'manager/src/test/java/com/maplesu/core/ui/component/OperationErrorsTest.kt']
    sources = [ROOT / path for path in paths]
    queue_source = ROOT / 'manager/src/main/java/com/maplesu/core/ui/component/OperationErrorDialog.kt'
    queue_text = queue_source.read_text(encoding='utf-8-sig')
    queue = queue_text[queue_text.index('internal data class OperationError('):queue_text.index('@Composable')]
    queue_file = out / 'OperationErrors.kt'
    queue_file.write_text('package com.maplesu.core.ui.component\n' +
        'import kotlinx.coroutines.flow.*\nimport java.util.concurrent.atomic.AtomicLong\n' + queue, encoding='utf-8')
    sources.append(queue_file)
    dependencies = [cached_jar(*item) for item in [
        ('org.jetbrains.kotlin', 'kotlin-stdlib', '2.4.20'), ('org.jetbrains', 'annotations', '13.0'),
        ('org.jetbrains.kotlinx', 'kotlinx-coroutines-core-jvm', '1.11.0'),
        ('junit', 'junit', '4.13.2'), ('org.hamcrest', 'hamcrest-core', '1.3')]]
    compiler = cached_jar('org.jetbrains.kotlin', 'kotlin-compiler-embeddable', '2.4.20')
    jar = out / 'tests.jar'
    classpath = os.pathsep.join(map(str, dependencies))
    java = str(jdk_tool('java'))
    errno_headers = next(ndk_home().glob('toolchains/llvm/prebuilt/*/sysroot/usr/include/asm-generic/errno-base.h')).parent
    commands = [[java, '-Xmx512m', '-cp', os.pathsep.join(map(str, [compiler] + dependencies)),
        'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler', '-no-stdlib', '-no-reflect', '-jvm-target', '21',
        '-classpath', classpath, '-d', str(jar), *map(str, sources)],
        [java, '-Dfile.encoding=UTF-8', '-Dmaplesu.errno.headers=' + str(errno_headers), '-cp', str(jar) + os.pathsep + classpath,
         'org.junit.runner.JUnitCore', 'com.maplesu.core.ui.util.OperationErrorTextTest',
         'com.maplesu.core.ui.component.OperationErrorsTest']]
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=ROOT / 'manager', capture_output=True, text=True,
            encoding='utf-8', errors='replace', timeout=90)
        log = result.stdout + result.stderr
        (out / ('compile.log' if index == 0 else 'regression.log')).write_text(log, encoding='utf-8')
        print(log)
        if result.returncode:
            break
    inputs = sources + [queue_source, ROOT / 'runtime/maplesu-sdk/include/module_err_def.h',
        errno_headers / 'errno-base.h', errno_headers / 'errno.h']
    (out / 'verification.json').write_text(json.dumps(dict(passed=result.returncode == 0,
        exitCode=result.returncode, deviceAccess=False, sourceSha256={(p.relative_to(ROOT).as_posix() if p.is_relative_to(ROOT) else str(p)):
            hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs}), indent=2) + '\n')
    raise SystemExit(result.returncode)


if __name__ == '__main__':
    main()
