"""Restore the current SDK, JNI and packaged assets from a pinned input archive.

The archive's Normal payload no longer owns the L3 NativeSu JNI shim. That shim
is compiled from ``manager/src/main/cpp/maplesu_su.c`` by the Manager build
(Gradle task ``buildVerifiedSuShimJni``, builder ``tools/build_su_jni_shim.py``)
and failure-gated by ``tools/check_su_jni_shim.py``. A pinned archive may still
carry an old ``normal/arm64-v8a/libmaplesu_l3_su.so``; the 2026-12 incident
packaged exactly such an archived build (no NativeSuControl.apply export) and the
device failed at runtime with UnsatisfiedLinkError. Restoring it would put a
hand-staged, possibly stale build back on the packaging path, so it is never
extracted and any copy left by an earlier restore is removed.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import zipfile

#: Relative archive member of the L3 SU JNI shim, which is source-built instead.
SOURCE_BUILT_SHIM = ('normal', 'arm64-v8a', 'libmaplesu_l3_su.so')


def file_sha256(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def is_source_built_shim(name):
    parts = PurePosixPath(name).parts
    return len(parts) == len(SOURCE_BUILT_SHIM) and parts == SOURCE_BUILT_SHIM


def restore(archive, lock, repository):
    archive, repository = Path(archive), Path(repository).resolve()
    if archive.stat().st_size != lock['bytes'] or file_sha256(archive) != lock['sha256']:
        raise ValueError('Native input archive identity mismatch')
    destination = repository / '.build/manager-inputs'
    stale_shim = destination.joinpath(*SOURCE_BUILT_SHIM)
    skipped = []
    with zipfile.ZipFile(archive) as source:
        names = source.namelist()
        for name in names:
            path = PurePosixPath(name)
            if path.is_absolute() or '..' in path.parts or ':' in name or '\\' in name:
                raise ValueError('Native input archive path: ' + name)
            if not (destination / name).resolve().is_relative_to(destination):
                raise ValueError('Native input archive escapes build directory')
        members = []
        for name in names:
            if is_source_built_shim(name):
                skipped.append(name)
            else:
                members.append(name)
        source.extractall(destination, members=members)
    if stale_shim.is_file():
        stale_shim.unlink()
    if skipped:
        print('Restored inputs; ignored source-built archive member(s): ' + ', '.join(skipped))
    assets = repository / 'manager/src/main/assets'
    for name in ('ultra-init-bridge', 'ultra-manager-claim'):
        target = assets / name
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(destination / 'assets' / name, target)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--lock', type=Path, default=Path('.github/release-inputs.json'))
    parser.add_argument('--repository', type=Path, default=Path.cwd())
    parser.add_argument('--github-env', type=Path)
    args = parser.parse_args()
    lock = json.loads(args.lock.read_text(encoding='utf-8-sig'))
    destination = restore(args.archive, lock, args.repository)
    values = {
        'MAPLESU_RELEASE_SDK': str(destination / 'sdk'),
        'MAPLESU_RELEASE_NORMAL_PAYLOAD': str(destination / 'normal'),
        'ORG_GRADLE_PROJECT_maplesuUltraSdkDirectory': str(destination / 'sdk'),
    }
    if args.github_env:
        with args.github_env.open('a', encoding='utf-8') as output:
            for name, value in values.items():
                output.write(name + '=' + value + '\n')
    print('Restored current Manager native inputs to ' + str(destination))


if __name__ == '__main__':
    main()
