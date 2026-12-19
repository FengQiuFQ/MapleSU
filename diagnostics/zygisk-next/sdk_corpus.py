"""Freeze and restore exact disposable Windows corpus bytes, never rewrite receipts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

ALLOWED_EXTERNAL = [Path(r'D:\Maple_Workflow\MapleSU'), Path(r'D:\Maple_Env'),
    Path(r'C:\Users\Maple\.codex\worktrees\safemode-initboot-20261211\MapleSU'),
    Path(r'C:\Users\Maple\.codex\worktrees\issue50-policy-actions-20261213\MapleSU'),
    Path(r'D:\MapleSU-Beta-20261207\.tmp\p1-kernel-six-source-r1'),
    Path(r'D:\MapleSU-Beta-20261207\.tmp\main-sdk-device-current-20261120')]


def digest(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def identity(path):
    path = Path(path)
    return dict(path=str(path), size=path.stat().st_size, sha256=digest(path))


def capture(root, out, input_directory):
    assert sys.platform == 'win32' and os.environ.get('GITHUB_ACTIONS') == 'true'
    root, out = root.resolve(), out.resolve()
    selected = json.loads((input_directory / 'SDK-SOURCE-SELECTION.json').read_bytes())
    plan = json.loads((input_directory / 'BUILD-PLAN.json').read_bytes())
    release = json.loads((out / 'sdk/SDK-RELEASE.json').read_bytes()) if (out / 'sdk/SDK-RELEASE.json').is_file() else None
    rows = {}

    def add(path, expected=None):
        path = path.resolve()
        assert path.is_file() and not path.is_symlink()
        assert path.is_relative_to(root) or any(path.is_relative_to(prefix) for prefix in ALLOWED_EXTERNAL)
        row = identity(path)
        if expected is not None:
            assert all(row[key] == expected[key] for key in ('size', 'sha256')), str(path)
        assert rows.setdefault(str(path), row) == row

    for item in selected['files']:
        add(root / item['path'], item)
    if release is not None:
        for item in release['sourceBuild']['inputs']:
            add(root / item['path'], item)
    for prefix in ('build', 'sdk', 'base', 'toolchain-check'):
        for path in sorted((out / prefix).rglob('*')):
            if path.is_file():
                add(path)
    # Preserve the actual reused compiler-proof capsule as well as every exact
    # external input selected by the production source receipt.
    add(root / '.build/zygisk-next-bundle-preflight/bundle-proof.tar.xz')
    add(root / '.inputs/zygisk-next-bundle-proof/CAPSULE.json')
    for path in sorted(input_directory.iterdir()):
        if path.is_file():
            add(path)
    for path in sorted(out.iterdir()):
        if path.is_file() and path.suffix in ('.json', '.log'):
            add(path)

    sys.path.insert(0, str(root / 'runtime/maplesu-sdk/sdk/tools'))
    import sdk_common
    tc = sdk_common.resolve_toolchain(str(Path(os.environ['ANDROID_HOME']) / ('ndk/' + plan['ndkVersion'])))
    tools = dict(tc.tools)
    cmake = Path(os.environ['ANDROID_HOME']) / ('cmake/' + plan['cmakeVersion'] + '/bin/cmake.exe')
    tools.update(cmake=cmake, ninja=cmake.with_name('ninja.exe'))
    tool_rows = []
    for name, path in sorted(tools.items()):
        completed = subprocess.run([str(path), '--version'], capture_output=True, timeout=60)
        assert completed.returncode == 0, (name, completed.returncode)
        tool_rows.append(dict(name=name, requestedPath=str(path), **identity(path.resolve()),
            versionStdout=completed.stdout.decode('utf-8', errors='replace'),
            versionStderr=completed.stderr.decode('utf-8', errors='replace'), exitCode=completed.returncode))
    runtime = [identity(tools['llvm-nm'].resolve())]
    dll = tools['llvm-nm'].resolve().with_name('libwinpthread-1.dll')
    assert dll.is_file()
    runtime.append(identity(dll))
    manifest = dict(schema='maplesu-isolated-source-sdk-corpus/1', root=str(root),
        producerRun=os.environ['GITHUB_RUN_ID'], producerCommit=os.environ['GITHUB_SHA'],
        files=list(rows.values()), readOnlyTools=runtime, tools=tool_rows,
        pythonVersion=sys.version, sourceReceiptsRewritten=False,
        scope='Disposable next-job restoration only; no device or acceptance claim')
    manifest_raw = (json.dumps(manifest, indent=2) + '\n').encode()
    archive = out / 'SDK-BUILD-CLOSURE.zip'
    objects = {row['sha256']: row for row in [*rows.values(), *runtime]}
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED, compresslevel=6) as packed:
        packed.writestr('FROZEN-CORPUS.json', manifest_raw)
        for sha, row in sorted(objects.items()):
            path = Path(row['path'])
            assert identity(path) == row
            packed.write(path, 'objects/' + sha)
    evidence = dict(schema='maplesu-sdk-build-evidence/1', archive=identity(archive),
        corpusManifestSha256=hashlib.sha256(manifest_raw).hexdigest(), files=len(rows),
        uniqueObjects=len(objects), declaredBytes=sum(row['size'] for row in rows.values()),
        actualPolicyCapsuleIncluded=True, externalInputBytesIncluded=True,
        toolVersionsAndBinaryIdentities=tool_rows, readOnlyConsumerRuntimeIncluded=runtime,
        originalOutputBytesUnchanged=True, failedGeneration=release is None)
    (out / 'EVIDENCE.json').write_text(json.dumps(evidence, indent=2) + '\n')
    return evidence


def restore(root, archive, evidence, producer_run, producer_commit):
    assert sys.platform == 'win32' and os.environ.get('GITHUB_ACTIONS') == 'true'
    assert identity(archive)['sha256'] == evidence['archive']['sha256']
    assert archive.stat().st_size == evidence['archive']['size']
    with zipfile.ZipFile(archive) as packed:
        names = packed.namelist()
        assert len(names) == len(set(names)) and packed.testzip() is None
        raw_manifest = packed.read('FROZEN-CORPUS.json')
        assert hashlib.sha256(raw_manifest).hexdigest() == evidence['corpusManifestSha256']
        manifest = json.loads(raw_manifest)
        assert manifest['schema'] == 'maplesu-isolated-source-sdk-corpus/1'
        assert Path(manifest['root']) == root.resolve()
        assert manifest['producerRun'] == str(producer_run)
        assert manifest['producerCommit'] == producer_commit
        for row in manifest['files']:
            path = Path(row['path'])
            assert path.is_absolute() and path.resolve() == path
            assert path.is_relative_to(root) or any(path.is_relative_to(prefix) for prefix in ALLOWED_EXTERNAL)
            assert not path.is_symlink() and all(not parent.is_symlink() for parent in path.parents)
            raw = packed.read('objects/' + row['sha256'])
            assert len(raw) == row['size'] and hashlib.sha256(raw).hexdigest() == row['sha256']
            if path.exists():
                assert identity(path) == row, str(path)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open('xb') as output:
                    output.write(raw)
        # A real installed fixed NDK supplies executable dependencies. Never
        # overwrite or restore a shared toolchain as part of a mutation fixture.
        for row in manifest['readOnlyTools']:
            assert identity(Path(row['path'])) == row, row['path']
    manifest['restoredDisposableJob'] = os.environ['GITHUB_JOB']
    manifest['consumerRun'] = os.environ['GITHUB_RUN_ID']
    manifest['consumerCommit'] = os.environ['GITHUB_SHA']
    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--archive', required=True, type=Path)
    parser.add_argument('--evidence', required=True, type=Path)
    parser.add_argument('--producer-run', required=True)
    parser.add_argument('--producer-commit', required=True)
    parser.add_argument('--marker', required=True, type=Path)
    args = parser.parse_args()
    corpus = restore(args.root.resolve(), args.archive.resolve(),
        json.loads(args.evidence.read_bytes()), args.producer_run, args.producer_commit)
    with args.marker.open('x') as output:
        json.dump(corpus, output, indent=2)
    print(json.dumps(dict(restoredFiles=len(corpus['files']), originalRoot=corpus['root'],
        producerRun=corpus['producerRun'], producerCommit=corpus['producerCommit'],
        rawSourceReceiptsRewritten=False)), flush=True)
