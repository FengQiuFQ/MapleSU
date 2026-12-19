"""Restore the real original SDK corpus at original Windows paths; run the real fixture entry."""
import hashlib
import json
import importlib.util
import shutil
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / '.inputs/zygisk-next-r47-fixture'
OUT = ROOT / '.build/zygisk-next-independent-base-r2'
OUT.mkdir(parents=True, exist_ok=False)
LOCK = json.loads((INPUT / 'CAPSULE.json').read_bytes())
ALLOWED = [Path(r'C:\Users\Maple\.codex\worktrees\issues-closeout-20261215\MapleSU'),
    Path(r'D:\Maple_Workflow\MapleSU'), Path(r'D:\Maple_Env'),
    Path(r'C:\Users\Maple\.codex\worktrees\safemode-initboot-20261211\MapleSU'),
    Path(r'C:\Users\Maple\.codex\worktrees\issue50-policy-actions-20261213\MapleSU'),
    Path(r'D:\MapleSU-Beta-20261207\.tmp\p1-kernel-six-source-r1'),
    Path(r'D:\MapleSU-Beta-20261207\.tmp\main-sdk-device-current-20261120')]
sha = lambda raw: hashlib.sha256(raw).hexdigest()
capsule = OUT / LOCK['file']
restored, calls, error = 0, [], None


def run(name, command, cwd):
    log = OUT / (name + '.log')
    with log.open('xb') as output:
        result = subprocess.run(list(map(str, command)), cwd=cwd, stdout=output,
            stderr=subprocess.STDOUT, timeout=1800)
    calls.append(dict(name=name, argv=list(map(str, command)), cwd=str(cwd),
        exitCode=result.returncode, logSha256=sha(log.read_bytes())))
    print(name, result.returncode, flush=True)
    if result.returncode:
        print(log.read_text(errors='replace')[-5000:], flush=True)
        raise RuntimeError(name + ' original exit ' + str(result.returncode))


try:
    digest = hashlib.sha256()
    with capsule.open('xb') as output:
        for item in LOCK['chunks']:
            raw = (INPUT / item['name']).read_bytes()
            assert len(raw) == item['bytes'] and sha(raw) == item['sha256']
            output.write(raw)
            digest.update(raw)
    assert capsule.stat().st_size == LOCK['bytes'] and digest.hexdigest() == LOCK['sha256']
    with tarfile.open(capsule, 'r:xz') as packed:
        members = packed.getmembers()
        assert all(item.isfile() for item in members) and len(members) == len({item.name for item in members})
        raw = packed.extractfile('FROZEN-INPUTS.json').read()
        assert sha(raw) == LOCK['manifestSha256']
        manifest = json.loads(raw)
        assert manifest['originalReferenceInputs'] == 6905 and manifest['sourceBuildReportIncluded'] is True
        objects = {item.name: packed.extractfile(item).read() for item in members if item.name.startswith('objects/')}
        for row in manifest['files']:
            target = Path(row['path'])
            assert target.is_absolute() and target.resolve() == target
            assert any(target.is_relative_to(prefix) for prefix in ALLOWED)
            assert not target.is_symlink() and all(not parent.is_symlink() for parent in target.parents)
            raw = objects['objects/' + row['sha256']]
            assert len(raw) == row['size'] and sha(raw) == row['sha256']
            if target.exists():
                assert target.is_file() and target.read_bytes() == raw
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open('xb') as output:
                    output.write(raw)
            restored += 1
        del objects
    supplement = json.loads((INPUT / 'OUTPUT-SUPPLEMENT.json').read_bytes())
    supplemental_archive = INPUT / supplement['file']
    assert supplemental_archive.stat().st_size == supplement['bytes']
    assert sha(supplemental_archive.read_bytes()) == supplement['sha256']
    with tarfile.open(supplemental_archive, 'r:xz') as packed:
        members = packed.getmembers()
        assert all(item.isfile() for item in members) and len(members) == len({item.name for item in members})
        raw = packed.extractfile('FROZEN-OUTPUTS.json').read()
        assert sha(raw) == supplement['manifestSha256']
        output_manifest = json.loads(raw)
        assert output_manifest['originalRoot'] == manifest['originalRoot']
        assert output_manifest['originalCapsuleSha256'] == LOCK['sha256']
        objects = {item.name: packed.extractfile(item).read() for item in members if item.name.startswith('objects/')}
        assert len(output_manifest['files']) == supplement['referencedFiles']
        for row in output_manifest['files']:
            target = Path(row['path'])
            assert target.is_absolute() and target.resolve() == target
            assert target.is_relative_to(Path(manifest['originalRoot']))
            assert not target.is_symlink() and all(not parent.is_symlink() for parent in target.parents)
            raw = objects['objects/' + row['sha256']]
            assert len(raw) == row['size'] and sha(raw) == row['sha256']
            if target.exists():
                assert target.is_file() and target.read_bytes() == raw
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open('xb') as output:
                    output.write(raw)
            restored += 1
        del objects
    runtime = json.loads((INPUT / 'RUNTIME-DEPENDENCIES.json').read_bytes())
    for row in runtime['files']:
        target = Path(row['path'])
        assert target.is_relative_to(Path(r'D:\Maple_Env\Android\Sdk\ndk\26.1.10909125\toolchains\llvm\prebuilt\windows-x86_64\bin'))
        assert not target.is_symlink() and all(not parent.is_symlink() for parent in target.parents)
        raw = (INPUT / row['file']).read_bytes()
        assert len(raw) == row['size'] and sha(raw) == row['sha256']
        if target.exists():
            assert target.read_bytes() == raw
        else:
            with target.open('xb') as output:
                output.write(raw)
    run('original-nm-runtime', [Path(runtime['files'][0]['path']).with_name('llvm-nm.exe'), '--version'], ROOT)
    original = Path(manifest['originalRoot'])
    base = INPUT / 'MapleSU-5.2.1-manager-inputs-r48.zip'
    assert base.stat().st_size == 44242294 and sha(base.read_bytes()) == 'c241f6124e7cf0d8d2d4b366f438bf3f0e64bb8d9b5807970d787acef2374b49'
    independent = original / '.build/zygisk-next-independent-base-r2/base/sdk'
    with zipfile.ZipFile(base) as packed:
        names = packed.namelist()
        assert len(names) == len(set(names)) and packed.testzip() is None
        for name in names:
            path = PurePosixPath(name)
            assert not path.is_absolute() and '..' not in path.parts and ':' not in name and '\\' not in name
            if not name.startswith('sdk/') or name.endswith('/'):
                continue
            target = independent.parent / name
            assert target.resolve().is_relative_to(original)
            raw = packed.read(name)
            if target.exists():
                assert target.read_bytes() == raw
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open('xb') as output:
                    output.write(raw)
    canonical = original / '.build/manager-inputs/sdk'
    current_canonical = ROOT / '.build/manager-inputs/sdk'
    assert not canonical.exists() and not current_canonical.exists()
    staged = original / '.build/zygisk-next-independent-base-r2/sdk'
    report = json.loads((original / '.build/sdk-closeout-r4/report/build-report.json').read_bytes())
    stage_proof = json.loads((INPUT / 'ASSET-STAGE-SUPPLEMENT.json').read_bytes())
    extra_raw = (INPUT / stage_proof['file']).read_bytes()
    assert len(extra_raw) == stage_proof['size'] and sha(extra_raw) == stage_proof['sha256']
    assert sha((original / '.build/sdk-closeout-r4/report/build-report.json').read_bytes()) == stage_proof['boundReport']['sha256']
    assert extra_raw == (json.dumps(report['assets'], ensure_ascii=False, indent=2) + '\n').encode()
    for role in ('producer', 'serializer'):
        row = stage_proof[role]
        target = Path(row['path'])
        assert target.is_relative_to(original) and target.stat().st_size == row['size']
        assert sha(target.read_bytes()) == row['sha256']
    implicit = original / '.build/sdk-closeout-r4/out/assets/assets-manifest.json'
    assert str(implicit) == stage_proof['originalTarget']
    assert not implicit.is_symlink() and all(not parent.is_symlink() for parent in implicit.parents)
    if implicit.exists():
        assert implicit.read_bytes() == extra_raw
    else:
        implicit.parent.mkdir(parents=True, exist_ok=True)
        with implicit.open('xb') as target:
            target.write(extra_raw)
    actual_bundle = Path(report['source_backend']['bundle']).with_suffix('.json')
    run('actual-production-stage-independent-base', [sys.executable,
        original / 'scripts/stage-source-sdk.py', '--build-dir', original / '.build/sdk-closeout-r4',
        '--output', staged, '--base', independent, '--backend-bundle', actual_bundle,
        '--app-version', '5.2.1', '--version-code', '50201'], original)
    validation = ('import json,sys;from pathlib import Path;root=Path(sys.argv[1]);'
        'sys.path.insert(0,str(root/"scripts"));from source_sdk_delivery import verify_source_delivery;'
        'print(json.dumps(verify_source_delivery(json.loads((Path(sys.argv[2])/"SDK-RELEASE.json").read_bytes()),root)))')
    run('actual-delivery-before', [sys.executable, '-c', validation, original, staged], original)
    assert not canonical.exists() and not current_canonical.exists()
    staged_manifest = json.loads((staged / 'SDK-RELEASE.json').read_bytes())
    matches = [row for row in [*staged_manifest['sourceBuild']['inputs'], *report['provenance']['inputs']]
               if (original / row['path']).resolve().is_relative_to(canonical)]
    assert not matches
    package_path = ROOT / 'diagnostics/zygisk-next/package_sdk_inputs.py'
    assert sha(package_path.read_bytes()) == '0b2e887e06435b44d9fdbb9539693faa1ed8f442abfcdc48d1e858257eefbb73'
    sys.path.insert(0, str(package_path.parent))
    from package_sdk_inputs import rebase_stage
    changed = rebase_stage(staged_manifest, staged.relative_to(original).as_posix(), canonical.relative_to(original).as_posix())
    assert changed['sourceBuild']['inputs'] == staged_manifest['sourceBuild']['inputs']
    shutil.copytree(staged, canonical)
    (canonical / 'SDK-RELEASE.json').write_text(json.dumps(changed, indent=2) + '\n')
    spec = importlib.util.spec_from_file_location('independent_base_identity', original / 'scripts/sync-ultra-sdk-identity.py')
    identity = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(identity)
    (canonical / 'SDK-IDENTITY.cmake').write_text(identity.generated_identity(canonical / 'SDK-RELEASE.json'), newline='\n')
    run('actual-delivery-after-canonical-rebase', [sys.executable, '-c', validation, original, canonical], original)
    before = json.loads((OUT / 'actual-delivery-before.log').read_bytes())
    after = json.loads((OUT / 'actual-delivery-after-canonical-rebase.log').read_bytes())
    assert before == after and before['passed'] is True
    assert not current_canonical.exists()
    checks = dict(passed=True, scope='Old retained SDK layout proof only, never new SDK acceptance',
        originalProducerRoot=str(original), currentCheckoutRoot=str(ROOT), actualBase=str(independent),
        currentCanonical=str(current_canonical), currentCanonicalCreated=False,
        oldProducerCanonical=str(canonical), oldProducerCanonicalCreatedOnlyForDerivedPackaging=True,
        actualCompileAndSdkInputCanonicalIntersection=matches, before=before, after=after,
        originalBuildReportSha256=sha((original / '.build/sdk-closeout-r4/report/build-report.json').read_bytes()),
        originalBaselineManifestPreserved=(independent / 'SDK-RELEASE.json').read_bytes() == zipfile.ZipFile(base).read('sdk/SDK-RELEASE.json'),
        originalStageScriptSha256=sha((original / 'scripts/stage-source-sdk.py').read_bytes()),
        originalPackageScriptSha256=sha(package_path.read_bytes()), compilerInvoked=False, newSdkBuilt=False)
    (OUT / 'LAYOUT-CHECKS.json').write_text(json.dumps(checks, indent=2) + '\n')
except Exception as failure:
    error = repr(failure)
    raise
finally:
    result = dict(scope='original r47 retained fixture baseline only, never the new SDK',
        restoredFiles=restored, originalRoot=LOCK['originalRoot'], capsule=LOCK,
        calls=calls, error=error, sourceReceiptsRewritten=False,
        newSdkBuilt=False, newHelperAccepted=False, deviceActions=0)
    (OUT / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'capsule'}, indent=2), flush=True)
