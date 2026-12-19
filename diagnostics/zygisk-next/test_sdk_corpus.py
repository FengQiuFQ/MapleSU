"""Real Windows closure CLI boundary, not a compiled SDK acceptance result."""
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

from sdk_corpus import capture, digest, identity

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / '.build/zygisk-next-corpus-contract'
OUT.mkdir(parents=True, exist_ok=False)
INPUT = OUT / 'input'
INPUT.mkdir()
BUILD = OUT / 'build'
BUILD.mkdir()
probe = BUILD / 'known-original.bin'
probe_raw = b'original frozen corpus probe\x00\xff\n'
probe.write_bytes(probe_raw)
selected = [identity(ROOT / name) for name in ('diagnostics/zygisk-next/sdk_corpus.py',
    'runtime/maplesu-sdk/sdk/tools/sdk_common.py', 'requirements-native.txt')]
for row in selected:
    row['path'] = Path(row['path']).relative_to(ROOT).as_posix()
(INPUT / 'SDK-SOURCE-SELECTION.json').write_text(json.dumps(
    dict(schema='maplesu-sdk-source-selection/1', files=selected), indent=2))
(INPUT / 'BUILD-PLAN.json').write_text(json.dumps(dict(ndkVersion='26.1.10909125', cmakeVersion='3.22.1')))
evidence = capture(ROOT, OUT, INPUT)
archive = OUT / 'SDK-BUILD-CLOSURE.zip'
results = []


def invoke(name, expected, source_archive=archive, source_evidence=OUT / 'EVIDENCE.json'):
    marker = OUT / (name + '-marker.json')
    command = [sys.executable, ROOT / 'diagnostics/zygisk-next/sdk_corpus.py', '--root', ROOT,
        '--archive', source_archive, '--evidence', source_evidence,
        '--producer-run', os.environ['GITHUB_RUN_ID'], '--producer-commit', os.environ['GITHUB_SHA'], '--marker', marker]
    with (OUT / (name + '.log')).open('xb') as output:
        result = subprocess.run(list(map(str, command)), cwd=ROOT, stdout=output,
            stderr=subprocess.STDOUT, timeout=600)
    assert (result.returncode == 0) == expected, name
    assert marker.exists() == expected, name
    results.append(dict(name=name, passed=True, exitCode=result.returncode, argv=list(map(str, command))))
    print(name, result.returncode, flush=True)


probe.unlink()  # Only this exact, newly created fixture file is removed.
invoke('exact-roundtrip', True)
assert probe.read_bytes() == probe_raw
probe.write_bytes(b'drift must remain visible')
invoke('existing-byte-drift', False)
assert probe.read_bytes() == b'drift must remain visible'
probe.write_bytes(probe_raw)
wrong_evidence = OUT / 'wrong-digest.json'
modified = json.loads((OUT / 'EVIDENCE.json').read_bytes())
modified['archive']['sha256'] = '0' * 64
wrong_evidence.write_text(json.dumps(modified))
invoke('archive-digest-drift', False, source_evidence=wrong_evidence)

outside = Path('C:/MapleSU-corpus-outside-' + os.environ['GITHUB_RUN_ID'] + '.bin')
assert not outside.exists() and not outside.is_relative_to(ROOT)
forged_archive = OUT / 'outside-row.zip'
with zipfile.ZipFile(archive) as original, zipfile.ZipFile(forged_archive, 'x', zipfile.ZIP_STORED) as forged:
    manifest = json.loads(original.read('FROZEN-CORPUS.json'))
    changed = dict(manifest['files'][0], path=str(outside))
    manifest['files'].insert(0, changed)
    raw = (json.dumps(manifest, indent=2) + '\n').encode()
    forged.writestr('FROZEN-CORPUS.json', raw)
    for name in original.namelist():
        if name != 'FROZEN-CORPUS.json':
            forged.writestr(name, original.read(name))
import hashlib
modified = dict(evidence, archive=identity(forged_archive), corpusManifestSha256=hashlib.sha256(raw).hexdigest())
forged_evidence = OUT / 'outside-evidence.json'
forged_evidence.write_text(json.dumps(modified))
invoke('outside-row', False, forged_archive, forged_evidence)
assert not outside.exists() and probe.read_bytes() == probe_raw
assert digest(archive) == evidence['archive']['sha256']
result = dict(passed=True, cases=len(results), results=results,
    scope='Disposable closure serializer/restorer only; full SDK not compiled or accepted',
    realWindowsCli=True, realPinnedNdkReadOnly=True, policyCapsuleBytesIncluded=True,
    compilerInvoked=False, sdkBuilt=False, nextAccepted=False, deviceActions=0,
    sourceIdentity=identity(ROOT / 'diagnostics/zygisk-next/sdk_corpus.py'))
(OUT / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result, indent=2), flush=True)
