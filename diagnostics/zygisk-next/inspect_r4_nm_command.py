"""Read the failed r4 original artifact and compare exact nm command spellings."""
import hashlib
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / '.build/inspect-r4/producer'
OUT = ROOT / '.build/inspect-r4/receipts'
OUT.mkdir(parents=True, exist_ok=False)
sha = lambda raw: hashlib.sha256(raw).hexdigest()
evidence = json.loads((SOURCE / 'EVIDENCE.json').read_bytes())
closure = SOURCE / 'SDK-BUILD-CLOSURE.zip'
with closure.open('rb') as stream:
    assert hashlib.file_digest(stream, 'sha256').hexdigest() == evidence['archive']['sha256']
assert closure.stat().st_size == evidence['archive']['size']
with zipfile.ZipFile(closure) as packed:
    raw = packed.read('FROZEN-CORPUS.json')
    assert sha(raw) == evidence['corpusManifestSha256']
    corpus = json.loads(raw)
    producer_root = Path(corpus['root'])
    target = producer_root / '.build/zygisk-next-sdk-r4/build/report/build-report.json'
    row = next(row for row in corpus['files'] if Path(row['path']) == target)
    raw_report = packed.read('objects/' + row['sha256'])
    assert len(raw_report) == row['size'] and sha(raw_report) == row['sha256']
    build = json.loads(raw_report)
public = build['keyless_public_abi']
proof = public['explicit_legacy_abi']
tool_record = public['tools_before'][2]
nm_tool = (producer_root / tool_record['path']).resolve()
actual = proof['archive_nm']['argv']
archive = (producer_root / build['source_validation']['archive']['path']).resolve()
expected = [str(nm_tool), '-A', '--defined-only', '--extern-only', '--format=posix', str(archive)]
captured_tool = Path(actual[0])
assert nm_tool.is_file() and captured_tool.is_file()
actual_raw = captured_tool.read_bytes()
expected_raw = nm_tool.read_bytes()
assert actual_raw == expected_raw and len(expected_raw) == tool_record['size']
assert sha(expected_raw) == tool_record['sha256']
assert actual != expected and actual[1:] == expected[1:]
assert captured_tool.resolve() == nm_tool
result = dict(passed=True, sourceRun=50520234070,
    sourceCommit='8eb7bdfd9571e69a58ef4da9991ef42843ba25a5', originalReport=row,
    originalCapturedArgv=actual, verifierExpectedArgv=expected,
    capturedToolPath=str(captured_tool), capturedPhysicalPath=str(captured_tool.resolve()),
    expectedPhysicalPath=str(nm_tool), originalToolRecord=tool_record,
    actualToolBytes=len(expected_raw), actualToolSha256=sha(expected_raw),
    originalRequestedNdk=build['provenance']['toolchain']['ndk_root'],
    actualPhysicalNdk=str((producer_root / build['provenance']['toolchain']['ndk_root']).resolve()),
    onlyExecutableSpellingDiffers=True, samePhysicalToolAndBytes=True,
    originalGate=build['gate'], originalFinalPairing=build['final_archive_stability'],
    sourceHelperSurface=build['source_helper']['surface'], sourceBackendIdentity=build['source_backend']['identity'],
    sourceReceiptsRewritten=False, sourceCompilationRepeated=False, newSdkAccepted=False, deviceActions=0)
(OUT / 'NM-COMMAND-IDENTITY.json').write_text(json.dumps(result, indent=2) + '\n')
for name in ('RESULT.json', 'EVIDENCE.json', 'EXACT-COMMAND.json', 'BASELINE-EXTRACTION.json', 'stage-source-sdk.log'):
    raw = (SOURCE / name).read_bytes()
    (OUT / name).write_bytes(raw)
print(json.dumps({key: value for key, value in result.items()
    if key not in ('originalGate', 'originalFinalPairing')}, indent=2), flush=True)
