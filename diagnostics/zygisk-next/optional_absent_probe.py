"""Exercise real CorpusFixture.write against the original declared-absent path."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--candidate', required=True, type=Path)
parser.add_argument('--marker', required=True, type=Path)
parser.add_argument('--output', required=True, type=Path)
parser.add_argument('--expect-red', action='store_true')
args = parser.parse_args()
CHECKOUT = Path(__file__).resolve().parents[2]
test_path = CHECKOUT / 'scripts/tests/test-source-sdk-delivery.py'
test_sha = hashlib.sha256(test_path.read_bytes()).hexdigest()
sys.argv = [str(test_path), '--isolated-corpus', str(args.marker)]
spec = importlib.util.spec_from_file_location('real_optional_corpus_fixture', test_path)
test = importlib.util.module_from_spec(spec)
spec.loader.exec_module(test)
root = test.ROOT
candidate = args.candidate.resolve()
manifest = json.loads((candidate / 'SDK-RELEASE.json').read_bytes())
build = json.loads(test.checked(manifest['sourceBuild']['buildReport'], root,
    test.build_directory(manifest)).read_bytes())
optional = next(row for row in build['provenance']['optional_inputs'] if not row['present'])
assert optional == dict(path='runtime/maplesu-sdk/sdk/notes/gate-allow.json', role='build_rule', present=False)
target = (root / optional['path']).resolve()
assert target.is_relative_to(root) and not target.exists()
directory = root / ('.tmp/optional-actual-write-' + os.environ['GITHUB_RUN_ID'])
directory.mkdir(parents=True, exist_ok=False)
fixture = test.CorpusFixture(candidate, manifest, directory)
original_error, product_error = None, None
data = b'actual declared optional file created after frozen compilation\n'
try:
    fixture.write(optional, data)
except AssertionError as error:
    original_error = str(error)
if args.expect_red:
    assert original_error == 'Test attempted to write outside its fixture'
    assert not target.exists() and not fixture.changed
else:
    assert original_error is None and target.read_bytes() == data
    try:
        test.verify_source_delivery(manifest, root)
    except AssertionError as error:
        product_error = str(error)
    assert product_error == 'SOURCE_SDK_OPTIONAL_INPUT_CHANGED: ' + optional['path']
    fixture.restore()
    assert not target.exists()
    assert test.verify_source_delivery(manifest, root)['passed'] is True

# Undeclared paths remain outside the mutable corpus.
unknown = target.with_name('not-declared-' + os.environ['GITHUB_RUN_ID'] + '.json')
assert not unknown.exists() and not unknown.is_relative_to(directory)
try:
    fixture.write(dict(path=str(unknown)), b'never written')
except AssertionError as error:
    assert str(error) == 'Test attempted to write outside its fixture'
else:
    raise AssertionError('Undeclared path was accepted')
assert not unknown.exists()

# The declared-absent name must not overwrite bytes created outside this
# fixture's own tracked write, even after its constructor has been accepted.
drift = b'existing outside this tracked fixture write\n'
target.parent.mkdir(parents=True, exist_ok=True)
with target.open('xb') as output:
    output.write(drift)
try:
    try:
        fixture.write(optional, b'never overwrite existing bytes')
    except AssertionError as error:
        assert str(error) == 'Test attempted to write outside its fixture'
    else:
        raise AssertionError('Existing optional bytes were overwritten')
    assert target.read_bytes() == drift
finally:
    assert target.resolve().is_relative_to(root) and target.read_bytes() == drift
    target.unlink()  # Exactly this newly created, byte-checked disposable file.

if not args.expect_red:
    bad = copy.deepcopy(manifest)
    bad['sourceBuild']['buildReport']['sha256'] = '0' * 64
    try:
        test.CorpusFixture(candidate, bad, directory)
    except AssertionError:
        pass
    else:
        raise AssertionError('A drifted report identity admitted new optional paths')
    assert test.verify_source_delivery(manifest, root)['passed'] is True
result = dict(passed=True, observedOriginalFixtureRed=args.expect_red,
    originalFixtureError=original_error, expectedProductRejection=product_error,
    undeclaredRejected=True, existingOptionalBytesPreserved=True,
    driftedReportRejected=not args.expect_red, declaredAbsentRestored=not target.exists(),
    actualFixtureClass='CorpusFixture', actualWriteEntry='Fixture.write',
    exactOptionalInput=optional, originalReport=manifest['sourceBuild']['buildReport'],
    testSourceSha256=test_sha, compilerInvoked=False, newSdkBuilt=False, deviceActions=0)
args.output.write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result, indent=2), flush=True)
