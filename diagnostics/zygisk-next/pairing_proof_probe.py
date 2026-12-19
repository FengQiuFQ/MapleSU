"""Actual verify_source_delivery entry: missing/false pairing and original positive."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import traceback

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--candidate', required=True, type=Path)
parser.add_argument('--marker', required=True, type=Path)
parser.add_argument('--output', required=True, type=Path)
parser.add_argument('--expect-red', action='store_true')
args = parser.parse_args()
CHECKOUT = Path(__file__).resolve().parents[2]
test_path = CHECKOUT / 'scripts/tests/test-source-sdk-delivery.py'
sys.argv = [str(test_path), '--isolated-corpus', str(args.marker)]
spec = importlib.util.spec_from_file_location('real_pairing_corpus_fixture', test_path)
test = importlib.util.module_from_spec(spec)
spec.loader.exec_module(test)
root = test.ROOT
candidate = args.candidate.resolve()
manifest = json.loads((candidate / 'SDK-RELEASE.json').read_bytes())
directory = root / '.tmp/actual-pairing-proof-boundary'
directory.mkdir(parents=True, exist_ok=False)
fixture = test.CorpusFixture(candidate, manifest, directory)
verifier_path = CHECKOUT / 'scripts/source_sdk_delivery.py'
sys.path.insert(0, str(verifier_path.parent))
spec = importlib.util.spec_from_file_location('actual_production_pairing_verifier', verifier_path)
verifier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verifier)
report_path = root / manifest['sourceBuild']['buildReport']['path']
original_report = report_path.read_bytes()
before = verifier.verify_source_delivery(manifest, root)
results = []
for name, mutate in [('missing', lambda value: value.pop('final_archive_stability')),
                     ('false', lambda value: value['final_archive_stability'].update(passed=False))]:
    changed = copy.deepcopy(manifest)
    try:
        fixture.build(changed, mutate)
        try:
            verifier.verify_source_delivery(changed, root)
        except KeyError as error:
            assert args.expect_red and name == 'missing' and error.args == ('final_archive_stability',)
            trace = traceback.format_exc()
            print(trace, flush=True)
            results.append(dict(name=name, observed='original-KeyError', diagnostic=str(error), trace=trace))
        except AssertionError as error:
            assert (not args.expect_red or name == 'false') and str(error) == 'SOURCE_SDK_KEYLESS_PAIRING'
            results.append(dict(name=name, observed='strict-AssertionError', diagnostic=str(error)))
        else:
            raise AssertionError('Missing/false pairing proof was accepted')
    finally:
        fixture.restore()
        assert report_path.read_bytes() == original_report
after = verifier.verify_source_delivery(manifest, root)
assert before == after and before['passed'] is True
result = dict(passed=True, observedOriginalMissingKeyRed=args.expect_red,
    actualEntry='verify_source_delivery', actualVerifierPath=str(verifier_path),
    verifierSha256=hashlib.sha256(verifier_path.read_bytes()).hexdigest(), results=results,
    before=before, after=after, originalReportBytesPreserved=True,
    originalReportSha256=hashlib.sha256(original_report).hexdigest(),
    compilerInvoked=False, newSdkBuilt=False, deviceActions=0)
args.output.write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result, indent=2), flush=True)
