"""Replay failed r5 final-link red, then the explicitly derived remaining chain."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback

ROOT = Path(os.environ['GITHUB_WORKSPACE']).resolve()
SUPPORT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / '.build/r5-provider-trace/input'
OUT = ROOT / '.build/r5-provider-trace/receipts'
OUT.mkdir(parents=True, exist_ok=False)
BUILD = ROOT / '.build/zygisk-next-sdk-r5/build'
report_path = BUILD / 'report/build-report.json'
calls, phase, error = [], 'restore-original', None
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def run(name, command):
    log = OUT / (name + '.log')
    with log.open('xb') as output:
        done = subprocess.run(list(map(str, command)), cwd=ROOT, stdout=output,
            stderr=subprocess.STDOUT, timeout=1800)
    calls.append(dict(name=name, argv=list(map(str, command)), originalExit=done.returncode,
        logBytes=log.stat().st_size, logSha256=sha(log.read_bytes())))
    print(name, done.returncode, flush=True)
    if done.returncode:
        print(log.read_text(errors='replace')[-6000:], flush=True)
        raise RuntimeError(name + ' original exit ' + str(done.returncode))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


original_report = None
try:
    run('original-policy-inputs', [sys.executable, ROOT / 'diagnostics/zygisk-next/bundle_preflight.py'])
    run('original-corpus-restore', [sys.executable, ROOT / 'diagnostics/zygisk-next/sdk_corpus.py',
        '--root', ROOT, '--archive', SOURCE / 'SDK-BUILD-CLOSURE.zip', '--evidence', SOURCE / 'EVIDENCE.json',
        '--producer-run', '50522379227', '--producer-commit', 'da76a3c79db3c2785b96cac43ca348605ea052d2',
        '--marker', OUT / 'RESTORED-CORPUS.json'])
    original_report = report_path.read_bytes()
    (OUT / 'ORIGINAL-BUILD-REPORT-SHA.json').write_text(json.dumps(dict(size=len(original_report),
        sha256=sha(original_report)), indent=2) + '\n')
    report = json.loads(original_report)
    tools = ROOT / 'runtime/maplesu-sdk/sdk/tools'
    sys.path[:0] = [str(tools), str(ROOT / 'scripts')]
    import sdk_common as S
    import source_backend as original_backend
    import gen_payload_headers as PH
    tc = S.resolve_toolchain(report['provenance']['toolchain']['ndk_root'])
    archive = ROOT / report['pack']['archive']
    original_source_hash = sha(Path(original_backend.__file__).read_bytes())
    installers = {row[4] for row in PH.TABLE}
    phase = 'original-real-final-link-red'
    try:
        original_backend.verify_final_archive(tc, report['source_backend'], report['source_helper'],
            archive, installers, OUT / 'original-final-link')
    except ValueError as failure:
        original_trace = traceback.format_exc()
        assert 'final archive link failed' in str(failure) and 'Files' in str(failure)
        (OUT / 'ORIGINAL-FINAL-LINK-RED.log').write_text(original_trace)
    else:
        raise AssertionError('Original r5 final-link failure did not reproduce')
    fixed_path = SUPPORT / 'runtime/maplesu-sdk/sdk/tools/source_backend.py'
    fixed = load('diagnostic_fixed_source_backend', fixed_path)
    phase = 'derived-real-final-link-green'
    report = copy.deepcopy(report)
    report.pop('failure')
    report['diagnosticDerivedOnly'] = dict(originalRun=50522379227,
        originalReportSha256=sha(original_report), originalBackendSourceSha256=original_source_hash,
        derivedBackendSourceSha256=sha(fixed_path.read_bytes()),
        productionAcceptance=False, sourceRecompilation=False)
    report['final_archive_stability'] = fixed.verify_final_archive(tc, report['source_backend'],
        report['source_helper'], archive, installers, OUT / 'derived-final-link')
    assert report['final_archive_stability']['passed'] is True
    print('derived backend/helper actual pairing passed', flush=True)
    phase = 'derived-remaining-original-builder-stages'
    B = load('diagnostic_original_sdk_builder', ROOT / 'runtime/maplesu-sdk/sdk/build.py')
    exact = json.loads((SOURCE / 'EXACT-COMMAND.json').read_bytes())
    args = B.parse_args(exact[2:])
    mapping = dict(BUILD_DIR=BUILD, OBJ_DIR=BUILD / 'obj', PAYLOAD_GEN_DIR=BUILD / 'assets-gen',
        TU_DIR=BUILD / 'obj/tu', OUT_DIR=BUILD / 'out', LINK_DIR=BUILD / 'link',
        LOG_DIR=BUILD / 'logs', REPORT_DIR=BUILD / 'report',
        ARCHIVE_OUT=archive, HELPER_OUT=BUILD / 'out/helper/autorun_bootstrap',
        SOURCE_HELPER_OUT=BUILD / 'out/source/helper/autorun_bootstrap', ASSETS_OUT=BUILD / 'out/assets')
    for name, path in mapping.items():
        setattr(B, name, path)
    B.SOURCE_PAYLOADS = True
    B.stage_source_validation_archive(tc, report)
    B.stage_assets(args, report, S.find_freeze(args.archive), tc)
    B.stage_gate(args, report, tc)
    report['provenance'] = B.collect_build_provenance(args, report, tc)
    assert report['provenance']['closure_complete'] and not report['provenance']['incomplete_reasons']
    # This is a disposable restored copy. Preserve the raw original separately,
    # use a tagged derived report at the actual required path, then restore it.
    (OUT / 'ORIGINAL-REPORT.raw.json').write_bytes(original_report)
    report_path.write_text(json.dumps(S.jsonable(report), ensure_ascii=False, indent=2) + '\n', newline='\n')
    (OUT / 'DERIVED-REPORT-IDENTITY.json').write_text(json.dumps(dict(
        size=report_path.stat().st_size, sha256=sha(report_path.read_bytes()),
        diagnosticOnly=True, originalSourceBytesUnchanged=True), indent=2) + '\n')
    link = report['source_validation']['link']
    trace_path = ROOT / link['trace']['path']
    trace_raw = trace_path.read_bytes()
    lines = trace_raw.decode('utf-8').splitlines()
    expected = {(ROOT / item['path']).resolve() for item in link['providers']}
    actual = {Path(line.split('(', 1)[0]).resolve() for line in lines
        if Path(line.split('(', 1)[0]).is_file()} - {archive.resolve()}
    observations = []
    whole_or_terminal = set()
    for line in lines:
        full = Path(line)
        original = Path(line.split('(', 1)[0])
        terminal = Path(line.rsplit('(', 1)[0]) if line.endswith(')') and '(' in line else full
        selected = full if full.is_file() else terminal
        if selected.is_file() and selected.resolve() != archive.resolve():
            whole_or_terminal.add(selected.resolve())
        observations.append(dict(raw=line, original=str(original), originalExists=original.is_file(),
            wholeExists=full.is_file(), terminal=str(terminal), terminalExists=terminal.is_file()))
    (OUT / 'ORIGINAL-VALIDATION.trace').write_bytes(trace_raw)
    (OUT / 'PROVIDER-TRACE-OBSERVATION.json').write_text(json.dumps(dict(
        originalProducerSha256=sha((ROOT / 'runtime/maplesu-sdk/sdk/build.py').read_bytes()),
        originalVerifierSha256=sha((ROOT / 'scripts/source_sdk_delivery.py').read_bytes()),
        ndkRoot=str(tc.ndk), compiler=dict(path=str(tc.tool('clang++')),
            size=tc.tool('clang++').stat().st_size, sha256=sha(tc.tool('clang++').read_bytes())),
        providers=link['providers'], expected=sorted(map(str, expected)), actual=sorted(map(str, actual)),
        wholeOrTerminalObservation=sorted(map(str, whole_or_terminal)),
        originalProviderCondition=bool(actual == expected and expected), rows=observations,
        rawTrace=dict(size=len(trace_raw), sha256=sha(trace_raw)), diagnosticOnly=True), indent=2) + '\n')
    phase = 'derived-original-stage-consumer'
    candidate = ROOT / '.build/r5-provider-trace/sdk'
    run('derived-original-stage', [sys.executable, ROOT / 'scripts/stage-source-sdk.py',
        '--build-dir', BUILD, '--output', candidate, '--base', ROOT / '.build/zygisk-next-sdk-r5/base/sdk',
        '--backend-bundle', ROOT / '.build/zygisk-next-bundle-preflight/policy-bundles.json',
        '--app-version', '5.2.1', '--version-code', '50201'])
    release = json.loads((candidate / 'SDK-RELEASE.json').read_bytes())
    phase = 'derived-original-helper-pair-consumer'
    run('derived-helper-pair', [sys.executable, ROOT / 'scripts/tests/test-source-helper-pair.py',
        '--helper', ROOT / release['helper']['path'],
        '--helper-report', ROOT / release['sourceBuild']['helperBuildReport']['path'],
        '--build-root', BUILD, '--json', OUT / 'DERIVED-HELPER-PAIR.json'])
    phase = 'DIAGNOSTIC-CHAIN-PASSED'
except BaseException as failure:
    error = repr(failure)
    (OUT / 'DIAGNOSTIC-FAILURE.log').write_text(traceback.format_exc())
    raise
finally:
    if original_report is not None:
        report_path.write_bytes(original_report)
        assert report_path.read_bytes() == original_report
    summary = dict(passed=phase == 'DIAGNOSTIC-CHAIN-PASSED' and error is None,
        phase=phase, error=error, calls=calls, originalRun=50522379227,
        originalSource='da76a3c79db3c2785b96cac43ca348605ea052d2',
        originalReportRestored=original_report is not None and report_path.read_bytes() == original_report,
        scope='Explicit diagnostic-derived replay; not formal SDK build/negative/device acceptance',
        originalSdkArtifactModified=False, newSdkAccepted=False, deviceActions=0)
    (OUT / 'RESULT.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2), flush=True)
