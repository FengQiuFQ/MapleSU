"""Join exact production SDK runtime sync, session, wire and immutable readback."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
SDK = ROOT / 'runtime/maplesu-sdk/sdk'
SCENARIOS = ['pending', 'committed-pending', 'repeated-pending', 'binding-change-wait',
    'session-reopened-wait',
    'unknown', 'pending-then-unknown', 'identity-after-completion',
    'readback-revision-mismatch', 'readback-error',
    'boot-empty', 'boot-existing', 'boot-pending-empty', 'boot-denied',
    'copy-root-key', 'copy-identity-change', 'second-readback-error']
SIGNATURES = ['static int64_t dispatch_kernel_request(',
    'RequestUidReadbackDiagnostic maplesu_request_uid_readback_diagnostic(',
    'void maplesu_request_uid_readback_diagnostic_reset(',
    'bool owner_identity_matches(', 'KModErr remember_owner_failure(',
    'bool maplesu_request_owner_binding_matches(',
    'bool maplesu_request_owner_lifetime_capture(', 'bool maplesu_request_owner_lifetime_matches(',
    'KModErr owner_raw_exchange(', 'KModErr management_status(',
    'bool management_error_shape(', 'bool runtime_uid_sync_receipt_valid(',
    'KModErr management_exchange(', 'KModErr management_session(', 'KModErr owner_manage(',
    'KModErr maplesu_request_owner_close(',
    'RequestManagementReply maplesu_request_management_reply(',
    'CleanupReceiptScope::CleanupReceiptScope()', 'CleanupReceiptScope::~CleanupReceiptScope()',
    'KModErr owner_session_capabilities(', 'KModErr owner_require_capability(', 'bool uid_records_valid(',
    'bool uid_readback_output_valid(', 'KModErr uid_readback_finish(',
    'KModErr uid_readback_capability(', 'KModErr uid_readback_current(',
    'KModErr maplesu_request_owner_runtime_uid_sync(',
    'KModErr maplesu_request_owner_runtime_uid_readback(']


def body(text, signature):
    start = text.index(signature)
    opening = text.index('{', start)
    tokens = re.compile(r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[{}]')
    depth = 0
    for token in tokens.finditer(text, opening):
        if token[0] == '{':
            depth += 1
        elif token[0] == '}':
            depth -= 1
            if depth == 0:
                return text[start:token.end()]
    raise AssertionError(signature)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--owner-runtime-source', type=Path, help='Replay a captured production owner-runtime header')
    parser.add_argument('--cxx', default=os.environ.get('CXX'))
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = SDK / 'src/kernel_request/module_base_kernel_request.cpp'
    owner = args.owner_runtime_source.resolve() if args.owner_runtime_source else SDK / 'src/module/su_redirect_tu/su_owner_runtime_private.h'
    wait = SDK / 'include/maplesu_operation_wait_private.h'
    fixture = ROOT / 'runtime/tests/ultra_su_sync_gateway_integration_test.cpp'
    paths = [source, owner, wait, fixture, Path(__file__),
        SDK / 'include/maplesu_request_private.h',
        SDK / 'src/module/su_redirect_tu/su_uid_profile_private.h',
        SDK / 'src/module/su_redirect_tu/su_auth_result_private.h',
        SDK / 'src/module/su_redirect_tu/su_uid_read_result_private.h',
        SDK / 'src/module/su_redirect_tu/su_uid_write_result_private.h',
        SDK / 'src/module/su_redirect_tu/su_uid_copies.h',
        ROOT / 'runtime/maplesu-sdk/include/module_err_def.h',
        ROOT / 'runtime/ultra/authorization/request_protocol.h',
        ROOT / 'runtime/ultra/authorization/kernel_read_metadata.h']

    def hashes():
        return {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}

    before = hashes()
    text = source.read_text(encoding='utf-8-sig')
    bodies = {}
    for signature in SIGNATURES:
        implementation = body(text, signature)
        if signature == 'KModErr maplesu_request_owner_close(' and re.search(
                r'\bclose_management_session\s*\(', implementation):
            dependency = 'static KModErr close_management_session('
            bodies[dependency] = body(text, dependency)
        bodies[signature] = implementation
    (out / 'gateway-production.inc').write_text('\n\n'.join(bodies.values()) + '\n', encoding='utf-8')
    owner_text = owner.read_text(encoding='utf-8-sig')
    owner_text = re.sub(r'^#(?:include|pragma) [^\n]*\n', '', owner_text, flags=re.M)
    (out / 'owner-runtime-production.inc').write_text(owner_text, encoding='utf-8')
    wait_text = wait.read_text(encoding='utf-8-sig')
    deadline_bodies = {signature: body(wait_text, signature)
        for signature in ['inline bool remaining(', 'inline bool available(']}
    (out / 'deadline-production.inc').write_text('namespace maplesu::deadline {\n' +
        '\n'.join(deadline_bodies.values()) + '\n}\n', encoding='utf-8')
    cxx = args.cxx or shutil.which('g++')
    if not cxx and os.name == 'nt':
        cxx = r'C:\msys64\ucrt64\bin\g++.exe'
    if not cxx or not Path(cxx).is_file():
        raise SystemExit('Set CXX or pass --cxx')
    env = os.environ.copy()
    env['PATH'] = str(Path(cxx).parent) + os.pathsep + env.get('PATH', '')
    for name in ['TMP', 'TEMP', 'TMPDIR']:
        env[name] = str(out)
    exe = out / ('sync-gateway.exe' if os.name == 'nt' else 'sync-gateway')
    command = [cxx, '-std=c++17', '-Os', '-s', '-Wall', '-Wextra', '-Werror', '-Wno-unused-function',
        '-I' + str(out), '-I' + str(ROOT / 'runtime/maplesu-sdk/include'), '-I' + str(SDK / 'include'),
        '-I' + str(SDK / 'src/module/su_redirect_tu'),
        '-I' + str(ROOT / 'runtime/ultra/authorization'), str(fixture), '-o', str(exe)]
    compiled = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=55)
    (out / 'compile.log').write_text(compiled.stdout + compiled.stderr, encoding='utf-8')
    results = []
    if compiled.returncode == 0:
        for scenario in SCENARIOS:
            done = subprocess.run([str(exe), scenario], cwd=out, env=env, capture_output=True, text=True, timeout=5)
            results.append(dict(scenario=scenario, exitCode=done.returncode, output=done.stdout + done.stderr))
    stable = before == hashes()
    result = dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        compileExit=compiled.returncode, inputs=before, inputsUnchanged=stable,
        compileCommand=command, results=results,
        extractedBodies={name: hashlib.sha256(value.encode()).hexdigest() for name, value in bodies.items()},
        extractedDeadlineBodies={name: hashlib.sha256(value.encode()).hexdigest()
            for name, value in deadline_bodies.items()},
        ownerHeaderWithoutDirectivesSha256=hashlib.sha256(owner_text.encode()).hexdigest(),
        passed=compiled.returncode == 0 and len(results) == len(SCENARIOS) and
            all(row['exitCode'] == 0 for row in results) and stable,
        scope='Complete unchanged owner-runtime header; exact complete typed sync/readback, '
            'readback validators, owner_manage, management_session, management_exchange, '
            'owner_raw_exchange, packet dispatch, identity/binding validation and receipt scope. '
            'All wire commands use one syscall fixture, including SESSION_OPEN. '
            'Metadata discovery, current auth/getuid/getpid, no-fork reset, legacy/helper protocols, '
            'unreached owner_failed cleanup, authorization lock, file delivery, clock '
            'and ppoll are explicit boundary fixtures. Zero-UID boot refresh covers '
            'empty and existing tables; delivery failure and post-delivery identity '
            'changes preserve the original sync receipt. '
            'No kernel, SDK artifact, APK or device effect.')
    (out / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print('compile', compiled.returncode, compiled.stderr, flush=True)
    for row in results:
        print(row['output'].strip(), flush=True)
    raise SystemExit(0 if result['passed'] else 1)


if __name__ == '__main__':
    main()
