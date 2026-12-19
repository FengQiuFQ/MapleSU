"""Bind an approved, unpublished signed acceptance APK to completed input acceptance."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = 'FengQiuFQ/MapleSU'


def guard(source):
    assert re.fullmatch('[0-9a-f]{40}', source), 'CANDIDATE_SOURCE_FORMAT'
    assert os.environ.get('GITHUB_REPOSITORY') == REPOSITORY, 'CANDIDATE_REPOSITORY'
    assert os.environ.get('GITHUB_EVENT_NAME') == 'workflow_dispatch', 'CANDIDATE_DISPATCH'
    assert os.environ.get('GITHUB_REF_NAME', '').startswith('main-next-acceptance-'), 'CANDIDATE_BRANCH'
    assert os.environ.get('GITHUB_SHA') == source, 'CANDIDATE_WORKFLOW_SOURCE'
    actual = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    assert actual == source, 'CANDIDATE_CHECKOUT_SOURCE'


def github(path):
    return json.loads(subprocess.check_output(['gh', 'api', f'repos/{REPOSITORY}/{path}']))


def checked(raw, row):
    assert len(raw) == row['bytes'] and hashlib.sha256(raw).hexdigest() == row['sha256'], 'CANDIDATE_INPUT_IDENTITY'


def member_name(name):
    assert isinstance(name, str) and name and name == PurePosixPath(name).name
    assert not any(value in name for value in ('/', '\\', ':', '\n', '\r', '\x00'))
    assert name not in ('.', '..'), 'CANDIDATE_INPUT_NAME'
    return name


def restore(source, run_id, artifact_id, output, github_env):
    guard(source)
    assert run_id.isdigit() and artifact_id.isdigit(), 'CANDIDATE_INPUT_RUN'
    run = github('actions/runs/' + run_id)
    assert run['status'] == 'completed' and run['conclusion'] == 'success', 'CANDIDATE_ACCEPTANCE_RUN'
    assert run['path'] == '.github/workflows/source.yml', 'CANDIDATE_ACCEPTANCE_ENTRY'
    artifact = github('actions/artifacts/' + artifact_id)
    assert not artifact['expired'] and artifact['workflow_run']['id'] == int(run_id)
    assert artifact['workflow_run']['head_sha'] == run['head_sha'], 'CANDIDATE_ARTIFACT_SOURCE'
    output = Path(output).resolve()
    assert output.is_relative_to(ROOT) and not output.exists(), 'CANDIDATE_FRESH_OUTPUT'
    output.mkdir(parents=True)
    packed = output / 'accepted-input-artifact.zip'
    with packed.open('xb') as stream:
        subprocess.run(['gh', 'api', f'repos/{REPOSITORY}/actions/artifacts/{artifact_id}/zip'],
                       stdout=stream, check=True)
    assert packed.stat().st_size == artifact['size_in_bytes']
    assert 'sha256:' + hashlib.sha256(packed.read_bytes()).hexdigest() == artifact['digest']
    lock = json.loads((ROOT / '.github/release-inputs.json').read_bytes())
    names = [member_name(lock['asset']), member_name(lock['acceptance']['asset'])]
    with zipfile.ZipFile(packed) as archive:
        assert len(archive.namelist()) == len(set(archive.namelist())) and archive.testzip() is None
        for name, row in zip(names, [lock, lock['acceptance']]):
            item = archive.getinfo(name)
            assert item.filename == item.orig_filename and (item.external_attr >> 16) & 0o170000 != 0o120000
            raw = archive.read(name)
            checked(raw, row)
            with (output / name).open('xb') as stream:
                stream.write(raw)
    accepted = json.loads((output / names[1]).read_bytes())
    assert accepted['schema'] == 'maplesu-native-release-acceptance/1' and accepted['status'] == 'ACCEPTED'
    assert accepted['sourceCommit'] == run['head_sha'], 'CANDIDATE_ACCEPTED_SOURCE'
    rows = [row for row in accepted['runs'] if row['role'] == 'acceptance']
    assert len(rows) == 1 and rows[0]['id'] == run_id, 'CANDIDATE_ACCEPTED_RUN'
    with Path(github_env).open('a', encoding='utf-8') as stream:
        stream.write(f'MAPLESU_CANDIDATE_INPUTS={output / names[0]}\n')
        stream.write(f'MAPLESU_RELEASE_ACCEPTANCE={output / names[1]}\n')
    receipt = dict(source=source, acceptanceRun=run_id, acceptanceSource=run['head_sha'],
                   artifactId=artifact_id, artifactDigest=artifact['digest'],
                   archive=dict(path=str(output / names[0]), **{k: lock[k] for k in ('bytes', 'sha256')}),
                   acceptedReceipt=lock['acceptance'], published=False)
    (output / 'INPUTS-RESTORED.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(receipt, indent=2))


def verify(source, apk, inputs, identity, build_tools, shim, output):
    guard(source)
    sys.path.insert(0, str(ROOT / 'tools'))
    import publish_nightly
    version = json.loads(Path(identity).read_bytes())
    assert version['commit']['sha'] == source and version['channel'] == 'acceptance'
    assert version['published'] is False, 'CANDIDATE_NOT_PUBLICATION'
    metadata = publish_nightly.verify_apk(apk, version, build_tools)
    products = publish_nightly.verify_packaged_inputs(apk, inputs, su_shim_reference=shim)
    raw = Path(apk).read_bytes()
    receipt = dict(schema='maplesu-signed-acceptance/1', sourceCommit=source,
                   apk=dict(file=Path(apk).name, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()),
                   version=metadata, productionCertificateVerified=True, packagedInputs=products,
                   published=False, updateChannelChanged=False, deviceAccepted=False)
    Path(output).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(receipt, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('guard')
    restoring = commands.add_parser('restore')
    for name in ('run', 'artifact', 'output', 'github-env'):
        restoring.add_argument('--' + name, required=True)
    checking = commands.add_parser('verify')
    for name in ('apk', 'inputs', 'identity', 'build-tools', 'shim', 'output'):
        checking.add_argument('--' + name, required=True)
    args = parser.parse_args()
    if args.command == 'guard':
        guard(args.source)
    elif args.command == 'restore':
        restore(args.source, args.run, args.artifact, args.output, args.github_env)
    else:
        verify(args.source, args.apk, args.inputs, args.identity, args.build_tools, args.shim, args.output)
