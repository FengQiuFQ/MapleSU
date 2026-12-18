"""Bind a signed Manager APK to its source, then publish the channel pointer last."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

# The packaging gate is the single implementation of "is this shim the source build?".
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_su_jni_shim as shim_gate  # noqa: E402

REPOSITORY = 'ayyko-wewe/MapleSU'
VERSION_CODE_BASE = 100000
SU_SHIM_SOURCE = Path('manager/src/main/cpp/maplesu_su.c')
PACKAGED_SU_SHIM = 'lib/arm64-v8a/libmaplesu_l3_su.so'


def run(*argv):
    return subprocess.check_output([str(value) for value in argv], text=True, encoding='utf-8').strip()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')


def identity(sha, count, now):
    if not re.fullmatch('[0-9a-f]{40}', sha) or not 0 < count <= 2_100_000_000 - VERSION_CODE_BASE:
        raise ValueError('Invalid source identity or Android versionCode')
    date = now.astimezone(timezone.utc).strftime('%Y-%m-%d')
    return dict(schemaVersion=1, channel='nightly', versionName=f'Beta-{date}-{sha[:8]}',
                versionCode=VERSION_CODE_BASE + count, commit=dict(sha=sha),
                builtAtUtc=now.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z'),
                releaseTag=f'nightly-{date}-{sha[:8]}')


def require_newer(current, candidate):
    if current is None:
        return
    code = current.get('versionCode')
    if type(code) is not int or code <= 0 or candidate['versionCode'] <= code:
        raise ValueError('Nightly versionCode must strictly increase')


def prepare(output, github_env):
    if run('git', 'rev-parse', '--is-shallow-repository') != 'false':
        raise ValueError('Full Git history is required for versionCode')
    sha = run('git', 'rev-parse', 'HEAD')
    if os.environ.get('GITHUB_SHA', sha) != sha:
        raise ValueError('Checkout does not match the workflow source SHA')
    value = identity(sha, int(run('git', 'rev-list', '--count', sha)), datetime.now(timezone.utc))
    value['branch'] = os.environ.get('GITHUB_REF_NAME', run('git', 'branch', '--show-current'))
    value['commit'].update(subject=run('git', 'show', '-s', '--format=%s', sha),
                           body=run('git', 'show', '-s', '--format=%b', sha),
                           authorName=run('git', 'show', '-s', '--format=%an', sha),
                           authoredAt=run('git', 'show', '-s', '--format=%aI', sha))
    write_json(output, value)
    with Path(github_env).open('a', encoding='utf-8') as stream:
        stream.write(f"ORG_GRADLE_PROJECT_maplesuManagerVersionName={value['versionName']}\n")
        stream.write(f"ORG_GRADLE_PROJECT_maplesuManagerVersionCode={value['versionCode']}\n")
    return value


class GitHub:
    def __init__(self):
        self.draft_ids = {}

    def create_release(self, tag, sha, title, notes, draft=False):
        value = json.loads(run('gh', 'api', f'repos/{REPOSITORY}/releases', '--method', 'POST',
            '-f', f'tag_name={tag}', '-f', f'target_commitish={sha}', '-f', f'name={title}',
            '-f', f'body={notes}', '-F', f'draft={str(draft).lower()}',
            '-F', 'prerelease=true', '-f', 'make_latest=false'))
        if (type(value.get('id')) is not int or value['id'] <= 0 or value.get('tag_name') != tag or
                value.get('target_commitish') != sha or value.get('draft') is not draft or
                value.get('prerelease') is not True):
            raise ValueError('Created release identity or prerelease state mismatch')
        # The create receipt identifies the draft even when tag/list reads omit it.
        self.draft_ids[tag] = value['id']
        return value

    def create_tag(self, tag, sha):
        run('gh', 'api', f'repos/{REPOSITORY}/git/refs', '--method', 'POST',
            '-f', f'ref=refs/tags/{tag}', '-f', f'sha={sha}')
        # A successful tag POST can precede its ref read; only retry the read.
        for attempt in range(3):
            try:
                actual = self.tag_sha(tag)
                break
            except RuntimeError as error:
                if 'HTTP 404' not in str(error) or attempt == 2:
                    raise
                time.sleep(1)
        if actual != sha:
            raise ValueError('Created archive tag readback mismatch')

    def tag_sha(self, tag, optional=False):
        result = subprocess.run(['gh', 'api', f'repos/{REPOSITORY}/git/ref/tags/{tag}'],
                                capture_output=True, text=True, encoding='utf-8')
        if optional and result.returncode and 'HTTP 404' in result.stderr:
            return None
        if result.returncode:
            raise RuntimeError('Tag read failed: ' + result.stderr)
        value = json.loads(result.stdout)['object']
        for _ in range(8):
            if value['type'] == 'commit':
                return value['sha']
            if value['type'] != 'tag':
                break
            value = json.loads(run('gh', 'api', f"repos/{REPOSITORY}/git/tags/{value['sha']}"))['object']
        raise ValueError('Tag does not resolve to a commit')

    def release(self, tag, optional=False):
        if tag in self.draft_ids:
            return json.loads(run('gh', 'api', f'repos/{REPOSITORY}/releases/{self.draft_ids[tag]}'))
        result = subprocess.run(['gh', 'api', f'repos/{REPOSITORY}/releases/tags/{tag}'],
                                capture_output=True, text=True, encoding='utf-8')
        if result.returncode and 'HTTP 404' in result.stderr:
            # Drafts may be absent from the by-tag endpoint. Resolve the exact draft ID.
            pages = json.loads(run('gh', 'api', f'repos/{REPOSITORY}/releases?per_page=100', '--paginate', '--slurp'))
            matches = [item for page in pages for item in page if item['tag_name'] == tag]
            if len(matches) == 1:
                self.draft_ids[tag] = matches[0]['id']
                return json.loads(run('gh', 'api', f"repos/{REPOSITORY}/releases/{matches[0]['id']}"))
            if not matches and optional:
                return None
            raise ValueError('Release tag did not resolve to exactly one release')
        if result.returncode:
            raise RuntimeError('Release read failed: ' + result.stderr)
        return json.loads(result.stdout)

    def command(self, *argv):
        return run('gh', 'release', *argv, '--repo', REPOSITORY)

    def download(self, tag, name, directory):
        release = self.release(tag)
        assets = [item for item in release['assets'] if item['name'] == name]
        if len(assets) != 1:
            raise ValueError('Release asset did not resolve to exactly one ID')
        raw = subprocess.check_output(['gh', 'api',
            f"repos/{REPOSITORY}/releases/assets/{assets[0]['id']}",
            '--header', 'Accept: application/octet-stream'])
        Path(directory, name).write_bytes(raw)
        return raw

    def current(self):
        release = self.release('update', optional=True)
        if release is None:
            return None
        if release['draft'] or not release['prerelease'] or release.get('immutable') is True or {row['name'] for row in release['assets']} != {'update.json'}:
            raise ValueError('Existing update release must contain only update.json')
        with tempfile.TemporaryDirectory() as directory:
            return json.loads(self.download('update', 'update.json', directory))


def verify_apk(apk, version, build_tools):
    suffix = '.exe' if os.name == 'nt' else ''
    text = run(Path(build_tools, 'aapt2' + suffix), 'dump', 'badging', apk)
    package = next((line for line in text.splitlines() if line.startswith('package:')), '')
    actual = dict(re.findall(r"\b(name|versionCode|versionName)='([^']*)'", package))
    expected = dict(name='dev.maplesu.manager', versionName=version['versionName'],
                    versionCode=str(version['versionCode']))
    if actual != expected:
        raise ValueError('APK metadata does not match the source-bound Manager version')
    signer = 'apksigner.bat' if os.name == 'nt' else 'apksigner'
    signature = run(Path(build_tools, signer), 'verify', '--verbose', '--print-certs', apk)
    expected_hash = json.loads(Path('third_party/kernelsu/ksu-payload.json').read_text(encoding='utf-8-sig'))['identity']['expectedHash']
    certificates = [match[1] for line in signature.splitlines() if
                    (match := re.fullmatch(r'(?:Signer #\d+|V2 Signer:) certificate SHA-256 digest: ([0-9a-f]+)', line))]
    if certificates != [expected_hash] or signature.splitlines().count('Number of signers: 1') != 1:
        raise ValueError('APK signing certificate does not match the production identity')
    return actual


def verify_remote(github, tag, files):
    release = github.release(tag)
    if {row['name'] for row in release['assets']} != set(files):
        raise ValueError('Archive asset set mismatch')
    with tempfile.TemporaryDirectory() as directory:
        for name, expected in files.items():
            actual = github.download(tag, name, directory)
            if actual != expected:
                raise ValueError('Archive asset readback mismatch: ' + name)
    return release


def verify_packaged_inputs(apk, inputs, lock_path=Path('.github/release-inputs.json'),
                           su_shim_reference=None):
    lock = json.loads(Path(lock_path).read_text(encoding='utf-8-sig'))
    raw = Path(inputs).read_bytes()
    if len(raw) != lock['bytes'] or hashlib.sha256(raw).hexdigest() != lock['sha256']:
        raise ValueError('Selected input archive does not match the release lock')
    if su_shim_reference is None:
        raise ValueError('The source-built L3 SU shim reference is required '
                         '(manager/build/generated/suShimJni/arm64-v8a/libmaplesu_l3_su.so)')
    with zipfile.ZipFile(inputs) as selected, zipfile.ZipFile(apk) as actual:
        if len(selected.namelist()) != len(set(selected.namelist())) or selected.testzip() is not None:
            raise ValueError('Input archive is malformed')
        if len(actual.namelist()) != len(set(actual.namelist())) or actual.testzip() is not None:
            raise ValueError('APK archive is malformed')
        assets = {name for name in selected.namelist() if name.startswith('assets/') and not name.endswith('/')}
        prefixes = ('assets/ultra-init-bridge/', 'assets/ultra-manager-claim/')
        if {name for name in actual.namelist() if name.startswith(prefixes) and not name.endswith('/')} != assets:
            raise ValueError('Selected component asset set mismatch')
        for name in assets:
            if actual.read(name) != selected.read(name):
                raise ValueError('Selected component bytes mismatch: ' + name)
        sdk = json.loads(selected.read('sdk/SDK-RELEASE.json'))
        claim = json.loads(actual.read('assets/ultra-manager-claim/manifest.json'))
        if any(claim[key] != sdk[key] for key in ('appVersion', 'versionCode')):
            raise ValueError('Claim and SDK product identity mismatch')
        backend = sdk['environmentPolicyBoot']['backend']
        backend_raw = actual.read('lib/arm64-v8a/libmaplesu_policy_boot.so')
        if len(backend_raw) != backend['size'] or hashlib.sha256(backend_raw).hexdigest() != backend['sha256']:
            raise ValueError('Packaged policy backend mismatch')
        bridge = actual.read('lib/arm64-v8a/libmaplesu_ultra_bridge.so')
        for name in ('sdk/helper/autorun_bootstrap', 'sdk/assets/su.bin'):
            if selected.read(name) not in bridge:
                raise ValueError('Selected SDK embedded payload mismatch: ' + name)
        if sdk['sdkBuildId'].encode() not in bridge or not any(
                sdk['sdkBuildId'].encode() in actual.read(name) for name in actual.namelist() if name.endswith('.dex')):
            raise ValueError('Packaged SDK build identity mismatch')
        # Retained Normal companions still come from the pinned archive. The L3 SU
        # JNI shim does not: it is compiled from manager/src/main/cpp/maplesu_su.c by
        # the Manager build, and the archive member is deliberately ignored (a pinned
        # archive may carry a stale shim - the 2026-12 UnsatisfiedLinkError incident).
        retained = [name for name in selected.namelist() if name.startswith('normal/') and name.endswith('.so')
                    and not name.endswith(('/libmaplesu_ksu.so', '/libadbroot.so',
                                           '/libmaplesu_l3_su.so'))]
        for name in retained:
            if actual.read('lib/' + name.removeprefix('normal/')) != selected.read(name):
                raise ValueError('Retained Normal input mismatch: ' + name)
        su_shim = verify_packaged_su_shim(actual, su_shim_reference)
        return dict(inputArchiveSha256=lock['sha256'], inputMembers=len(selected.namelist()),
                    exactComponentAssets=len(assets), retainedNormalLibraries=len(retained),
                    sdkBuildId=sdk['sdkBuildId'], helperAndSuEmbedded=True,
                    backendSha256=backend['sha256'], componentAppVersion=sdk['appVersion'],
                    componentVersionCode=sdk['versionCode'], normalPackagingTransforms=[],
                    suShim=su_shim, deviceAccepted=False)


def verify_packaged_su_shim(apk, reference_path):
    """Bind the packaged L3 SU shim to the source-built shim from the same build.

    A pinned input archive used to be authoritative for this file; it shipped an
    old build without the NativeSuControl.apply JNI export and the Manager failed
    on device with HOOK_SU_COMPAT_NATIVE_FAILED:UnsatisfiedLinkError. The packaged
    shim must now export every symbol the C source declares and carry the same
    .text as the shim the build compiled from that source (AGP strips only
    .symtab/debug sections, so .text/.dynsym are strip-invariant).
    """
    reference_path = Path(reference_path)
    if not reference_path.is_file():
        raise ValueError('Source-built L3 SU shim reference is missing: ' + str(reference_path))
    try:
        packaged = apk.read(PACKAGED_SU_SHIM)
    except KeyError as error:
        raise ValueError('APK packages no L3 SU shim: ' + PACKAGED_SU_SHIM) from error
    reference = reference_path.read_bytes()
    checks = []
    try:
        description = shim_gate.verify_shim(
            packaged, 'APK!' + PACKAGED_SU_SHIM,
            shim_gate.source_exports(SU_SHIM_SOURCE), reference, str(reference_path), checks)
    except shim_gate.ShimError as error:
        raise ValueError('Packaged L3 SU shim is not the source-built shim: ' + str(error)) from error
    return dict(packaged=dict(entry=PACKAGED_SU_SHIM, size=len(packaged),
                              sha256=hashlib.sha256(packaged).hexdigest(),
                              textSha256=description['textSha256']),
                reference=dict(path=str(reference_path), size=len(reference),
                               sha256=hashlib.sha256(reference).hexdigest(),
                               textSha256=description['textSha256']),
                exports=description['exports'], checks=checks)


def publish(github, version, apk, directory):
    sha = version['commit']['sha']
    # Recompute all derived fields from the frozen timestamp and actual source history.
    expected = identity(sha, int(run('git', 'rev-list', '--count', sha)),
                        datetime.fromisoformat(version['builtAtUtc'].replace('Z', '+00:00')))
    if run('git', 'rev-parse', 'HEAD') != sha or any(version[key] != expected[key] for key in expected if key != 'commit'):
        raise ValueError('Manager release identity changed')
    require_newer(github.current(), version)
    tag = version['releaseTag']
    if github.release(tag, optional=True) is not None or github.tag_sha(tag, optional=True) is not None:
        raise ValueError('Nightly archive already exists; inspect its recorded state before continuing')
    apk_name = 'MapleSU-' + version['versionName'] + '.apk'
    target = Path(directory, apk_name)
    shutil.copyfile(apk, target)
    raw = target.read_bytes()
    version = dict(version, apk=dict(name=apk_name,
        downloadUrl=f'https://github.com/{REPOSITORY}/releases/download/{tag}/{apk_name}',
        sizeBytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
    update = Path(directory, 'update.json')
    write_json(update, version)
    files = {apk_name: raw, 'update.json': update.read_bytes()}
    write_json(Path(directory, 'TAG-INTENT.json'), dict(tag=tag, sha=sha, attemptedRequests=1))
    github.create_tag(tag, sha)
    write_json(Path(directory, 'TAG-READBACK.json'), dict(tag=tag, sha=github.tag_sha(tag)))
    write_json(Path(directory, 'ARCHIVE-CREATED.json'), github.create_release(tag, sha, version['versionName'],
        'MapleSU Manager Beta 更新。', draft=True))
    github.command('upload', tag, target, update)
    if github.tag_sha(tag) != sha:
        raise ValueError('Draft archive tag does not resolve to the source commit')
    verify_remote(github, tag, files)
    github.command('edit', tag, '--draft=false', '--prerelease', '--latest=false')
    archive = verify_remote(github, tag, files)
    write_json(Path(directory, 'ARCHIVE-PUBLIC-READBACK.json'), archive)
    if archive['draft'] or not archive['prerelease'] or archive['target_commitish'] != sha or github.tag_sha(tag) != sha:
        raise ValueError('Public archive source or prerelease state mismatch')
    public = GitHub().release(tag) if isinstance(github, GitHub) else github.release(tag)
    if public['id'] != archive['id'] or public['draft']:
        raise ValueError('Public archive tag and verified draft ID mismatch')
    # This workflow is serialized without cancellation. Recheck immediately before moving the pointer.
    require_newer(github.current(), version)
    if github.release('update', optional=True) is None:
        github.create_release('update', sha, 'Nightly updates', 'Current Manager Beta manifest.')
    write_json(Path(directory, 'UPDATE-INTENT.json'), dict(releaseTag=tag,
        manifestSha256=hashlib.sha256(update.read_bytes()).hexdigest(), attemptedRequests=1))
    github.command('upload', 'update', update, '--clobber')
    if github.current() != version:
        raise ValueError('Published channel manifest readback mismatch')
    write_json(Path(directory, 'PUBLICATION.json'), dict(archiveTag=tag, commit=sha,
        versionName=version['versionName'], versionCode=version['versionCode'],
        apk=version['apk'], archiveReadback=True, pointerReadback=True,
        archiveImmutable=archive.get('immutable'), archiveOverwritePerformed=False,
        archivePolicy='The publisher rejects existing archive releases and tags; platform immutability is recorded separately.'))
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['prepare', 'publish'])
    parser.add_argument('--identity', type=Path, required=True)
    parser.add_argument('--github-env', type=Path)
    parser.add_argument('--apk', type=Path)
    parser.add_argument('--build-tools', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--inputs', type=Path)
    parser.add_argument('--acceptance', type=Path)
    parser.add_argument('--su-shim', type=Path,
                        help='source-built L3 SU JNI shim from the same Gradle build as --apk '
                             '(manager/build/generated/suShimJni/arm64-v8a/libmaplesu_l3_su.so)')
    args = parser.parse_args()
    if args.mode == 'prepare':
        if args.github_env is None:
            parser.error('prepare requires --github-env')
        value = prepare(args.identity, args.github_env)
        require_newer(GitHub().current(), value)
    else:
        if any(value is None for value in (args.apk, args.build_tools, args.output, args.inputs,
                                           args.su_shim, args.acceptance)):
            parser.error('publish requires --apk, --build-tools, --inputs, --su-shim and --output')
        from check_release_acceptance import verify as verify_acceptance
        acceptance = verify_acceptance(args.inputs, args.acceptance,
            json.loads(Path('.github/release-inputs.json').read_bytes()))
        value = json.loads(args.identity.read_text(encoding='utf-8'))
        verify_apk(args.apk, value, args.build_tools)
        closure = verify_packaged_inputs(args.apk, args.inputs, su_shim_reference=args.su_shim)
        args.output.mkdir(parents=True, exist_ok=False)
        write_json(args.output / 'PACKAGED-INPUTS.json', closure)
        write_json(args.output / 'ACCEPTED-INPUTS.json', acceptance)
        publish(GitHub(), value, args.apk, args.output)


if __name__ == '__main__':
    main()
