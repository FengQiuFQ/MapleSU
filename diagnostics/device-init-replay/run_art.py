"""Invoke the exact signed release DEX on ART using target facts, not emulator uname."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess

ROOT = Path(__file__).resolve().parent
OUT = Path('.build/r48-cloud-art')
OUT.mkdir(parents=True, exist_ok=False)
SIGNED = Path(os.environ['RUNNER_TEMP']) / 'r48-signed'
SOURCE = 'e4870a32651d81aaa623fe1d39c49cb0461179b7'
PACKAGE = 'dev.maplesu.acceptance.image.r5'
DEVICE = '/data/user/0/' + PACKAGE + '/files/'
PRIVATE = Path(os.environ['MAPLESU_PRIVATE_INPUTS'])
commands = []


def call(label, args, timeout=180):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=timeout)
    (OUT / (label + '.stdout')).write_bytes(result.stdout)
    (OUT / (label + '.stderr')).write_bytes(result.stderr)
    commands.append(dict(label=label, command=list(map(str, args)), exitCode=result.returncode))
    (OUT / 'COMMANDS.json').write_text(json.dumps(commands, indent=2) + '\n')
    if result.returncode:
        raise RuntimeError(label + ': ' + result.stderr.decode(errors='replace'))
    return result.stdout


identity = json.loads(next(SIGNED.rglob('manager-version.json')).read_bytes())
assert identity['commit']['sha'] == SOURCE and identity['branch'] == 'main'
apks = list(SIGNED.rglob('*.apk'))
assert len(apks) == 1
apk = apks[0]
assert hashlib.sha256(apk.read_bytes()).hexdigest() == '627207d2deec8fce84db5a39d112924924a5a37c3e53ad190569d6a81bb375f1'
mapping = next(SIGNED.rglob('mapping.txt'))
lines = mapping.read_text(encoding='utf8').splitlines()
entries, original, actual = [], '', ''
for line in lines:
    if line and not line.startswith((' ', '#')):
        original, actual = line.removesuffix(':').split(' -> ')
    elif line.startswith('    ') and not line.lstrip().startswith('#') and ' -> ' in line:
        left, right = line.strip().rsplit(' -> ', 1)
        entries.append((original, actual, left, right))


def method(owner, name, signature):
    found = set()
    for original, actual, left, right in entries:
        own = original == owner and (name + '(' in left or owner.rsplit('.', 1)[-1] + '.' + name + '(' in left)
        moved = owner + '.' + name + '(' in left
        if (own or moved) and signature in left:
            found.add((actual, right))
    assert len(found) == 1, (owner, name, sorted(found))
    return next(iter(found))


def field(owner, name):
    found = set()
    for original, actual, left, right in entries:
        if '(' in left:
            continue
        member = left.rsplit(' ', 1)[-1]
        if (original == owner and member == name) or member == owner + '.' + name:
            found.add((actual, right))
    assert len(found) == 1, (owner, name, sorted(found))
    return next(iter(found))


flow, prepare = method('dev.maplesu.manager.ultrakernel.UltraKernelFlow', 'prepareTarget$manager',
    'UltraKernelDeploymentNamespace,kotlin.jvm.functions.Function1)')
constructor, _ = method('dev.maplesu.manager.ultrakernel.UltraKernelFlow', '<init>', '(android.content.Context)')
assert constructor == flow
producer, restore = method('dev.maplesu.image.UltraInitBootProducer', 'restore', 'java.io.File,java.io.File,')
namespace_reader, read_namespace = method('dev.maplesu.image.UltraInitBootProducer', 'readDeploymentNamespaceForInstall', '(java.io.File)')
assert namespace_reader == producer
decoder, decode = method('dev.maplesu.manager.ultrakernel.UltraKernelDeploymentNamespace$Companion', 'decode', '(byte[])')
catalog, resolve = method('dev.maplesu.manager.ultrakernel.UltraInitBootCatalog', 'resolveKmi', '(java.io.File,')
consumer, candidate_method = method('dev.maplesu.manager.ultrakernel.UltraKernelFlow', 'candidateForInstall',
    '(java.io.File,dev.maplesu.manager.ultrakernel.UltraKernelFlow$Preparation)')
assert consumer == flow
_, image = field('dev.maplesu.manager.ultrakernel.UltraKernelBuilder$Candidate', 'image')
_, partition_field = field('dev.maplesu.manager.ultrakernel.UltraKernelBuilder$Candidate', 'partition')
_, component_field = field('dev.maplesu.manager.ultrakernel.UltraKernelBuilder$Candidate', 'componentKmi')
arguments = dict(apk=DEVICE + 'manager.apk', apkSha=hashlib.sha256(apk.read_bytes()).hexdigest(),
    input=DEVICE + 'input.img', inputSha='863bfefbc7a9afaf2dec4042431086b4d4fa4f83ff3d09be4d6c166ac706acec',
    namespaceImage=DEVICE + 'current.img', namespaceImageSha='4e75b25cbb435e2a2de5c2ab913b019647a146ae65210d42a6402aadbdd67ac0',
    flowClass=flow, prepareMethod=prepare, candidateMethod=candidate_method, imageField=image,
    partitionField=partition_field, componentKmiField=component_field,
    producerClass=producer, restoreMethod=restore, namespaceReadMethod=read_namespace,
    namespaceCompanionClass=decoder, namespaceDecodeMethod=decode, catalogClass=catalog, catalogResolveMethod=resolve,
    kmi='android15-6.6', architecture='arm64', pageSize='4096',
    targetIdentitySource='PLQ110/a261972a captured kernel 6.6.89-android15-8-g7e1f3c083cc6-abogki467167594-4k; pre-nontarget-partition-hashes.stdout')
(OUT / 'MAPPING-BINDING.json').write_text(json.dumps(dict(source=SOURCE,
    mappingSha256=hashlib.sha256(mapping.read_bytes()).hexdigest(), actualProductionCandidateConsumer=True,
    arguments=arguments), indent=2) + '\n')
call('install-fixture', ['adb', 'install', '-t', '.build/device-init-replay/fixture.apk'])
call('private-directory', ['adb', 'shell', 'run-as', PACKAGE, 'mkdir', '-p', 'files'])
for label, source, name in [('apk', apk, 'manager.apk'), ('input', PRIVATE / 'input-clean-b.img', 'input.img'),
        ('current', PRIVATE / 'current-before-a.img', 'current.img')]:
    staged = '/data/local/tmp/r48-' + name
    call('push-' + label, ['adb', 'push', source, staged])
    call('copy-' + label, ['adb', 'shell', 'run-as', PACKAGE, 'cp', staged, 'files/' + name])
call('readonly-apk', ['adb', 'shell', 'run-as', PACKAGE, 'chmod', '0444', 'files/manager.apk'])
command = ['adb', 'shell', 'am', 'instrument', '-w', '-r']
for key, value in arguments.items():
    command += ['-e', key, shlex.quote(value)]
command += [PACKAGE + '/dev.maplesu.acceptance.image.Replay']
call('production-art', command, timeout=600)
report_raw = call('production-report', ['adb', 'exec-out', 'run-as', PACKAGE, 'cat', 'files/r48-replay.json'])
report = json.loads(report_raw)
assert report['ok'] is True, report
assert report['exactRecovery'] and report['inputUnchanged'] and report['currentNamespaceRetained']
assert report['targetKmi'] == arguments['kmi'] and report['partitionWritten'] is False and report['sdkCalled'] is False
assert report['candidatePartition'] == 'init_boot' and report['candidateComponentKmi'] == arguments['kmi']
candidate_raw = call('production-export', ['adb', 'exec-out', 'run-as', PACKAGE, 'cat', 'files/init_boot-r48.img'])
assert len(candidate_raw) == 8388608 == report['candidateBytes']
assert hashlib.sha256(candidate_raw).hexdigest() == report['candidateSha256']
(OUT / 'init_boot-r48.img').write_bytes(candidate_raw)
report.update(source=SOURCE, officialSignedApkSha256=arguments['apkSha'], physicalDeviceOperated=False,
    targetSelection='Actual signed production resolveKmi with captured target facts; emulator uname not used for selection')
(OUT / 'RESULT.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report, indent=2))
