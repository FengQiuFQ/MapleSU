"""Use the frozen SDK packager, preserving its candidate and emitting no acceptance."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[2]


def record(path):
    raw = path.read_bytes()
    return dict(path=path.relative_to(ROOT).as_posix(), size=len(raw),
                sha256=hashlib.sha256(raw).hexdigest())


def finalize_package(output, revision):
    output = Path(output).resolve()
    assert output.is_relative_to(ROOT) and revision.isdigit()
    candidate_path = output / 'PACKAGE.json'
    original = candidate_path.read_bytes()
    candidate = json.loads(original)
    assert candidate['status'] == 'PACKAGED_CANDIDATE' and candidate['deliverableAccepted'] is False
    assert candidate['sdkRecompiled'] is True and candidate['sdkHelperBackendUnchanged'] is False
    assert candidate['inheritedKernelRecompiled'] is False
    assert candidate['strictDeliveryBefore'] == candidate['strictDeliveryAfter']
    assert candidate['strictDeliveryAfter']['passed'] is True
    assert candidate['inheritedNativeAcceptance']['passed'] is True
    original_source = ROOT / candidate['newArchive']['path']
    assert not original_source.is_symlink()
    source = original_source.resolve()
    assert source.is_relative_to(output)
    assert record(source) == candidate['newArchive']
    archive = output / f'MapleSU-5.2.1-manager-inputs-r{revision}.zip'
    assert not archive.exists()
    shutil.copyfile(source, archive)
    assert archive.read_bytes() == source.read_bytes()
    preserved = output / 'PACKAGE-CANDIDATE.json'
    with preserved.open('xb') as target:
        target.write(original)
    identity = record(archive)
    lock = dict(schema=candidate['originalLock']['schema'],
                tag=f'manager-inputs-5.2.1-r{revision}', asset=archive.name,
                bytes=identity['size'], sha256=identity['sha256'])
    receipt = dict(candidate, status='PACKAGED', deliverableAccepted=False,
                   newArchive=identity, newLock=lock, originalCandidateReceipt=record(preserved),
                   inheritedNativePublicationSource='byte-identical accepted r48; not recompiled')
    candidate_path.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    with (output / 'release-inputs.json').open('x', encoding='utf-8') as target:
        target.write(json.dumps(lock, indent=2) + '\n')
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('base', 'acceptance', 'sdk', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('revision', 'run', 'producer-source'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    path = ROOT / 'diagnostics/zygisk-next/package_sdk_inputs.py'
    spec = importlib.util.spec_from_file_location('frozen_next_sdk_packager', path)
    producer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(producer)
    producer.package(args.base, args.acceptance, args.sdk, args.output,
                     args.revision, args.run, args.producer_source)
    print(json.dumps(finalize_package(args.output, args.revision), indent=2))


if __name__ == '__main__':
    main()
