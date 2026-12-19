"""Restore inherited r48 assets for the unchanged final native delivery checks."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import zipfile

ROOT = Path(__file__).resolve().parents[2]
PUBLICATION = dict(bytes=806, sha256='9944142cedfb545095df227b8155bcba884194d22963700ea3a67961ea16f011')
SOURCE = '8d70cf78bca59e8fab59be2ddac3b073441de469'


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def checked(raw, expected):
    assert identity(raw) == {key: expected[key] for key in ('bytes', 'sha256')}, 'INHERITED_NATIVE_IDENTITY'


def restore(archive, lock, publication_path, root=ROOT):
    root = Path(root).resolve()
    destination = root / '.build/ultra-native-cloud'
    assert not destination.exists() and not destination.is_symlink(), 'INHERITED_NATIVE_FRESH_OUTPUT'
    assert destination.resolve().is_relative_to(root)
    assert all(not parent.is_symlink() for parent in destination.parents if parent != root)
    raw_publication = Path(publication_path).read_bytes()
    checked(raw_publication, PUBLICATION)
    publication = json.loads(raw_publication)
    assert publication['passed'] is True and publication['commit'] == SOURCE
    assert publication['moduleSourceRun'] == '50486045186'
    checked(Path(archive).read_bytes(), lock)
    entries = {}
    with zipfile.ZipFile(archive) as packed:
        names = packed.namelist()
        assert len(names) == len(set(names)) and packed.testzip() is None, 'INHERITED_NATIVE_ZIP'
        for name in names:
            item = packed.getinfo(name)
            path = PurePosixPath(name)
            assert item.orig_filename == name and not item.is_dir()
            assert name and path.as_posix() == name and not path.is_absolute() and '..' not in path.parts
            assert ':' not in name and '\\' not in name and '\x00' not in name
            assert item.external_attr >> 16 & 0o170000 != 0o120000, 'INHERITED_NATIVE_LINK'
            for prefix, target in (('assets/ultra-manager-claim/', 'assets/ultra-manager-claim/'),
                                   ('assets/ultra-init-bridge/', 'catalog/')):
                if name.startswith(prefix):
                    relative = target + name[len(prefix):]
                    assert relative not in entries and name[len(prefix):]
                    entries[relative] = packed.read(item)
        checked(entries['assets/ultra-manager-claim/manifest.json'], publication['manifest'])
        checked(entries['catalog/catalog-kmi.json'], publication['catalog'])
    destination.mkdir(parents=True)
    rows = []
    for name, raw in sorted(entries.items()):
        target = destination / name
        assert target.resolve().is_relative_to(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open('xb') as stream:
            stream.write(raw)
        assert target.read_bytes() == raw
        rows.append(dict(path=name, **identity(raw)))
    with (destination / 'NATIVE-PUBLICATION.json').open('xb') as stream:
        stream.write(raw_publication)
    receipt = dict(status='RESTORED_INHERITED_BYTES', archive=lock,
        originalPublication=PUBLICATION, nativeSourceCommit=SOURCE,
        moduleSourceRun=publication['moduleSourceRun'], assets=rows,
        nativeRecompiled=False, deliverableAccepted=False, deviceAccepted=False,
        nextStep='Unchanged verify_native_delivery.py, test_su_cleanup.py and final acceptance')
    with (destination / 'INHERITED-ASSET-RESTORE.json').open('x', encoding='utf-8') as stream:
        json.dump(receipt, stream, indent=2)
        stream.write('\n')
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('archive', 'lock', 'publication'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(restore(args.archive, json.loads(args.lock.read_bytes()), args.publication), indent=2))
