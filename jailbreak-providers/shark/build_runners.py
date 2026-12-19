#!/usr/bin/env python3
"""Shark-en runner inventory and integrity checks.

Current scope: verify the vendored 2.6.4 snapshot against
upstream-2.6.4/manifest-2.6.4.json. Compilation of the Rust runners is added
incrementally; --check works without any toolchain.

Usage:
    python build_runners.py --check
"""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
UPSTREAM = ROOT / "upstream-2.6.4"
MANIFEST = UPSTREAM / "manifest-2.6.4.json"
INVENTORY = ROOT / "native-inventory.json"

# Documented deltas of the derived trees against the vendored snapshot. Anything
# else that differs is an undocumented edit and fails the check.
DERIVED = {
    "rust-kplant": {
        "upstream": UPSTREAM / "exploit/rust-kplant",
        "derived": ROOT / "derived/rust-kplant",
        "added": {"src/jellysu.rs", "README.md", "PATCHES.md"},
        "modified": {"src/main.rs", "build.rs"},
    },
    "rust-k61821": {
        "upstream": UPSTREAM / "exploit/rust-k61821",
        "derived": ROOT / "derived/rust-k61821",
        "added": {"src/jellysu.rs", "PATCHES.md"},
        "modified": {"src/main.rs", "build.rs"},
    },
    "rust-kplant-legacy": {
        "upstream": UPSTREAM / "exploit/rust-kplant-legacy",
        "derived": ROOT / "derived/rust-kplant-legacy",
        "added": {"src/jellysu.rs", "PATCHES.md"},
        "modified": {"src/main.rs", "build.rs"},
    },
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check() -> list[str]:
    problems: list[str] = []
    if not MANIFEST.is_file():
        return [f"missing manifest: {MANIFEST}"]
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    upstream = manifest.get("upstream", {})
    if upstream.get("license") != "GPL-3.0":
        problems.append("manifest license is not GPL-3.0")
    if not (UPSTREAM / "LICENSE").is_file():
        problems.append("missing LICENSE")
    seen: set[str] = set()
    for entry in manifest.get("files", []):
        rel = entry["path"]
        seen.add(rel)
        path = (UPSTREAM / rel).resolve()
        if not path.is_relative_to(UPSTREAM.resolve()):
            problems.append(f"manifest path escapes the snapshot: {rel}")
            continue
        if not path.is_file():
            problems.append(f"missing: {rel}")
            continue
        size = path.stat().st_size
        if size != entry["bytes"]:
            problems.append(f"size mismatch: {rel} ({size} != {entry['bytes']})")
            continue
        actual = sha256(path)
        if actual != entry["sha256"]:
            problems.append(f"sha256 mismatch: {rel} ({actual})")
    on_disk = {
        path.relative_to(UPSTREAM).as_posix()
        for path in UPSTREAM.rglob("*")
        if path.is_file() and path.name not in {"manifest-2.6.4.json", "PROVENANCE.md"}
    }
    for rel in sorted(on_disk - seen):
        problems.append(f"unlisted file: {rel}")
    return problems


def check_inventory(apk: Path) -> list[str]:
    """Compare the pinned-ELF inventory with the native libs inside the APK."""
    problems: list[str] = []
    if not apk.is_file():
        return [f"missing APK: {apk}"]
    if not INVENTORY.is_file():
        return [f"missing inventory: {INVENTORY}"]
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8-sig"))
    abi = inventory["abi"]
    with zipfile.ZipFile(apk) as archive:
        prefix = f"lib/{abi}/"
        actual = {
            entry.rsplit("/", 1)[1]: hashlib.sha256(archive.read(entry)).hexdigest()
            for entry in archive.namelist()
            if entry.startswith(prefix) and entry.endswith(".so")
        }
    listed = {entry["name"]: entry for entry in inventory["entries"]}
    for name, digest in sorted(actual.items()):
        entry = listed.get(name)
        if entry is None:
            problems.append(f"unclassified native lib: {name}")
            continue
        if entry["kind"] == "unclassified":
            problems.append(f"unclassified kind: {name}")
        if entry["sha256"] != digest:
            problems.append(f"sha256 mismatch: {name}")
    for name in sorted(listed.keys() - actual.keys()):
        problems.append(f"inventory lists a lib missing from the APK: {name}")
    excluded = [entry["name"] for entry in inventory["entries"] if entry["kind"] == "excluded"]
    if not excluded:
        problems.append("inventory must mark the foreign manager payload as excluded")
    return problems


def files(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): sha256(path)
        for path in root.rglob("*")
        if path.is_file()
    }


def check_derived() -> list[str]:
    """Only the documented files may differ from the upstream snapshot."""
    problems: list[str] = []
    for name, spec in DERIVED.items():
        upstream = files(spec["upstream"])
        # target/ is local build output, never part of the derived tree.
        derived = {
            rel: digest
            for rel, digest in files(spec["derived"]).items()
            if not rel.startswith("target/")
        }
        for rel, digest in upstream.items():
            if rel not in derived:
                problems.append(f"{name}: removed upstream file: {rel}")
            elif rel in spec["modified"]:
                if derived[rel] == digest:
                    problems.append(f"{name}: documented modification is identical: {rel}")
            elif derived[rel] != digest:
                problems.append(f"{name}: undocumented modification: {rel}")
        for rel in sorted(derived.keys() - upstream.keys()):
            if rel not in spec["added"]:
                problems.append(f"{name}: undocumented added file: {rel}")
    return problems


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: python build_runners.py [--check] [--derived] [--apk <Shark-en APK>]", file=sys.stderr)
        return 2
    status = 0
    if "--check" in argv:
        problems = check()
        if problems:
            for problem in problems:
                print(f"FAIL {problem}")
            status = 1
        else:
            manifest = json.loads(MANIFEST.read_text(encoding="utf-8-sig"))
            print(f"OK {len(manifest.get('files', []))} files, "
                  f"commit {manifest['upstream']['commit'][:12]}")
    if "--derived" in argv:
        problems = check_derived()
        if problems:
            for problem in problems:
                print(f"FAIL {problem}")
            status = 1
        else:
            print(f"OK {len(DERIVED)} derived trees match their documented deltas")
    if "--apk" in argv:
        index = argv.index("--apk")
        if index + 1 >= len(argv):
            print("FAIL --apk needs a path", file=sys.stderr)
            return 2
        apk = Path(argv[index + 1])
        problems = check_inventory(apk)
        if problems:
            for problem in problems:
                print(f"FAIL {problem}")
            status = 1
        else:
            inventory = json.loads(INVENTORY.read_text(encoding="utf-8-sig"))
            print(f"OK {len(inventory['entries'])} native libs for {inventory['apk']['name']}")
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
