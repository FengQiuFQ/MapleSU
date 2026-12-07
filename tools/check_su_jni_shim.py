#!/usr/bin/env python3
"""Fail closed when the packaged L3 NativeSu JNI shim is not the source-built shim.

The 2026-12 incident: ``assembleDebug`` packaged
``normal/arm64-v8a/libmaplesu_l3_su.so`` from the pinned Manager input archive
instead of a shim built from ``manager/src/main/cpp/maplesu_su.c``. The archived
file was a stale build without the ``NativeSuControl.apply`` JNI export, so the
device failed at runtime with
``HOOK_SU_COMPAT_NATIVE_FAILED:UnsatisfiedLinkError`` even though the source was
correct. Packaging a file is not provenance: the bytes inside the APK must be
provably the bytes the current source compiles to.

This checker is the structural half of the fix (the other half is the Gradle
task ``buildVerifiedSuShimJni`` / ``verify<Variant>PackagedSuShim`` wiring). It
parses the ELF itself - no readelf/objcopy dependency - and:

1. requires a 64-bit AArch64 shared object whose PT_LOAD segments are 16 KB
   aligned (``max-page-size`` is stated by the builder; this reads it back);
2. requires every ``JNIEXPORT ... JNICALL Java_*`` symbol the C source declares
   to be a defined global function in ``.dynsym`` (plus the two mandatory
   entries ``NativeSu_run`` and ``NativeSuControl_apply``);
3. for the packaged artifact, requires the same exported JNI symbol set and the
   same ``.text`` digest as the source-built reference. AGP's ``llvm-strip``
   only removes ``.symtab``/debug sections, so ``.text``/``.dynsym``/``.dynstr``
   are byte-identical after packaging; a stale or foreign shim cannot match.

Exit codes: 0 = the shim is the source-built one; 1 = verification failed (the
build must fail); 2 = the check could not be performed (missing input, unreadable
APK, ... - also a build failure, never a pass).

Usage:
  python tools/check_su_jni_shim.py --shim BUILD/generated/suShimJni/arm64-v8a/libmaplesu_l3_su.so \
      --expected-from-source manager/src/main/cpp/maplesu_su.c --report build/reports/su-shim/generated.json
  python tools/check_su_jni_shim.py --apk manager-debug.apk \
      --entry lib/arm64-v8a/libmaplesu_l3_su.so \
      --reference BUILD/generated/suShimJni/arm64-v8a/libmaplesu_l3_su.so \
      --expected-from-source manager/src/main/cpp/maplesu_su.c --report build/reports/su-shim/packaged.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = ROOT / "manager/src/main/cpp/maplesu_su.c"
APK_ENTRY = "lib/arm64-v8a/libmaplesu_l3_su.so"
EM_AARCH64 = 183
PT_LOAD = 1
STB_GLOBAL = 1
STT_FUNC = 2
SHN_UNDEF = 0
MIN_PAGE_SIZE = 0x4000  # 16 KB: Android 15+ devices may run a 16 KB-page kernel.
MANDATORY_EXPORTS = (
    "Java_dev_maplesu_manager_runtime_NativeSu_run",
    "Java_dev_maplesu_manager_runtime_NativeSuControl_apply",
)
JNI_EXPORT_DECLARATION = re.compile(r"JNIEXPORT\s+[^;\n]*?\bJNICALL\s+(Java_[A-Za-z0-9_]+)")


class ShimError(ValueError):
    """A structural problem with the shim bytes."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_exports(source: Path) -> list[str]:
    """The JNI exports the current C source declares, in declaration order."""
    if not source.is_file():
        raise ShimError(f"missing JNI source {source}")
    text = source.read_text(encoding="utf-8")
    # Strip comments first so a commented-out or prose mention cannot manufacture
    # an expectation; the deployed source has no commented exports, and a
    # rewritten comment must not weaken the gate.
    body = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    body = re.sub(r"//[^\n]*", "", body)
    return [name for name in JNI_EXPORT_DECLARATION.findall(text) if name in body]


class Elf:
    """The minimal ELF64 little-endian reader the gate needs (no external tools)."""

    def __init__(self, data: bytes, label: str):
        self.data = data
        self.label = label
        if len(data) < 64:
            raise ShimError(f"{label}: too short for an ELF header ({len(data)} bytes)")
        if data[:4] != b"\x7fELF":
            raise ShimError(f"{label}: not an ELF file")
        elf_class, elf_data = data[4], data[5]
        if elf_class != 2:
            raise ShimError(f"{label}: ELF class {elf_class}, expected 64-bit")
        if elf_data != 1:
            raise ShimError(f"{label}: ELF data encoding {elf_data}, expected little-endian")
        self.machine, = struct.unpack_from("<H", data, 18)
        if self.machine != EM_AARCH64:
            raise ShimError(f"{label}: e_machine {self.machine}, expected EM_AARCH64 ({EM_AARCH64})")
        self.entry, = struct.unpack_from("<Q", data, 24)
        phoff, = struct.unpack_from("<Q", data, 32)
        shoff, = struct.unpack_from("<Q", data, 40)
        phentsize, phnum = struct.unpack_from("<HH", data, 54)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
        if phentsize < 56:
            raise ShimError(f"{label}: unusable program-header entry size {phentsize}")
        self.loads = []
        for index in range(phnum):
            base = phoff + index * phentsize
            if base + 56 > len(data):
                raise ShimError(f"{label}: program header {index} is truncated")
            kind, _flags, offset, vaddr, _paddr, filesz, _memsz, align = \
                struct.unpack_from("<IIQQQQQQ", data, base)
            if kind == PT_LOAD:
                self.loads.append(dict(offset=offset, vaddr=vaddr, filesz=filesz, align=align))
        if not self.loads:
            raise ShimError(f"{label}: no PT_LOAD segments")
        if shentsize < 64 or shnum == 0:
            raise ShimError(f"{label}: no section headers (a stripped shim must keep .dynsym)")
        sections = []
        for index in range(shnum):
            base = shoff + index * shentsize
            if base + 64 > len(data):
                raise ShimError(f"{label}: section header {index} is truncated")
            fields = struct.unpack_from("<IIQQQQIIQQ", data, base)
            sections.append(dict(name_offset=fields[0], kind=fields[1], offset=fields[4],
                                 size=fields[5], link=fields[6], info=fields[7],
                                 addralign=fields[8], entsize=fields[9]))
        if shstrndx >= len(sections):
            raise ShimError(f"{label}: section-name string table index out of range")
        strtab = self.slice(sections[shstrndx]["offset"], sections[shstrndx]["size"], "shstrtab")
        for section in sections:
            name = self.string(strtab, section["name_offset"])
            section["name"] = name
        self.sections = {section["name"]: section for section in sections}
        for required in (".dynsym", ".dynstr", ".text"):
            if required not in self.sections:
                raise ShimError(f"{label}: missing {required} section")
        self.text = self.slice(self.sections[".text"]["offset"], self.sections[".text"]["size"], ".text")
        self.dynsym = self.slice(self.sections[".dynsym"]["offset"], self.sections[".dynsym"]["size"], ".dynsym")
        self.dynstr = self.slice(self.sections[".dynstr"]["offset"], self.sections[".dynstr"]["size"], ".dynstr")

    def slice(self, offset: int, size: int, what: str) -> bytes:
        if offset + size > len(self.data):
            raise ShimError(f"{self.label}: {what} extends past the file")
        return self.data[offset:offset + size]

    @staticmethod
    def string(table: bytes, offset: int) -> str:
        if offset >= len(table):
            return ""
        return table[offset:].split(b"\0", 1)[0].decode("utf-8", errors="replace")

    def exports(self) -> dict[str, int]:
        """Defined global function symbols by name. ``st_value`` is recorded so a
        same-named undefined/imported entry cannot satisfy the gate."""
        entry_size = self.sections[".dynsym"]["entsize"] or 24
        if entry_size < 24:
            raise ShimError(f"{self.label}: unusable .dynsym entry size {entry_size}")
        exports = {}
        for offset in range(0, len(self.dynsym) - entry_size + 1, entry_size):
            name_offset, info, _other, shndx, value, _size = \
                struct.unpack_from("<IBBHQQ", self.dynsym, offset)
            if info >> 4 != STB_GLOBAL or info & 0xF != STT_FUNC:
                continue
            if shndx == SHN_UNDEF or value == 0:
                continue
            name = self.string(self.dynstr, name_offset)
            if name.startswith("Java_"):
                exports[name] = value
        return exports

    def page_align_ok(self) -> tuple[bool, str]:
        for index, load in enumerate(self.loads):
            if load["align"] < MIN_PAGE_SIZE:
                return False, f"PT_LOAD[{index}] align 0x{load['align']:x} is below 16 KB"
            if load["align"] % MIN_PAGE_SIZE != 0:
                return False, f"PT_LOAD[{index}] align 0x{load['align']:x} is not a 16 KB multiple"
            if load["vaddr"] % MIN_PAGE_SIZE != load["offset"] % MIN_PAGE_SIZE:
                return False, (f"PT_LOAD[{index}] offset 0x{load['offset']:x} and vaddr "
                               f"0x{load['vaddr']:x} are not congruent modulo 16 KB")
        return True, f"{len(self.loads)} PT_LOAD segments at 16 KB alignment"

    def describe(self) -> dict:
        return dict(size=len(self.data), sha256=sha256(self.data), machine=self.machine,
                    textSha256=sha256(self.text), dynsymSha256=sha256(self.dynsym),
                    loads=self.loads, exports=sorted(self.exports()))


def read_shim(path: Path) -> bytes:
    if not path.is_file():
        raise ShimError(f"missing shim {path}")
    return path.read_bytes()


def read_apk_entry(apk: Path, entry: str) -> bytes:
    if not apk.is_file():
        raise ShimError(f"missing APK {apk}")
    try:
        with zipfile.ZipFile(apk) as archive:
            names = archive.namelist()
            if entry not in names:
                raise ShimError(f"{apk}: no {entry} entry (the build packaged no L3 SU shim)")
            return archive.read(entry)
    except zipfile.BadZipFile as error:
        raise ShimError(f"{apk}: not a readable APK: {error}") from error


def verify_shim(data: bytes, label: str, expected: list[str], reference: bytes | None,
                reference_label: str, checks: list[dict]) -> dict:
    """Run every structural and provenance check; raise ShimError on the first
    failure after recording it. Returns the ELF description used for the report."""
    elf = Elf(data, label)
    exports = elf.exports()
    aligned, alignment_detail = elf.page_align_ok()
    checks.append(dict(name="elf64-aarch64", passed=True, detail=f"{label}: ELF64 EM_AARCH64"))
    if not aligned:
        raise ShimError(f"{label}: {alignment_detail}")
    checks.append(dict(name="page-alignment-16k", passed=True, detail=alignment_detail))
    missing = [name for name in expected if name not in exports]
    if missing:
        raise ShimError(f"{label}: missing JNI exports: {', '.join(missing)}")
    absent_mandatory = [name for name in MANDATORY_EXPORTS if name not in exports]
    if absent_mandatory:
        raise ShimError(f"{label}: missing mandatory JNI exports: {', '.join(absent_mandatory)}")
    checks.append(dict(name="jni-exports", passed=True,
                       detail=f"{len(exports)} exported Java_* symbols: {', '.join(sorted(exports))}"))
    if reference is not None:
        reference_elf = Elf(reference, reference_label)
        reference_exports = reference_elf.exports()
        if set(reference_exports) != set(exports):
            added = sorted(set(exports) - set(reference_exports))
            removed = sorted(set(reference_exports) - set(exports))
            raise ShimError(f"{label}: exported JNI set differs from {reference_label}: "
                            f"added={added} missing={removed}")
        checks.append(dict(name="jni-exports-match-source-build", passed=True,
                           detail=f"{len(exports)} exports identical to the source-built reference"))
        if sha256(elf.text) != sha256(reference_elf.text):
            raise ShimError(f"{label}: .text sha256 {sha256(elf.text)} differs from the source-built "
                            f"reference {reference_label} ({sha256(reference_elf.text)}): the packaged "
                            "shim was not produced from the current maplesu_su.c")
        checks.append(dict(name="text-matches-source-build", passed=True,
                           detail=f".text sha256 {sha256(elf.text)} (strip-invariant)"))
        reference_aligned, reference_detail = reference_elf.page_align_ok()
        if not reference_aligned:
            raise ShimError(f"{reference_label}: {reference_detail}")
    return elf.describe()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--shim", type=Path, help="a .so file to verify")
    source.add_argument("--apk", type=Path, help="an APK whose packaged shim is verified")
    parser.add_argument("--entry", default=APK_ENTRY,
                        help=f"APK entry for the shim (default: {APK_ENTRY})")
    parser.add_argument("--reference", type=Path,
                        help="source-built reference .so the packaged shim must match")
    parser.add_argument("--expected-from-source", type=Path, default=DEFAULT_SOURCE,
                        help="C source whose JNIEXPORT declarations define the required exports")
    parser.add_argument("--report", type=Path, help="write the verification report JSON here")
    args = parser.parse_args(argv)

    report: dict = dict(schema="maplesu-su-jni-shim-gate/1", passed=False, checks=[])
    checks = report["checks"]
    try:
        expected = source_exports(args.expected_from_source)
        if not expected:
            raise ShimError(f"{args.expected_from_source}: no JNIEXPORT declarations found")
        report["expectedExports"] = expected
        report["expectedSource"] = dict(path=args.expected_from_source.resolve().as_posix(),
                                        sha256=sha256(args.expected_from_source.read_bytes()))
        reference_bytes = None
        reference_label = ""
        if args.reference is not None:
            reference_bytes = read_shim(args.reference)
            reference_label = args.reference.as_posix()
            report["reference"] = dict(path=args.reference.resolve().as_posix(),
                                       sha256=sha256(reference_bytes), size=len(reference_bytes))
        if args.apk is not None:
            data = read_apk_entry(args.apk, args.entry)
            report["input"] = dict(kind="apk", path=args.apk.resolve().as_posix(),
                                   entry=args.entry, sha256=sha256(data), size=len(data))
            label = f"{args.apk.as_posix()}!{args.entry}"
        else:
            data = read_shim(args.shim)
            report["input"] = dict(kind="shim", path=args.shim.resolve().as_posix(),
                                   sha256=sha256(data), size=len(data))
            label = args.shim.as_posix()
        report["elf"] = verify_shim(data, label, expected, reference_bytes,
                                    reference_label, checks)
        report["passed"] = True
        print(f"SU_SHIM_GATE_OK: {label} sha256={sha256(data)} "
              f"text={report['elf']['textSha256']} exports={len(report['elf']['exports'])}")
        exit_code = 0
    except ShimError as error:
        checks.append(dict(name="verification", passed=False, detail=str(error)))
        report["failure"] = str(error)
        print(f"SU_SHIM_GATE_FAILED: {error}", file=sys.stderr)
        exit_code = 1
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
