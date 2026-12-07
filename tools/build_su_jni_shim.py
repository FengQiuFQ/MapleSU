#!/usr/bin/env python3
"""Build the L3 NativeSu JNI shim from source with the pinned Android NDK clang.

This is the single compile implementation behind both entry points:

* ``tools/build_su_client.sh [output.so]`` keeps the historical command line for
  humans and release notes, and delegates here.
* ``manager/build.gradle.kts`` task ``buildVerifiedSuShimJni`` invokes this file
  with an explicit ``--ndk``/``--output`` so every ``assembleDebug`` /
  ``assembleRelease`` packages a shim compiled from the current
  ``manager/src/main/cpp/maplesu_su.c``; the stale file that a pinned release
  archive may carry under ``normal/arm64-v8a/libmaplesu_l3_su.so`` is never a
  packaging input (Gradle excludes it and ``tools/restore_release_inputs.py``
  drops it while restoring).

The output name is ``libmaplesu_l3_su.so`` on purpose. ``manager/build.gradle.kts``
publishes the runtime's ``maplesu-su`` *executable* as
``lib/arm64-v8a/libmaplesu_su.so``, so a second entry with that exact name would
either fail the jniLibs merge or shadow the executable. ``System.loadLibrary``
can only ever load a shared object, so the shim carries its own name;
``NativeSu.LIBRARY`` must match it.

Toolchain: the jailbreak providers (and this shim, since the 2026-12 rebuild) are
pinned to NDK r28c because ``-Wl,-z,max-page-size=16384`` and the checked-in
source-built reference ``manager/src/main/jniLibs/arm64-v8a/libmaplesu_l3_su.so``
were produced with it. 16 KB page alignment is stated, not inherited, so a
toolchain or flag edit cannot silently drop it; ``tools/check_su_jni_shim.py``
reads the LOAD alignment back from both the generated and the packaged shim.

Usage:
  python tools/build_su_jni_shim.py [output.so]
  python tools/build_su_jni_shim.py --source SRC --ndk NDK --output OUT --provenance REPORT
  python tools/build_su_jni_shim.py --dry-run

Environment (kept for tools/build_su_client.sh compatibility):
  MAPLESU_NDK       NDK root (default: MAPLESU_PROVIDER_NDK, else $ANDROID_HOME/ndk/28.2.13676358)
  MAPLESU_SU_API    Android API level for the target triple (default 21)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = ROOT / "manager/src/main/cpp/maplesu_su.c"
DEFAULT_OUTPUT = ROOT / "manager/src/main/jniLibs/arm64-v8a/libmaplesu_l3_su.so"
PROVIDER_NDK_VERSION = "28.2.13676358"
DEFAULT_API = 21
TARGET = "aarch64-linux-android"
MAX_PAGE_SIZE = 16384
HOST_TAGS = {"win32": "windows-x86_64", "darwin": "darwin-x86_64", "linux": "linux-x86_64"}


def host_tag() -> str:
    tag = HOST_TAGS.get(sys.platform)
    if tag is None:
        raise SystemExit(f"build_su_jni_shim: unsupported host {sys.platform!r}")
    return tag


def sdk_home() -> Path | None:
    value = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    return Path(value) if value else None


def resolve_ndk(explicit: str | None, require_tools: bool) -> Path:
    """Same precedence as the historical shell script: --ndk, MAPLESU_NDK,
    MAPLESU_PROVIDER_NDK, then <SDK>/ndk/28.2.13676358. No silent fallback: an
    explicitly named NDK that lacks the host clang is a hard error."""
    value = explicit or os.environ.get("MAPLESU_NDK") or os.environ.get("MAPLESU_PROVIDER_NDK")
    if value:
        ndk = Path(value)
        if require_tools and not clang_path(ndk).is_file():
            raise SystemExit(f"build_su_jni_shim: no clang at {clang_path(ndk)}; set MAPLESU_NDK")
        return ndk
    sdk = sdk_home()
    if sdk is None:
        raise SystemExit("build_su_jni_shim: set MAPLESU_NDK, MAPLESU_PROVIDER_NDK or ANDROID_HOME")
    ndk = sdk / "ndk" / PROVIDER_NDK_VERSION
    if require_tools and not clang_path(ndk).is_file():
        raise SystemExit(
            f"build_su_jni_shim: NDK r28c missing at {ndk}; install ndk;{PROVIDER_NDK_VERSION} "
            "or set MAPLESU_NDK/MAPLESU_PROVIDER_NDK")
    return ndk


def clang_path(ndk: Path) -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    return ndk / "toolchains/llvm/prebuilt" / host_tag() / "bin" / ("clang" + suffix)


def sysroot_path(ndk: Path) -> Path:
    return ndk / "toolchains/llvm/prebuilt" / host_tag() / "sysroot"


def compile_command(source: Path, output: Path, ndk: Path, api: int) -> list[str]:
    """The whole build: one JNI translation unit, no C++ runtime, no Android
    logging dependency, so nothing else has to be linked. Flags are asserted by
    tools/tests/test_build_su_jni_shim.py and read back from the ELF by
    tools/check_su_jni_shim.py."""
    return [
        str(clang_path(ndk)),
        f"--target={TARGET}{api}",
        f"--sysroot={sysroot_path(ndk)}",
        "-shared",
        "-fPIC",
        "-O2",
        # Stated, not inherited: NDK r28 defaults to 16 KB for arm64, but a
        # package built for a 16 KB-page device must not depend on that default
        # surviving a toolchain or flag edit. tools/check_su_jni_shim.py reads
        # the LOAD alignment back from the built and packaged shim.
        "-Wl,-z,max-page-size=16384",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-o", str(output),
        str(source),
    ]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def summary(output: Path, source: Path, ndk: Path, api: int) -> dict:
    command = compile_command(source, output, ndk, api)
    return {
        "schema": "maplesu-su-jni-shim-build/1",
        "source": dict(path=source.resolve().as_posix(), size=source.stat().st_size,
                       sha256=sha256_file(source)),
        "ndk": dict(path=ndk.resolve().as_posix(), version=ndk.name,
                    clang=clang_path(ndk).resolve().as_posix()),
        "target": f"{TARGET}{api}",
        "maxPageSize": MAX_PAGE_SIZE,
        "command": command,
        "output": dict(path=output.resolve().as_posix(), size=output.stat().st_size,
                       sha256=sha256_file(output)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("output", nargs="?", type=Path, help="output .so (default: source-built reference in jniLibs)")
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--output", dest="output_option", type=Path)
    parser.add_argument("--ndk", help="NDK root (default: MAPLESU_NDK/MAPLESU_PROVIDER_NDK/<SDK>/ndk/28.2.13676358)")
    parser.add_argument("--api", type=int, default=int(os.environ.get("MAPLESU_SU_API", DEFAULT_API)))
    parser.add_argument("--provenance", type=Path, help="write the build provenance JSON here")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the clang command and provenance shape without compiling")
    args = parser.parse_args(argv)
    if args.output is not None and args.output_option is not None:
        parser.error("pass the output either positionally or with --output, not both")
    output = (args.output_option or args.output or DEFAULT_OUTPUT).resolve()
    source = args.source.resolve()
    if not source.is_file():
        raise SystemExit(f"build_su_jni_shim: no source at {source}")
    ndk = resolve_ndk(args.ndk, require_tools=not args.dry_run)

    if args.dry_run:
        command = compile_command(source, output, ndk, args.api)
        print(shlex.join(command))
        if args.provenance is not None:
            provenance = {
                "schema": "maplesu-su-jni-shim-build/1",
                "source": dict(path=source.as_posix()),
                "ndk": dict(path=Path(ndk).resolve().as_posix(), version=Path(ndk).name),
                "target": f"{TARGET}{args.api}",
                "maxPageSize": MAX_PAGE_SIZE,
                "command": command,
                "output": dict(path=output.as_posix()),
            }
            args.provenance.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
        return 0

    output.parent.mkdir(parents=True, exist_ok=True)
    command = compile_command(source, output, ndk, args.api)
    subprocess.run(command, check=True)
    if not output.is_file():
        raise SystemExit(f"build_su_jni_shim: clang reported success but {output} is missing")
    provenance = summary(output, source, ndk, args.api)
    if args.provenance is not None:
        args.provenance.parent.mkdir(parents=True, exist_ok=True)
        args.provenance.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    print(f"build_su_client: built {output} size={provenance['output']['size']} "
          f"sha256={provenance['output']['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
