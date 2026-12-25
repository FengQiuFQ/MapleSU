#!/usr/bin/env python3
"""Build the static ARM64 early-boot PID 1 handoff shim (`maplesu-ultra-init`)."""
import argparse
from pathlib import Path
import shutil
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ndk", type=Path, required=True)
    parser.add_argument("--cmake", type=Path)
    parser.add_argument("--ninja", type=Path)
    parser.add_argument("--build-dir", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    cmake_bin = str(args.cmake.resolve()) if args.cmake else (shutil.which("cmake") or "cmake")
    ninja_bin = str(args.ninja.resolve()) if args.ninja else (shutil.which("ninja") or "ninja")
    out_file = args.output.resolve() if args.output else (
        (args.out.resolve() / "maplesu-ultra-init") if args.out else None
    )
    if args.build_dir:
        build = args.build_dir.resolve()
    elif args.out:
        build = (args.out.resolve() / "cmake-build")
    else:
        raise SystemExit("Specify --build-dir or --out")

    source = Path(__file__).resolve().parent
    toolchain = args.ndk.resolve() / "build/cmake/android.toolchain.cmake"

    subprocess.run([
        cmake_bin,
        "-S", str(source),
        "-B", str(build),
        "-G", "Ninja",
        "-DCMAKE_MAKE_PROGRAM=" + ninja_bin,
        "-DCMAKE_TOOLCHAIN_FILE=" + str(toolchain),
        "-DANDROID_ABI=arm64-v8a",
        "-DANDROID_PLATFORM=android-31",
        "-DANDROID_STL=c++_static",
        "-DCMAKE_BUILD_TYPE=Release",
    ], check=True)
    subprocess.run([
        cmake_bin,
        "--build", str(build),
        "--target", "maplesu-ultra-init",
    ], check=True)

    artifact = build / "maplesu-ultra-init"
    if out_file and artifact != out_file:
        out_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(artifact, out_file)


if __name__ == "__main__":
    main()
