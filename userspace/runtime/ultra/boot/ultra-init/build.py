#!/usr/bin/env python3
"""Build the static ARM64 early-boot PID 1 handoff shim (`maplesu-ultra-init`)."""
import argparse
from pathlib import Path
import shutil
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ndk", type=Path, required=True)
    parser.add_argument("--cmake", type=Path, required=True)
    parser.add_argument("--ninja", type=Path, required=True)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    source = Path(__file__).resolve().parent
    build = args.build_dir.resolve()
    toolchain = args.ndk.resolve() / "build/cmake/android.toolchain.cmake"

    subprocess.run([
        str(args.cmake.resolve()),
        "-S", str(source),
        "-B", str(build),
        "-G", "Ninja",
        "-DCMAKE_MAKE_PROGRAM=" + str(args.ninja.resolve()),
        "-DCMAKE_TOOLCHAIN_FILE=" + str(toolchain),
        "-DANDROID_ABI=arm64-v8a",
        "-DANDROID_PLATFORM=android-31",
        "-DANDROID_STL=c++_static",
        "-DCMAKE_BUILD_TYPE=Release",
    ], check=True)
    subprocess.run([
        str(args.cmake.resolve()),
        "--build", str(build),
        "--target", "maplesu-ultra-init",
    ], check=True)

    artifact = build / "maplesu-ultra-init"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(artifact, args.output)


if __name__ == "__main__":
    main()
