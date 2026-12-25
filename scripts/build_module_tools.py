#!/usr/bin/env python3
"""Build the MapleSU module tool multicall host (maplesu-tools) for Android arm64-v8a."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

from native_toolchain import ndk_bin, ndk_home, tool

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "userspace" / "module-tools"
HOST = "maplesu-tools"


def run(args, env=None, cwd=PROJECT):
    subprocess.run([str(x) for x in args], cwd=cwd, env=env, check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ndk")
    parser.add_argument("--toolchain-home", default=os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")))
    parser.add_argument("--cargo-home", default=os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
    parser.add_argument("--host-toolchain")
    parser.add_argument("--mingw")
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()

    native_bin = ndk_bin(ndk_home(args.ndk))
    suffix = ".exe" if os.name == "nt" else ""
    clang = tool(native_bin, "aarch64-linux-android31-clang" + (".cmd" if os.name == "nt" else ""))
    llvm_ar = tool(native_bin, "llvm-ar" + suffix)
    llvm_strip = tool(native_bin, "llvm-strip" + suffix)

    env = dict(os.environ)
    cargo_bin = str(Path(args.cargo_home) / "bin")
    paths = [cargo_bin, str(native_bin)]
    env["RUSTUP_HOME"] = str(args.toolchain_home)
    env["CARGO_HOME"] = str(args.cargo_home)
    host_tc = args.host_toolchain or env.get("MAPLESU_RUST_TOOLCHAIN", "")
    if not host_tc and os.name == "nt" and not shutil.which("link.exe"):
        rustc = shutil.which("rustc", path=os.pathsep.join([cargo_bin, env.get("PATH", "")]))
        tc_root = Path(args.toolchain_home) / "toolchains"
        if rustc and tc_root.is_dir():
            for cand_dir in sorted(tc_root.iterdir(), reverse=True):
                if cand_dir.name.endswith("windows-gnu") and (cand_dir / "lib/rustlib/aarch64-linux-android").is_dir():
                    if subprocess.run([rustc, "+" + cand_dir.name, "-vV"], capture_output=True).returncode == 0:
                        host_tc = cand_dir.name
                        break
    if host_tc and host_tc.endswith("windows-gnu"):
        gnu_bin = Path(args.toolchain_home) / "toolchains" / host_tc / "lib/rustlib/x86_64-pc-windows-gnu/bin"
        if gnu_bin.is_dir():
            paths.append(str(gnu_bin))
            env["CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER"] = "rust-lld"
            env["CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS"] = "-Clinker-flavor=ld"
    if args.mingw and Path(args.mingw).is_dir():
        paths.append(args.mingw)
    env["PATH"] = os.pathsep.join(paths + [env.get("PATH", "")])
    env["CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"] = str(clang)
    env["CARGO_TARGET_AARCH64_LINUX_ANDROID_AR"] = str(llvm_ar)
    target_flags = env.get("CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS", "")
    env["CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS"] = (
        target_flags + " -C link-arg=-Wl,-z,max-page-size=16384,-z,common-page-size=16384"
    ).strip()

    cargo = shutil.which("cargo", path=env["PATH"])
    if not cargo:
        raise SystemExit("Install Rust and the aarch64-linux-android target before building")
    target_dir = args.output_dir.parent / "target"
    command = [cargo] + (["+" + host_tc] if host_tc else [])
    run(command + ["build", "--release", "--locked", "--target", "aarch64-linux-android", "--target-dir", target_dir], env=env)

    produced = target_dir / "aarch64-linux-android" / "release" / HOST
    args.output_dir.mkdir(parents=True, exist_ok=True)
    stripped = args.output_dir / HOST
    run([llvm_strip, "--strip-unneeded", "-o", stripped, produced])

    digest = hashlib.sha256(stripped.read_bytes()).hexdigest()
    report = {"host": HOST, "sha256": digest, "size": stripped.stat().st_size}
    (args.output_dir.parent / "build.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
