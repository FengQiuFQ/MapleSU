"""Build the Ghostlock kernel offset extractor for Android arm64-v8a."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent
NATIVE = ROOT / "extractor-native"
NAME = "libmaplesu_ghostlock_extract.so"


def build(ndk: Path, output: Path):
    hosts = {"nt": "windows-x86_64"}
    host = hosts.get(os.name, "linux-x86_64")
    tools = ndk / "toolchains/llvm/prebuilt" / host / "bin"
    compiler = tools / ("aarch64-linux-android29-clang.cmd" if os.name == "nt" else "aarch64-linux-android29-clang")
    archive = tools / ("llvm-ar.exe" if os.name == "nt" else "llvm-ar")
    if not compiler.is_file() or not archive.is_file():
        raise ValueError(f"extractor NDK tools missing under {tools}")

    env = os.environ.copy()
    cargo_bin = str(Path(env.get("CARGO_HOME", str(Path.home() / ".cargo"))) / "bin")
    rust_home = Path(env.get("RUSTUP_HOME", str(Path.home() / ".rustup")))
    toolchain = env.get("MAPLESU_RUST_TOOLCHAIN", "")
    rustc = shutil.which("rustc", path=os.pathsep.join([cargo_bin, env.get("PATH", "")]))
    if not toolchain and rustc and (rust_home / "toolchains").is_dir():
        candidates = [
            d.name for d in sorted((rust_home / "toolchains").iterdir(), reverse=True)
            if (d / "lib/rustlib/aarch64-linux-android").is_dir()
        ]
        for cand in candidates:
            if cand.startswith(("1.99.", "1.98.", "1.97.", "stable-", "nightly-")):
                probe = subprocess.run([rustc, "+" + cand, "-vV"], capture_output=True)
                if probe.returncode == 0:
                    toolchain = cand
                    break
    paths = [cargo_bin]
    if toolchain and toolchain.endswith("windows-gnu"):
        gnu_bin = rust_home / "toolchains" / toolchain / "lib/rustlib/x86_64-pc-windows-gnu/bin"
        if gnu_bin.is_dir():
            paths.append(str(gnu_bin))
            env["CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER"] = str(gnu_bin / "rust-lld.exe")
    mingw = env.get("MAPLESU_MINGW_BIN", "")
    if mingw:
        paths.append(mingw)
    env["PATH"] = os.pathsep.join(paths + [env.get("PATH", "")])

    cargo = shutil.which("cargo", path=env["PATH"])
    if not cargo:
        raise SystemExit("cargo not found; install Rust and the aarch64-linux-android target")

    env.update(
        CC_aarch64_linux_android=str(compiler),
        AR_aarch64_linux_android=str(archive),
        CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=str(compiler),
        CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C force-unwind-tables=no -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-s",
    )
    target_dir = Path(env.get("MAPLESU_GHOSTLOCK_CARGO_TARGET_DIR", str(output / "cargo")))
    build_temp = target_dir.parent / "tmp"
    build_temp.mkdir(parents=True, exist_ok=True)
    env.update(TEMP=str(build_temp), TMP=str(build_temp), TMPDIR=str(build_temp))

    command = [cargo] + (["+" + toolchain] if toolchain else []) + [
        "build", "--locked", "--release",
        "--target", "aarch64-linux-android",
        "--target-dir", str(target_dir),
        "--manifest-path", str(NATIVE / "Cargo.toml"),
    ]
    subprocess.run(command, env=env, check=True)
    binary = target_dir / "aarch64-linux-android/release/ghostlock-extract"
    destination = output / NAME
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(binary, destination)
    data = destination.read_bytes()
    (output / "build.json").write_text(
        json.dumps({"name": NAME, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}, indent=2) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--ndk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build(args.ndk.resolve(), args.output.resolve())
