# Legacy k61269 Rust runner

This crate is the frozen v2.6.1 Rust wrapper for the CVE-2026-98260
`k61269` path.  It is intentionally separate from `exploit/rust-kplant`:
CPH2841 and vivo changes in the shared runner must not alter the existing
CVE61269 binary.

- The C sources are shared from `../src/` (`K61269_plant.c` and
  `plant_core.inc`).
- `K61269_CAPTURE_DIAG` enables the capture-integrity and pre-reap page
  ownership checks adopted for the OP15 g5fd reliability work.
- Build target: `aarch64-linux-android`, feature `k61269`, Rust 1.100.0.
- The shipped `libk61269.so` is checked in and hash-pinned in
  `.github/workflows/runner-build.yml`
  (`C3CAAD95...`, 447,240 bytes).

Build:

```sh
cd exploit/rust-kplant-legacy
ANDROID_NDK_HOME=/path/to/ndk \
  CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android31-clang" \
  cargo build --release --target aarch64-linux-android \
    --no-default-features --features k61269
```

Do not add new feature paths or CPH/vivo manager logic here without a new
device validation cycle.
