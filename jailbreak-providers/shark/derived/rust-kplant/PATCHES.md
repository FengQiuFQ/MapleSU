# Deltas from Shark-en 2.6.4 `exploit/rust-kplant`

Reference: `../../upstream-2.6.4/exploit/rust-kplant` (commit `18f974c9`).
This tree is a copy with the changes below; the upstream snapshot is never
edited.

## Added

- `src/jellysu.rs` - JellySU handover mode.
- `README.md`, `PATCHES.md`.

## `src/main.rs`

1. `mod jellysu;` next to `mod v2502w;`.
2. After `chmod(&exe)`, before manager discovery:

   ```rust
   if env_flag("PYB110_JELLYSU_HANDOVER") {
       return jellysu::run(&exe, &dir, &kmi);
   }
   ```

## `build.rs`

The upstream build script resolves C sources as `../src` and payloads as
`../../payload`, which assumes the crate sits inside `exploit/`. In the derived
tree the crate is under `derived/`, so `src_root` now defaults to
`../../upstream-2.6.4/exploit/src` (override with `SHARK_UPSTREAM_SRC`), and
`rerun-if-changed` entries starting with `../src/` are resolved against it.
Nothing else in the script changed.

## Behaviour of the mode

Entry: `PYB110_JELLYSU_HANDOVER=1`, `PYB110_KSUD=<dir>/src.sh`,
`PYB110_KMI` from the profile, `PYB110_DIR` as usual.

- Spawns the plant exactly like the upstream runner (`spawn_plant`) with
  `PYB110_MANAGER_PKG=dev.maplesu.manager`.
- Waits for `PLANT_CRED_OK` (same 330 s bound as upstream), then waits for the
  batch's terminal marker `JELLYSU_BATCH_EXIT=<code>` (180 s bound).
- Returns that code: `0` success, the batch's code on failure, `16` when the
  marker never appeared.
- `find_ksud`, `finish_manager`, `ksud install`, SUSFS loading, the crown and
  the manager launcher are **not reached**. They stay in the file for now so
  the non-JellySU path stays byte-compatible with upstream; they are pruned
  once this mode is proven on a device.

## Not done yet

- Payload/stage wiring for `v2502`, `v2502w`, `v2562`, `cph2841`: the mode is
  guarded as unsupported for `v2502` and is only exercised for `k66118`.
- Pinned-native wrappers for the binary-only ELF chains.
- Pruning the manager-specific code after device validation.

`rust-k61821` and `rust-kplant-legacy` have their own derived trees with the
same `src/jellysu.rs`; keep the three copies in sync when fixing it.

## Build (when the toolchain exists)

Same as upstream: `cargo build --release --target aarch64-linux-android
--no-default-features --features k66118`, with `ANDROID_NDK_HOME` set and
`CARGO_TARGET_DIR` per feature. The `.cargo/config.toml` still pins the macOS
NDK path; override the linker from `$NDK` as `build-all.sh` does. A Windows NDK
path fix belongs in this derived tree, not in the snapshot.
