# Deltas from Shark-en 2.6.4 `exploit/rust-kplant-legacy`

Reference: `../../upstream-2.6.4/exploit/rust-kplant-legacy` (commit `18f974c9`).
This is the frozen 2.6.1 wrapper that builds k61269. Upstream is never edited.

## Added

- `src/jellysu.rs` - JellySU handover mode.
- `PATCHES.md`.

## `src/main.rs`

1. `mod jellysu;` at the end of the file.
2. After `chmod(&exe)`, before manager discovery:

   ```rust
   if env_flag("PYB110_JELLYSU_HANDOVER") {
       return jellysu::run(&exe, &dir, &kmi);
   }
   ```

## `build.rs`

C sources now resolve against `../../upstream-2.6.4/exploit/src`
(`SHARK_UPSTREAM_SRC` overrides) instead of `../src`.

## Behaviour

`PYB110_JELLYSU_HANDOVER=1` + `PYB110_KSUD=<dir>/src.sh`: spawn the plant,
wait for `PLANT_CRED_OK`, then wait for `JELLYSU_BATCH_EXIT=<code>` and return
it (`16` if absent). Manager discovery, install, SUSFS load and manager launch
are unreachable in this mode.

## Build

`cargo check --release --target aarch64-linux-android
--no-default-features --features k61269` passes with Rust 1.99.1 + NDK 28.2.
