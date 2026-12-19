# Deltas from Shark-en 2.6.4 `exploit/rust-k61821`

Reference: `../../upstream-2.6.4/exploit/rust-k61821` (commit `18f974c9`).
Upstream is never edited.

## Added

- `src/jellysu.rs` - JellySU handover mode.
- `PATCHES.md`.

## `src/main.rs`

1. `mod jellysu;` at the bottom next to the other modules.
2. After `chmod(&exe)`, before manager discovery:

   ```rust
   if env_flag("PYB110_JELLYSU_HANDOVER") {
       return jellysu::run(&exe, &dir, &kmi);
   }
   ```

## `build.rs`

`PLANT_SRC` keeps its override, but the default now points at the vendored
snapshot (`../../upstream-2.6.4/exploit/src/K61821_plant.c`) instead of
`../src/K61821_plant.c`, which does not exist under `derived/`.

## Behaviour

`PYB110_JELLYSU_HANDOVER=1` + `PYB110_KSUD=<dir>/src.sh`: spawn the plant,
wait for `PLANT_CRED_OK`, then wait for `JELLYSU_BATCH_EXIT=<code>` and return
it (`16` if the marker never appears). No `find_ksud`, `finish_manager`,
`ksud install`, SUSFS/VFS load or manager launch. They stay in the file but
are unreachable in this mode until device validation.

## Build

`cargo check --release --target aarch64-linux-android` passes with
Rust 1.99.1 + NDK 28.2 on this PC.
