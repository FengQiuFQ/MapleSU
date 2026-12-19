# JellySU-derived shark runners

Derived copies of the Shark-en 2.6.4 runners. The byte-exact upstream lives in
`../upstream-2.6.4/`; every change here is documented per crate in its
`PATCHES.md` so it can be reviewed against the snapshot.

- `rust-kplant/` - k66118 (OPPO/OnePlus 6.6.118/6.6.127) first. Adds the
  JellySU handover mode: no foreign manager discovery, install or launch.
- `rust-k61821/` - k61821 (6.18.21). Same JellySU handover mode.
- `rust-kplant-legacy/` - the frozen 2.6.1 wrapper that builds k61269.
  Same JellySU handover mode.
