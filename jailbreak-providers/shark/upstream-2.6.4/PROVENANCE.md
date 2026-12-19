# Shark-en 2.6.4 upstream snapshot

Unmodified source snapshot used as the reference for the JellySU port.

- Project: Shark-en
- Upstream commit: `18f974c93cb0e28f760ff56d3c36d571c4a66c3f`
- Reference APK: `Shark-en_2.6.4.apk`
  SHA-256 `0e2733ddce143a828638d0fddaa4732f13b2542cf1b0472a0c66fcdd322ef62f`
- License: GPL-3.0, see `LICENSE`; upstream notices in `NOTICE`
- File integrity: every file is listed with size and SHA-256 in
  `manifest-2.6.4.json` and checked by `../build_runners.py --check`.

## Rules

- Never edit files in this directory. They are the byte-exact reference.
- All changes (manager-removal, JellySU handover, Windows/NDK paths) go to
  `../derived/` and must be reviewable against this snapshot.
- This is a separate tree from `../upstream/exploit`, which pins an older
  commit. Do not merge the two.

## What is included

Only what the exploit chains need:

- `exploit/rust-kplant/`, `exploit/rust-k61821/`,
  `exploit/rust-kplant-legacy/` (the last one builds k61269);
- the C plant sources and shared includes in `exploit/src/`;
- `exploit/build-all.sh`;
- `LICENSE` and `NOTICE`.

`exploit/payload/` (prebuilt `*_ksu.ko` / `*_finasu.ko`) and the `lkm/`
manager trees are intentionally not vendored: they are other root managers,
which JellySU must not install or select.
