# Embedded `ksu_stage.sh` in pinned Shark 2.6.4 ELFs

Read-only extraction: a Python scan of printable `.rodata` runs in
`build-artifacts/reference/shark-en-2.6.4/.../jniLibs/arm64-v8a/*.so`.
SHA-256 is over the whole `.so`. Ten ELFs embed the `flow=ghostlock-init`
stage script (6123 bytes; 6597 bytes in `libk61157.so`). No other ELF carries it.

## Variant map

| ELF | Variant | SHA-256 |
| --- | --- | --- |
| `libflourite.so` | V2h | `4fe6fd9d8a7845b885fb36f761a1850deda59a8fb1f2981712dcb5369ad798a0` |
| `libflourite308.so` | V2h | `b8ca9de612493309e728cf9e49e378037408b376ea9b159706ca38e981d25f74` |
| `libk61157.so` | V2p (+FinaSU) | `335312e8b67e2ea07ccc7f6c5e0df7c234b0c2ab0d42c3b2c13ce1008ad9d047` |
| `libk61157k80.so` | V2h | `75297ca29de347cfd3c73b4562d3f26b80f5502dda7698dba9d651fb4ad853eb` |
| `libkace5.so` | V2h | `a78b2a09fbd80bc1aae5fddf0dff725fcc6ff408058643cb3c08ff21e21424c3` |
| `liblapis.so` | V2h | `26704216d89cbbb8a95aed5f9fd157b72fac2f1bd4be26a4e7978cd24d5c4e91` |
| `libnote14pro.so` | V2h | `d743075cf9c910a0274e49675a034d4fa4a3a33d22769987ce1da9c21aa9dd3e` |
| `libop12g00d.so` | V2h | `65f8fe23347e535a86fc0e055061e52d4b4af1b2ee5ee141ea813da91a74d2af` |
| `libpadgo2.so` | V2h | `6fdbae447ca5c58237528c5ac24f07c771e0e951e9ed155b43b3d251c0aff6bd` |
| `libxiaomi14tpro.so` | V2h | `46f66f3aea045684d4d166d3f2a07de4727612cfe1a835a3de5f74ead2177df9` |

V1 is not a separate text in this set: the only FinaSU-aware stage script is
`libk61157.so`, which is also the only V2p script. The three documented shapes
collapse to two distinct strings: V2h (9 ELFs) and V2p with the V1 FinaSU
branch merged in (1 ELF).

## Key lines

Manager lookup:

```sh
PKG=me.weishu.kernelsu                                  # V2h
PKG=${1:-${PYB110_MANAGER_PKG:-me.weishu.kernelsu}}     # V2p
APK=$(pm path "$PKG" 2>/dev/null | head -1 | cut -d: -f2)
if [ "$PKG" = "me.yuki.fina" ]; then KSUD_NAMES="libsud.so libksud.so"; else KSUD_NAMES=libksud.so; fi
```

Late-load:

```sh
KMI="$(uname -r | grep -o 'android[0-9]*' | head -1)-$(uname -r | cut -d. -f1-2)"
"$KSUD" late-load --kmi "$KMI" --allow-shell --package-name "$PKG"
```

Init stages (also `echo 0 > /sys/fs/selinux/enforce` before them):

```sh
INIT_LOG=/data/local/tmp/ksud-init.log
echo __INIT_BEGIN__
i=0; while [ $i -lt 300 ] && pgrep -f ksud_run >/dev/null 2>&1; do i=$((i+1)); sleep 0.1; done
if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then echo '[ksu] late-load daemon completed; skipping redundant init stages'
echo __INIT_DONE__            # or __INIT_FAILED__
} >>"$INIT_LOG" 2>&1
chmod 644 "$INIT_LOG"
```

## Files written

- `/data/local/tmp/ksud_run` — copy of ksud, `chmod 755`.
- `/data/local/tmp/ksud-init.log` — stage log, `chmod 644`; its `__INIT_DONE__`
  marker feeds the next run's completion check.
- `/data/adb/ksu/bin` — created; removes `busybox`, `bootctl`, `resetprop`.
- `/data/adb/ksud` — `chmod 755` after the daemon installs it.
- The script file itself is written by the ELF, not by the script:
  `/data/local/tmp/ksu_stage.sh` (`[ksu] create ksu_stage.sh failed errno=%d; using inline script`).

## Why JellySU must override PAYLOAD_CMD

The ELF logs `PAYLOAD_CMD=%s` and defaults to the fixed
`/data/local/tmp/ksu_stage.sh`. JellySU must always pass its own
`PAYLOAD_CMD=sh <jellysu script> <jellysu pkg>` instead:

1. V2h ignores `$1` and targets `me.weishu.kernelsu`; even V2p defaults to it.
   Running the embedded script late-loads and launches a foreign manager.
2. The path is shared, predictable and world-writable. It is overwritten every
   run and falls back to an inline script on write failure, so content is racy;
   stale `ksud-init.log`/`__INIT_DONE__` can make a run look complete.
3. The script copies ksud to `/data/local/tmp` and disables SELinux; JellySU
   should not inherit those side effects from a foreign script.
4. JellySU's shipping contract forbids `/data/local/tmp` and `ksu_stage` strings
   in shipped artifacts (`scripts/tests/test-shipping-no-diagnostics.py`).
