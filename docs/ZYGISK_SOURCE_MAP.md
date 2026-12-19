# Zygisk & NoMount source map (Z0 inventory)

Status: analysis only; nothing imported or built. Reference: FinaSU snapshot at
`build-artifacts/reference/FinaSU` (outside this repo), trees `userspace/folkzygisk`
and `userspace/nomount`. Companion plan: `docs/ZYGISK_MOUNT_PLAN.md`.

Pins (from FinaSU `UPSTREAM.md`): ReZygisk `5b0a02bd`, CSOLoader `3762c529`, PLTI
`3e7cc55d`, NoMount `v2.3.1` (`dcd77d03`, kernel protocol v23).

## Components

| Component | Key files (under the reference tree) | License | JellySU reuse | Rewrite | Risk |
| --- | --- | --- | --- | --- | --- |
| ReZygisk loader core | `folkzygisk/loader/src/common/{daemon,elf_util,misc,socket_utils}.c`, `ptracer/{main,monitor,ptracer,remote_csoloader,utils}.c` | GPL-3.0 text in `LICENSE`; `NOTICE` says AGPL-3.0-or-later | ptrace attach to zygote, monitor loop, lifetime flock, atomic `state.json`, unix socket helpers | `include/folkzygisk_paths.h` paths, status schema, boot guard (FinaSU keeps it in ksud) | License discrepancy must be stated honestly; monitor lifetime and zygote restart are fragile on Android 16/17 |
| Injector / ART hooks | `folkzygisk/loader/src/injector/{entry.c,hook.c,cpp_strings.c,ptrace_clear.c,art_method.h,registers.h,module.h,jni_hooks.h,gen_jni_hooks.py}` | ReZygisk (GPL-3.0 / AGPL-3.0-or-later) | companion handoff and module loading into zygote; hook table as reference | regenerate JNI hooks per target Android/ART; drop FinaSU flags; revalidate every offset | Highest risk: private ART ABI, version-specific breakage, a crash in zygote means bootloop |
| CSOLoader | `folkzygisk/loader/src/external/csoloader/{src/linker.c,src/elf_util.c,src/csoloader.c,include/*}` | AGPL-3.0 (`LICENSE`) | in-memory ELF loader required for injection | keep pinned verbatim; do not fork | AGPL scope over the combined product; AGPL + GPL-2.0 kernel module needs legal review |
| PLTI | `folkzygisk/loader/src/external/plti/src/{plti.c,elf_util.c,fd_utils.c}` | BSD-3-Clause (`LICENSE`) | ELF utilities (program headers, fd helpers) | keep verbatim and ship notice | Low; some comments attribute AGPL code to CSOLoader |
| zygiskd daemon | `folkzygisk/zygiskd/src/{main,zygiskd,companion,utils}.c`, `constants.h` | ReZygisk (GPL-3.0 / AGPL-3.0-or-later) | daemon socket protocol (`GetProcessFlags`, `ReadModules`, `GetModuleDir`, `RequestCompanionSocket`, ...), module scan of `/data/adb/modules/*/zygisk/<abi>.so`, companion fd passing | root glue, state dir, manager identity, status codes | Protocol churn; double injection when an external provider is alive |
| root_impl adapters | `folkzygisk/zygiskd/src/root_impl/{common,kernelsu,magisk,apatch}.c` | ReZygisk (same) | `kernelsu.c` ioctls: `uid_granted_root`, `uid_should_umount`, manager uid, `kernel_umount` feature | keep KernelSU + our Ultra runtime only; drop Magisk/APatch or compile them out | KernelSU ioctl ABI is versioned (`MIN_KSU_VERSION=10940`); manager package list is foreign |
| Build & packaging | `folkzygisk/{common.mk,Makefile,loader/Makefile,zygiskd/Makefile,package.py,tests/*}` | GPL-3.0 build glue (FinaSU-authored) | ABI-pair ELF validation, notice bundling, host-test pattern (status writer, umount decision, package) | point at our NDK/staging; package for the module repository, not the Manager APK | RustEmbed flow is ksud-specific; never overwrite a live engine |
| NoMount kernel module | `nomount/kernel/src/{nomount.c, nomount.h, Kconfig, Makefile}` | GPL-2.0-only (`kernel/LICENSE`, `MODULE_LICENSE("GPL")`) | VFS path redirection without mounts, UID-scoped rules, whiteout/opaque dirs and virtual files | keep byte-identical to upstream; our control path must speak v23 | Per-KMI kernel ABI, panic risk, direct conflict with SUSFS |
| NoMount control protocol | `struct nm_payload` (magic `NOMOUNT`), `NM_CMD_*`; header layouts in `nomount.h`; upstream `userspace/nm.c` not imported | GPL-2.0 kernel side; upstream non-kernel GPL-3.0 | payload layout, 24-byte add/list header, 18-byte delete header, opaque list cursor | write our own client (FinaSU did it in Rust inside ksud) | Only v23 accepted; range/deny/opaque fields exist but the FinaSU planner does not emit them |
| NoMount build | `nomount/build-lkm.sh`, `UPSTREAM.md`, `NOTICE` | GPL-2.0-only script (`SPDX` header) | out-of-tree DDK build recipe, page-pinner header workaround, strip/BTF drop | adapt to JellySU DDK matrix and per-KMI staging | 6.18 unverified upstream; per-KMI size unknown |

## Integration checklist

Paths

- Runtime root is `/data/adb/maplesu` (keep existing technical names). Suggested:
  engine `/data/adb/maplesu/bin/<engine>`, runtime `/data/adb/maplesu/.zygisk`,
  `state.json` (0600), `monitor.lock`, sockets `init_monitor`, `cp32.sock`,
  `cp64.sock`. Modules stay in `/data/adb/modules` (KernelSU layout).
- No FinaSU `/data/adb/ksu` path, no foreign manager directory or `ksud`.

SELinux

- Label engine binaries, runtime dir, sockets and state file; the zygote-side
  socket is created with `u:r:zygote:s0` context (see `zygiskd/src/utils.c`).
- Normal runs in `u:r:ksu:s0`; Ultra keeps its empty default context. No permanent
  permissive mode; verify with actual `restorecon`/AVC results, not assumed labels.

Backend

- One daemon, one socket. Detect external providers by module ID (`zygisksu`,
  `rezygisk`, ...) and step aside; never inject alongside them.
- Wire to the Normal backend (`third_party/kernelsu` + ksud lifecycle) and the
  Ultra runtime; publish `JELLYSU_ZYGISK_*` status. Do not add cached-health
  admission gates before SDK calls.
- Honor KernelSU `kernel_umount` ownership: skip the injector's clean-namespace
  switch when the kernel owns unmounting; explicit FORCE_DENYLIST stays userspace.

Packaging

- Vendor a pinned snapshot with a SHA-256 manifest under `third_party/` or
  `jailbreak-providers/`, derived copy separate (plan Z1). Keep `LICENSE`,
  `NOTICE`, `UPSTREAM.md` and the AGPL-3.0 text; provide corresponding source.
- Ship through the module repository like the existing Zygisk adapter; do not
  put ReZygisk into the Manager APK build.
- Host tests first: package ELF checks, monitor status writer, umount decision.
- Follow-up outside this task: add this document to `docs/README.md` (the docs
  index check requires it).

## NoMount / SUSFS conflict notes

- Only one mount-hiding owner. Both are VFS-level LKMs that intercept lookup,
  stat and readdir; two owners can disagree on inode/stat results and create
  detection artifacts.
- JellySU's shark records already list a SUSFS guard LKM (`susfs4ksu-lkm`) and a
  Hybrid Mount LKM that is itself a `maxsteeel/nomount` fork. Never load FinaSU
  NoMount next to Hybrid Mount: same family, double redirection.
- Whiteout semantics differ (`.replace`/`.remove`, opaque dirs). FinaSU's planner
  does not emit opaque rules, so JellySU must pick one owner for whiteouts.
- `kernel_umount` (bit 26) may be set while NoMount rules still exist; the
  injector would skip its clean-namespace switch. NoMount must not silently
  become a second unmount authority.
- Rules pin dentries; unloading either module with active rules is unsafe.
  Refuse unload until rules are cleared.
- Licensing: both kernel modules are GPL-2.0-only, the loader is AGPL/GPL-3.0.
  Keep the `.ko` separate from AGPL userspace and review before shipping.
- Recommendation: SUSFS first (already present), NoMount only behind an explicit
  flag when a proven path gap exists; refuse to load both.

## Краткое резюме (RU)

Карта: folkzygisk = ReZygisk (GPL-3.0 в LICENSE, AGPL-3.0+ в NOTICE) + CSOLoader
(AGPL-3.0) + PLTI (BSD-3); NoMount = GPL-2.0 ядро, протокол v23. Переиспользуем:
ptrace-инъекцию в zygote, монитор с `state.json`, сокет-протокол демона и LKM
NoMount без изменений. Переписываем: пути под `/data/adb/maplesu`, статус под
JellySU, привязку к нашему backend и упаковку. Главное: NoMount и SUSFS/Hybrid
Mount нельзя держать вместе — один владелец скрытия; лицензии AGPL/GPL-2.0
проверить юридически.
