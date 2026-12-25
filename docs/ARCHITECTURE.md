# MapleSU Architecture

MapleSU follows a clean, modular repository structure modeled after [KernelSU](https://github.com/tiann/KernelSU), cleanly separating kernel-space components, userspace daemons/tools, and the self-contained Android Manager Gradle workspace.

## Repository Layout

```text
MapleSU/
├── .github/workflows/       # CI/CD pipelines (build-manager, build-kernel, ci, release)
├── kernel/                  # Kernel-space implementations & ABI headers
│   ├── include/             # Shared kernel <-> userspace ABI headers (boot_sdk, policy_hook, selinux_hide)
│   ├── normal/              # Normal mode (KernelSU LKM, ksuinit, ksud, UAPI)
│   ├── ultra/               # Ultra mode kernel components
│   │   ├── boot-sdk/        # Resident Boot SDK kernel transport & environment bridge
│   │   ├── identity/        # Kernel-side manager identity, UID gateway & task state
│   │   ├── init-bridge/     # First-stage init_boot ramdisk carrier & KMI module rebinding
│   │   ├── patch-engine/    # ARM64 kernel image analyzer & binary patch engine
│   │   ├── policy-hook/     # Dynamic SELinux policy & status view kernel hooks
│   │   ├── profiles/        # Per-KMI (5.10–6.18) kernel symbol & BTF layout profiles
│   │   └── selinux/         # Kernel SELinux status normalization helpers
│   └── providers/           # Optional transient root providers (DirtyFrag, Ghostlock, L3 loader)
├── userspace/               # Userspace daemons, CLI tools & Ultra native SDK
│   ├── runtime/             # maplesu-runtime, keyless su, bootstrap, parasite loader & Ultra JNI bridge
│   ├── policy/              # Standalone libsepol-backed SELinux policy compiler (maplesu-policy)
│   ├── module-tools/        # Rust multicall module helper binary (maplesu-tools / resetprop)
│   └── sdk/                 # Ultra native module SDK headers, static archive & helper binary
├── manager/                 # Self-contained Android Gradle project (gradlew lives here)
│   ├── app/                 # MapleSU Manager Android app (Material 3 & Miuix UI, Normal/Ultra orchestration)
│   ├── image-core/          # Pure-JVM boot / init_boot / vendor_boot / CPIO / AVB image toolkit
│   ├── installer-core/      # Atomic partition & file installation / recovery transaction engine
│   ├── client/              # Zero-credential Binder Root Session client SDK (:maplesu-client)
│   └── consumer/            # Independent-UID sample consumer app (:maplesu-consumer)
├── third_party/             # Vendored third-party libraries (libsepol, ksu_props, libsu-service, t3-sdk, busybox)
├── scripts/                 # Build helpers, kernel specgen utilities & release metadata generator
└── docs/                    # Architecture, build, SDK, and module documentation
```

## Core Subsystems

### 1. Dual Work Modes (`Ultra` & `Normal`)
- **Ultra Mode**: Patches the target ARM64 kernel image (GKI 5.10–6.18 and supported non-GKI images via BTF/kallsyms/CFI analysis) or injects an `init_boot` carrier, providing root authorization and native/script module execution while keeping SELinux globally `Enforcing` with zero unsolicited mounts or global policy edits.
- **Normal Mode**: Integrates the KernelSU kernel module (`kernelsu.ko`), `ksuinit`, and `ksud` daemon for full compatibility with the standard KernelSU module ecosystem.

### 2. Clean Boundary Between `ultra`, `policy`, and `jailbreak`
- **Ultra & SK Module Runtime**: Owned by `kernel/ultra/{boot-sdk,policy-hook,init-bridge,identity}` and `userspace/{runtime,policy,module-tools,sdk}`. Shared kernel/userspace wire definitions live in `kernel/include/`.
- **SELinux Status View & Policy**: Managed under `dev.maplesu.manager.policy` and `userspace/policy`, independent of transient exploit UI flows.
- **Transient Root Providers (`kernel/providers` & `dev.maplesu.manager.jailbreak`)**: Strictly scoped to optional temporary privilege acquisition on supported unrooted kernels, handing off to the standard runtime once a session lease is established.

### 3. Android Manager & Cooperative Client SDK (`manager/`)
- **`:app`**: Jetpack Compose UI supporting both Material 3 and Miuix themes, mode detection and switching, module installation/WebUI hosting, and per-UID superuser management.
- **`:image-core` & `:installer-core`**: Pure JVM libraries with zero Android framework dependencies, enabling fast host-side unit testing of boot image parsing, ramdisk editing, AVB signing, and crash-safe installation journals.
- **`:maplesu-client`**: Lightweight Binder client AAR allowing third-party Android apps to request authenticated root shell sessions without handling backend keys or credentials.
