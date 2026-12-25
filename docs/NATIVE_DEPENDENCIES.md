# 原生组件依赖说明

完整构建 Manager APK 所需的固定原生组件均已随仓库整理就位，无需在构建前运行额外的下载或解包脚本：

| 路径 | 说明 |
| --- | --- |
| `userspace/sdk/` | Ultra 原生模块 SDK 头文件（`include/`）、静态库（`lib/arm64-v8a/libkernel_module_kit_static.a`）、首启引导助手（`helper/`）、策略引导后端（`backend/`）及 `SDK-RELEASE.json` / `SDK-IDENTITY.cmake` |
| `manager/app/src/main/assets/ultra-manager-claim/` | Ultra 6.1–6.18 各系列内核身份声明与 OEM `work_struct` 布局变体载荷 |
| `manager/app/src/main/assets/ultra-init-bridge/` | Ultra KMI 5.10–6.18 `init_boot` 模块化首启载体组件（`catalog-kmi.json` 与 `components/`） |
| `manager/app/src/main/jniLibs/arm64-v8a/libksud_ksu.so` | Normal 模式预编译 `ksud` 原生二进制载荷（也可通过 `.github/workflows/build-kernel.yml` 从 `kernel/normal/userspace/ksud` 重新构建） |
| `third_party/libsepol/` | 供 `userspace/policy` 编译 `maplesu-policy` 使用的精简 `libsepol` 源码 |
| `third_party/ksu_props/` | 供 `userspace/module-tools` 编译 `maplesu-tools`（`resetprop`）使用的属性库源码 |
| `third_party/busybox/aarch64/busybox` | 模块脚本执行环境配套的 ARM64 BusyBox 二进制 |

当更新 `userspace/sdk/` 下的 SDK 静态库或引导后端时，同步更新 `userspace/sdk/SDK-RELEASE.json` 与 `userspace/sdk/SDK-IDENTITY.cmake` 中的版本号与摘要即可。
