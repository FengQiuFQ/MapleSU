# 第三方来源与许可

本清单记录仓库内第三方源码及固定组件的来源与许可证边界。

| 组件 | 位置与上游版本 | 用途与许可证 |
| --- | --- | --- |
| 7kimisu | `manager/app/`（派生自 `dafd0a96`） | Manager 界面与基础框架派生来源；GPL-3.0-or-later |
| KernelSU | `kernel/normal/`（基于 `528bafc5` 适配） | Normal 模式内核模块、`ksud`、`ksuinit` 与 UAPI；内核 GPL-2.0，用户态 GPL-3.0-or-later |
| FinaSU | [LyraVoid/FinaSU](https://github.com/LyraVoid/FinaSU) | UI 设计、交互与主题结构参考 |
| libsepol | `third_party/libsepol/` | SELinux 二进制策略解析与编译静态库；LGPL-2.1-or-later |
| Magisk sepolicy | `userspace/policy/src/sepolicy.cpp` | SELinux 策略规则语法适配；GPL-3.0-or-later |
| ksu_props | `third_party/ksu_props/`（`ddb6ee72`） | `resetprop` 系统属性读写库（供 `userspace/module-tools` 复用） |
| libsu-service | `third_party/libsu-service/`（6.0.0） | Root Service IPC 支持；Apache-2.0 |
| t3-sdk | `third_party/t3-sdk/` | 终端与辅助组件支持 |
| BusyBox | `third_party/busybox/` | 模块运行环境内建基础命令集；GPL-2.0 |
| Shark / DirtyFrag / Ghostlock | `kernel/providers/` | 特定内核版本临时提权提供方适配源码；保留各自上游许可证（GPL-3.0 / Apache-2.0） |
| Capstone / AsmJit | `kernel/ultra/patch-engine/upstream/3rdparty/` | ARM64 指令解码与补丁汇编生成；BSD / Zlib |
| VioletToolBox / AOSP AVB | `scripts/avb/`、`manager/image-core/` | Boot / Init_boot 镜像解析与 AVB 签名支持；GPL-3.0-or-later / Apache-2.0 |

Android 与 Maven 依赖版本统一由 [`manager/gradle/libs.versions.toml`](../manager/gradle/libs.versions.toml) 管理，可通过以下命令查看完整依赖树：

```shell
cd manager && ./gradlew :app:dependencies --configuration releaseRuntimeClasspath
```
