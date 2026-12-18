# JellySU 文档

从任务出发选择入口。文档描述当前源码契约；具体设备支持与发行状态以对应版本为准。

| 任务 | 文档 |
| --- | --- |
| 了解项目与工作模式 | [README](../README.md) |
| 准备构建环境 | [构建指南](BUILD.md) |
| 用 GitHub Actions 构建 | [Actions 构建](ACTIONS.md) |
| 开始开发、提交改动与维护构建输入 | [开发指南](DEVELOPMENT.md) |
| 接入应用 Root 会话 | [SDK 接入指南](SDK.md) |
| 适配模块与 WebUI | [模块指南](MODULES.md) |
| 开发 Ultra 原生模块 | [Ultra 原生模块指南](ULTRA_MODULES.md) |
| 判定 Ultra 原生模块的兼容性 | [模块兼容判定](MODULE_COMPATIBILITY.md) |
| 上传并维护主题 | [主题仓库指南](THEME_REPOSITORY.md) |
| 上传并维护模块 | [模块仓库指南](MODULE_REPOSITORY.md) |
| 阅读架构、依赖规则与代码来源构成 | [架构说明](ARCHITECTURE.md) · `python tools/check_architecture.py` |
| 调查内核 Panic 与移交专项 | [Panic 调查交接](PANIC-INVESTIGATION-HANDOFF-2026-11-23.md) |
| 接入联想设备的 AVB 签名 | [联想 AVB 镜像签名](LENOVO_AVB_SIGNING.md) |
| 维护原生后端与构建输入 | [后端依赖与维护](NATIVE_DEPENDENCIES.md) |
| 接入源码 SDK 与重构后端 | [总需求与逐项验收](SDK-REFACTOR-REQUIREMENTS.md) · [开发矩阵](DEVELOPMENT-MATRIX.md) · [Ultra init_boot 与 KMI 评估](ULTRA-INIT-BOOT-KMI-ASSESSMENT-2026-11-24.md) |
| 运行自动检查 | [测试说明](TESTING.md) · 脚本与检查入口：[tools/](../tools/README.md) · [scripts/](../scripts/README.md) |
| 准备一个发行版本 | [发布流程](RELEASING.md) |
| 了解维护范围与接受条件 | [维护说明](MAINTENANCE.md) |
| 核对实现来源 | [致谢](../CREDITS.md) · [第三方清单](../third_party/DEPENDENCIES.md) · [NOTICE](../NOTICE) |

开发协作见[贡献指南](../CONTRIBUTING.md)。更新和公告发布在 [Telegram · @KernelMapleSU](https://t.me/KernelMapleSU)。

<a id="display-name-and-compatibility"></a>

## Display name and compatibility

JellySU is the display name of this MapleSU fork, not a protocol or package migration. Package names (`dev.maplesu.manager`, `com.maplesu.core`), internal paths such as `/data/adb/maplesu`, `MAPLESU_*` identifiers, resource keys, native ABI symbols and legacy wire values (`MapleSU_Ultra`, `MapleSU_Normal`) remain unchanged. Technical examples and filenames therefore intentionally retain MapleSU naming.

Upstream MapleSU and MapleAutumn retain their authorship and copyright credits. Source-origin tables, historical records, component notices and external repository URLs or Telegram handles keep their original names; the display rebrand does not rename those upstream projects or claim their work as new JellySU code.
