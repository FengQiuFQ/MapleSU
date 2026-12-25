# 参与 MapleSU

欢迎修复问题、维护兼容性、改进翻译与文档。先阅读 [README](README.md) 和[架构说明](docs/ARCHITECTURE.md)，让每次提交围绕清晰单一的目标。

## 开始贡献

1. 搜索已有 Issue。描述问题时提供 MapleSU 版本、Android/内核版本、工作模式、复现步骤和预期结果。
2. Fork 仓库并创建分支，保留原作者、来源和文件中的许可说明。
3. 为行为变化补充真实的单元或集成测试，在 `manager/` 下运行 `./gradlew check` 确保构建与测试通过。
4. 提交 PR，清晰说明问题原因、改动内容与实测结果。

[构建](docs/BUILD.md)、[测试](docs/TESTING.md)、[SDK](docs/SDK.md)、[模块](docs/MODULES.md)和 [Ultra 原生模块](docs/ULTRA_MODULES.md)各有独立指南。主题与模块投稿分别在[主题仓库](docs/THEME_REPOSITORY.md)和[模块仓库](docs/MODULE_REPOSITORY.md)进行。

## 代码与目录约定

- 仓库保持与 KernelSU 对齐的模块化布局：`kernel/`（内核与临时提权模块）、`userspace/`（用户态守护进程、策略工具、模块工具与原生 SDK）、`manager/`（Android 管理器与客户端 SDK）、`third_party/`（第三方依赖）、`scripts/`（辅助构建与发布脚本）。
- 沿用当前代码与 Material / Miuix 双界面风格；新增 UI 提示同时维护英文默认资源与简体中文资源。
- 不提交本机路径、设备序列号、凭据、发布密钥或临时构建产物。
- 引入或更新第三方组件时，在 `third_party/DEPENDENCIES.md` 与 `NOTICE` 中同步记录仓库、版本、许可证与修改范围。

以项目现有许可（GPL-3.0-or-later）提交贡献，第三方组件保留各自原始许可证声明。
