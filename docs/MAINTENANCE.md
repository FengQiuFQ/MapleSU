# 维护说明

## 分支与提交规范

- `main` 为唯一主干开发分支，保持线性、清晰的提交历史。
- 功能开发或问题修复通过短期特性分支与 Pull Request 合入，合并后及时清理临时分支。
- 提交信息应简明扼要地描述改动意图（如 `manager: fix Miuix settings scroll state`、`kernel/ultra: support 6.18 vmalloc wrapper`）。

## 目录职责边界

- **`kernel/`**：所有运行于内核态的模块、补丁引擎、KMI 符号配置及与用户态共享的 ABI 头文件（`kernel/include/`）。
- **`userspace/`**：运行于 Android Linux 用户态的原生程序（`runtime`、`policy`、`module-tools`）与原生模块 SDK（`userspace/sdk`）。
- **`manager/`**：Android 管理器（`app`）、纯 JVM 镜像与安装事务库（`image-core`、`installer-core`）及无凭据客户端 SDK（`client`、`consumer`）。
- **`third_party/`**：固定的外部开源依赖库。
- **`scripts/`**：精简的构建辅助与发布元数据生成脚本。

## 问题反馈

提交 Issue 时请附上：
1. MapleSU 版本号与工作模式（Ultra / Normal）；
2. 设备型号、Android 版本与内核版本（`uname -r`）；
3. 复现步骤以及管理器内导出的诊断日志包（注意在公开上传前自行确认不含个人隐私信息）。
