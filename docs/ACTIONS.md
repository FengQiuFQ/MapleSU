# GitHub Actions 工作流说明

仓库 `.github/workflows/` 采用类似 KernelSU 的精简四工作流设计：

| 工作流文件 | 触发时机 | 职责 |
| --- | --- | --- |
| `ci.yml` | `push` (`main`)、`pull_request`、手动触发 | 并行运行 JVM 镜像/安装事务检查、Manager 单元测试以及原生 C++（`patch-engine` / `policy`）单元测试 |
| `build-manager.yml` | `push` (`main`)、`pull_request`、手动触发 | 编译完整的 Manager Release APK 与 `maplesu-client` AAR（PR 自动生成临时签名密钥验证完整混淆打包；主分支使用正式签名 Secret） |
| `build-kernel.yml` | 手动触发 / `workflow_call` | 编译 Normal 模式用户态（`ksuinit`、`ksud`）及基于 DDK 容器矩阵编译各 KMI 的 `kernelsu.ko` |
| `release.yml` | 推送 `v*` 标签或手动触发（可选 `beta` / `stable`） | 构建正式签名 APK 与客户端 SDK AAR，发布 GitHub Release，并在 `beta` 通道自动同步 `update` 标签下的 `update.json` 供应用内检查更新 |

## 仓库 Secrets 配置

在 GitHub 仓库 `Settings -> Secrets and variables -> Actions` 中配置以下签名密钥即可启用正式签名构建与发布：

- `MAPLE_RELEASE_KEYSTORE_BASE64`：Base64 编码的发布签名 Keystore（`base64 -w0 release.jks`）
- `MAPLE_RELEASE_STORE_PASSWORD`：Keystore 密码
- `MAPLE_RELEASE_KEY_ALIAS`：Key Alias
- `MAPLE_RELEASE_KEY_PASSWORD`：Key 密码
