# 发布流程

MapleSU 支持 **Beta（每夜/公测通道）** 与 **Stable（正式版通道）** 两种自动化发布方式，统一由 `.github/workflows/release.yml` 和 `scripts/publish_release.py` 驱动。

## 1. 发布 Beta 版本（含应用内更新推送）

1. 打开 GitHub 仓库 **Actions -> Release**。
2. 点击 **Run workflow**，选择 `channel: beta` 并运行。
3. 工作流会自动：
   - 计算递增的 `versionCode`（基于 `101000 + GITHUB_RUN_NUMBER`）与 `Beta-YYYY-MM-DD-<sha8>` 版本号；
   - 编译正式 v2 签名的 Manager Release APK 与 `maplesu-client` AAR；
   - 创建 `nightly-YYYY-MM-DD-<sha8>` Pre-release；
   - 更新 `update` Release 下的 `update.json`，已安装客户端即可在管理器内收到更新提示。

## 2. 发布 Stable 正式版

推送 `v*` 版本标签（例如 `v5.3.0`），或在 **Actions -> Release** 中选择 `channel: stable` 并填写 `version_name`：

```shell
git tag v5.3.0
git push origin v5.3.0
```

工作流会自动构建并发布 `MapleSU_v5.3.0_<versionCode>-release.apk` 与对应的 `maplesu-client` AAR。

## 发布说明规范

公开发布说明仅记录实际版本功能改动、下载文件与 SHA-256 校验值，保持简洁清晰。
