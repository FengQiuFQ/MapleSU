# 开发指南

## 导入 Android Studio

直接使用 Android Studio 打开仓库下的 **`manager`** 目录（`manager/settings.gradle.kts` 为 Gradle 根工程）。

包含的 Gradle 子模块：
- `:app` — MapleSU 管理器主应用（Material 3 & Miuix 双主题 UI）
- `:image-core` — Boot / Init_boot / Ramdisk / AVB 纯 JVM 处理库
- `:installer-core` — 分区与文件安装及恢复事务引擎
- `:maplesu-client` — 第三方应用接入的 Binder Root 会话 SDK
- `:maplesu-consumer` — 独立 UID 客户端接入示例应用
- `:libsu-service` — 映射自 `../third_party/libsu-service`

## 本地开发常用验证

修改镜像或安装逻辑后：

```shell
cd manager
./gradlew :image-core:check :installer-core:check
```

修改管理器 UI 或业务逻辑后：

```shell
cd manager
./gradlew :app:testDebugUnitTest :app:assembleDebug
```

更新顾问头像墙 SVG 与 README 列表（编辑 `manager/app/src/main/assets/maplesu/advisors/members.json` 后执行）：

```shell
python3 scripts/brand/render_advisor_wall.py
```
