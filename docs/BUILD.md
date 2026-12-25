# 构建指南

MapleSU 采用与 KernelSU 一致的目录组织方式：所有 Android 与 JVM 模块统一位于 `manager/` 目录下，通过 `manager/gradlew`（Windows 下为 `manager\gradlew.bat`）驱动构建。

## 环境要求

| 工具 | 版本要求 | 说明 |
| --- | --- | --- |
| JDK | 21 | Android Gradle Plugin 9 与 Kotlin 编译所需 |
| Android SDK | Platform `android-37.0`、Build-Tools `37.0.0` | 通过 `ANDROID_HOME` 指定路径 |
| Android NDK | `26.1.10909125` 与 `28.2.13676358` | NDK r26d 编译运行时与策略工具，NDK r28c 编译内核提供方组件 |
| CMake & Ninja | `3.22.1` | 随 Android SDK 安装（`cmake;3.22.1`） |
| Rust | Stable + `aarch64-linux-android` target | 编译 `userspace/module-tools` 与 `ghostlock-extract` |
| Python | 3.10+ | 运行 `scripts/` 与 `kernel/providers/` 下的原生构建辅助脚本 |

安装 Rust Android 目标：

```shell
rustup target add aarch64-linux-android
```

## 常用构建命令

进入 `manager/` 目录执行 Gradle：

```shell
cd manager
```

### 1. 构建管理器 Debug / Release APK

```shell
# Debug 包（使用默认调试签名）
./gradlew :app:assembleDebug

# Release 包（开启 R8 混淆与资源压缩）
./gradlew :app:assembleRelease
```

如需配置正式签名，在构建前设置以下环境变量：
- `MAPLE_RELEASE_STORE_FILE`：Keystore 文件路径
- `MAPLE_RELEASE_STORE_PASSWORD`：Keystore 密码
- `MAPLE_RELEASE_KEY_ALIAS`：密钥别名
- `MAPLE_RELEASE_KEY_PASSWORD`：密钥密码

> **提示**：在 Windows 主机上，如系统默认 `python` 指向 Microsoft Store 占位程序，可通过 `-PmaplesuPython=C:\path\to\python.exe`（或设置环境变量 `MAPLESU_PYTHON`）显式指定 Python 解释器路径。

### 2. 构建应用接入客户端 SDK（AAR）与示例应用

```shell
./gradlew :maplesu-client:assembleRelease :maplesu-consumer:assembleDebug
```

产物路径：
- Manager APK：`manager/app/build/outputs/apk/<variant>/`
- Client SDK AAR：`manager/client/build/outputs/aar/`

### 3. 独立编译主机侧原生工具（Linux / WSL）

```shell
# 编译内核补丁引擎及自测程序
cmake -S kernel/ultra/patch-engine -B build/patch-engine -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/patch-engine

# 编译 SELinux 策略工具及自测程序
cmake -S userspace/policy -B build/policy -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/policy
```
