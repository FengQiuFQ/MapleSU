# 测试说明

MapleSU 的自动化测试聚焦于真实功能行为（镜像解包与重建、安装/恢复事务、模块与策略解析、运行时协议及内核补丁算法），不包含对源码文本的脆弱正则扫描。

## 1. 纯 JVM 镜像与安装事务测试

无需连接 Android 设备，使用合成 Boot / Ramdisk / AVB 夹具验证核心事务：

```shell
cd manager
./gradlew :image-core:check :installer-core:check
```

## 2. 管理器与客户端 SDK 单元测试

```shell
cd manager
./gradlew :maplesu-client:testDebugUnitTest :app:testDebugUnitTest
```

## 3. 原生 C++ 单元测试（Linux / WSL）

验证 `patch-engine` 指令补丁规划与 `userspace/policy` 的 `libsepol` 策略编译逻辑：

```shell
cmake -S kernel/ultra/patch-engine -B build/patch-engine -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/patch-engine --target maplesu-native-tests
./build/patch-engine/maplesu-native-tests

cmake -S userspace/policy -B build/policy -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/policy --target maplesu-policy-tests maplesu-module-policy-config-tests
./build/policy/maplesu-module-policy-config-tests
./build/policy/maplesu-policy-tests
```
