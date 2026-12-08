# Building MapleSU

The repository contains the source and pinned native inputs used by the complete Manager, application SDK and consumer example. The Manager build compiles its runtime, patch tool, policy tool, property tool and providers, and packages the retained Ultra SDK and paired backend. See [Native dependencies](NATIVE_DEPENDENCIES.md) for component ownership and update procedures.

## Toolchains

| Component | Version |
| --- | --- |
| JDK | 21 |
| Android SDK | API 37.0, Build Tools 37.0.0 |
| Gradle | Repository wrapper with pinned distribution checksum |
| Python | 3.12+ and `requirements-native.txt` |
| CMake | 3.22.1 |
| Android NDK | 26.1.10909125 for runtime/patch tools; 28.2.13676358 for providers; 29.0.14206865 for the toolchain checks |
| Rust | 1.99.1 with the `aarch64-linux-android` target |

Set `ANDROID_HOME` to the Android SDK directory and use JDK 21 for Gradle. Local SDK paths can also be supplied in an untracked `local.properties`. On Windows, use `./gradlew.bat` for the commands below. On Linux/macOS, run `chmod +x gradlew` once.

```shell
python -m pip install -r requirements-native.txt
rustup toolchain install 1.99.1 --profile minimal
rustup target add --toolchain 1.99.1 aarch64-linux-android
```

Windows GNU Rust hosts also need MinGW UCRT64. Pass `-PmaplesuRustToolchain=1.99.1-x86_64-pc-windows-gnu` and `-PmaplesuMingwBin=C:/msys64/ucrt64/bin` to Gradle when using that host. An MSVC Rust host needs the corresponding Visual Studio C++ Build Tools. Gradle uses `python` by default; select an interpreter with `MAPLESU_PYTHON` or `-PmaplesuPython`.

### Windows checkout paths

Retained native SDK sources contain long relative paths. Use a short checkout directory and enable Git for Windows long paths before the initial checkout:

```powershell
git -c core.longpaths=true clone https://github.com/FengQiuFQ/MapleSU.git
git -C MapleSU config core.longpaths true
```

The first setting applies to the clone itself; the repository-local setting also covers subsequent checkouts. Other Windows tools can still impose their own path limits, so keep the checkout root short.

### Locating tools

Scripts and tests do not hard-code anyone's local directories. They locate tools through environment variables and, when a tool is missing, stop with an error that names the variable to set. The shared lookup is in `tools/native_toolchain.py`.

| Variable | Purpose |
| --- | --- |
| `ANDROID_HOME` / `ANDROID_SDK_ROOT` | Android SDK; scripts use it to find `ndk/`, `platforms/android-37.0/android.jar`, `platform-tools/adb` and CMake |
| `ANDROID_NDK_HOME` / `ANDROID_NDK_ROOT` | The NDK 26.1.10909125 used by the runtime and patch tools |
| `MAPLESU_PROVIDER_NDK` | The NDK r28c used by the providers; defaults to `<SDK>/ndk/28.2.13676358`; Gradle property `maplesuProviderNdk` |
| `JAVA_HOME` | JDK 21; when unset, `java` on `PATH` is used |
| `MAPLESU_PYTHON` | Python interpreter; Gradle property `maplesuPython` |
| `ADB`, `ANDROID_SERIAL` | The adb executable and the target device serial. Device scripts have no built-in serial |

The `portable-paths` rule of `python tools/check_architecture.py` rejects new local workspace directories, user profiles, fixed JDK or Python installation directories and device serials.

## Develop with the bundled native SDK

The default Manager build uses the public native input archive selected by `.github/release-inputs.json`. After installing the toolchains above, download and restore that archive once before building. Run these commands from the repository root.

PowerShell:

```powershell
$nativeInputs = Get-Content -LiteralPath .github/release-inputs.json -Raw | ConvertFrom-Json
New-Item -ItemType Directory -Path .build/download -Force | Out-Null
$nativeArchive = Join-Path .build/download $nativeInputs.asset
Invoke-WebRequest -Uri "https://github.com/FengQiuFQ/MapleSU/releases/download/$($nativeInputs.tag)/$($nativeInputs.asset)" -OutFile $nativeArchive
python tools/restore_release_inputs.py --archive $nativeArchive
if ($LASTEXITCODE) { exit $LASTEXITCODE }
./gradlew.bat :manager:assembleDebug
```

Bash:

```shell
native_tag=$(python -c 'import json; print(json.load(open(".github/release-inputs.json", encoding="utf-8-sig"))["tag"])')
native_asset=$(python -c 'import json; print(json.load(open(".github/release-inputs.json", encoding="utf-8-sig"))["asset"])')
mkdir -p .build/download
curl --fail --location "https://github.com/FengQiuFQ/MapleSU/releases/download/$native_tag/$native_asset" --output ".build/download/$native_asset" &&
python tools/restore_release_inputs.py --archive ".build/download/$native_asset" &&
./gradlew :manager:assembleDebug
```

The restore command verifies the archive's locked size and SHA-256 before writing. Gradle selects `.build/manager-inputs/sdk` for the Ultra archive, headers, helper, paired policy backend and build identity, and `.build/manager-inputs/normal` for the Normal JNI inputs. The same archive restores the paired `ultra-init-bridge` and `ultra-manager-claim` assets. Manager UI, application logic and client SDK changes use these selected inputs without rebuilding the native SDK. Repeat the restore when `.github/release-inputs.json` changes.

The Normal payload's L3 NativeSu JNI shim (`normal/arm64-v8a/libmaplesu_l3_su.so`) is **not** consumed. It is compiled from `manager/src/main/cpp/maplesu_su.c` on every `assembleDebug`/`assembleRelease` by the Gradle task `buildVerifiedSuShimJni` (builder `tools/build_su_jni_shim.py`), and `tools/restore_release_inputs.py` drops the archive member because a pinned archive can carry a stale build (the 2026-12 packaged-shim incident: a stale shim without the `NativeSuControl.apply` export reached the device and failed with `HOOK_SU_COMPAT_NATIVE_FAILED:UnsatisfiedLinkError`). The Gradle task `verify<Variant>PackagedSuShim` reads the shim back out of the final APK and fails the build unless it exports every symbol the C source declares and its `.text` matches the source-built reference; a hand-staged copy under `.build/manager-inputs/normal` is therefore never packaged.

Rebuild the checked-in source-built reference and verify it by hand with:

```shell
tools/build_su_client.sh
python tools/check_su_jni_shim.py \
  --shim manager/src/main/jniLibs/arm64-v8a/libmaplesu_l3_su.so \
  --reference manager/src/main/jniLibs/arm64-v8a/libmaplesu_l3_su.so
```

The Gradle gate reports the digests it enforced in `manager/build/reports/su-shim/` (`build.json`, `generated.json`, `<variant>-packaged.json`).

The [native input inventory](../release/native-inputs.json) records the other retained inputs. Updating the native SDK or its paired policy backend follows the separate [native maintenance procedure](NATIVE_DEPENDENCIES.md#update-the-policy-backend).

The Android application SDK builds from `client/`. For integration into another app, build its AAR as described [below](#build-the-application-sdk-and-example), or use the AAR uploaded by the [Build Manager workflow](ACTIONS.md#run-a-build).

## Verify native inputs

```shell
python scripts/sync-ultra-sdk-identity.py --check --manifest .build/manager-inputs/sdk/SDK-RELEASE.json --output .build/manager-inputs/sdk/SDK-IDENTITY.cmake
python tools/prepare_native_inputs.py --check
python tools/build_module_policy.py --prepare-only --offline
python third_party/kernelsu/scripts/apply_patches.py
```

The restored archive supplies the selected SDK, helper and paired policy backend; the repository retains the provider kernel images, symbols, policy payload sources and SELinux source. No research directory or private attachment is needed. `prepare_native_inputs.py` can restore the fixed BusyBox and stock provider inputs from their recorded upstream commits; `--check` verifies them without downloading.

The KernelSU patch command creates `third_party/kernelsu/applied/` from its retained source snapshot. For an existing derived tree, use `--check-only` to verify it. Module-tool builds use the retained `ksu_props` snapshot and Cargo lockfile.

## Build the complete Manager

```shell
./gradlew :manager:assembleDebug
./gradlew :manager:assembleRelease
```

The outputs are `manager/build/outputs/apk/debug/manager-debug.apk` and `manager/build/outputs/apk/release/manager-release-unsigned.apk` for an unsigned release. With release signing configured, the release output is `manager-release.apk`.

The normal build includes both operating modes and all configured providers. It verifies the SDK archive, embedded helper, policy source identity and paired backend before packaging. When updating native sources, regenerate the matching candidate artifacts and identity together using [Native dependencies](NATIVE_DEPENDENCIES.md).

For a clean build without reusing task outputs:

```shell
./gradlew clean :maplesu-client:assembleRelease :maplesu-consumer:assembleDebug :manager:assembleRelease --no-build-cache --no-configuration-cache
```

Gradle and Cargo fetch their pinned package dependencies on first use. After preparing these caches, `--offline` performs the Gradle build without repository access.

## Build the application SDK and example

```shell
./gradlew :maplesu-client:assembleRelease :maplesu-consumer:assembleDebug
```

The SDK AAR is `client/build/outputs/aar/maplesu-client-release.aar`; the example APK is `consumer/build/outputs/apk/debug/maplesu-consumer-debug.apk`. Use a project dependency or the local AAR as described in [SDK integration](SDK.md).

## Run checks

```shell
python tools/check_architecture.py
python tools/check_host.py
python -m unittest discover -s tools/tests -p "test_source_export.py"
```

Host checks compile the image and installer sources and run their transaction and format tests. Results are written to `build/host-check/`. [Testing](TESTING.md) describes Android and device checks; [Releasing](RELEASING.md) describes checks on the final source archive.

## Signing

Release signing reads `MAPLE_RELEASE_STORE_FILE`, `MAPLE_RELEASE_STORE_PASSWORD`, `MAPLE_RELEASE_KEY_ALIAS` and `MAPLE_RELEASE_KEY_PASSWORD`. Keep the keystore outside Git; [Actions](ACTIONS.md) documents the repository Secrets used by cloud builds. Independent SDK builds need no release key.

Public AOSP AVB test keys are compatibility fixtures documented in their adjacent `NOTICE`. They are separate from the Manager signing identity.
