# Local build verification (Windows PC)

Host-only recipe for this PC. Placeholders: `<REPO>`, `<HOME>`, `<SDK>`, `<JDK21>`, `<NDK26>`, `<NDK28>`, `<PY312>`. Never commit `env.ps1`, local paths, keystores or `.build/`. Host green is not device acceptance.

Toolchain: JDK 21 (Temurin); Android SDK API 37.0 + Build Tools 37.0.0; NDK 26.1.10909125 (runtime/patch tools), 28.2.13676358 (providers), 29.0.14206865 (toolchain checks only); CMake 3.22.1; Rust 1.99.1 + `aarch64-linux-android`; Python 3.12+ with `requirements-native.txt`. Extras: Git for Windows (long paths, Git Bash), Node.js, MSYS2 UCRT64 GCC/G++.

## Environment (`env.ps1`, local only)
Create `<HOME>\env.ps1`, dot-source it in every shell, never commit it:
```powershell
$env:JAVA_HOME = "<JDK21>"; $env:ANDROID_HOME = "<SDK>"; $env:ANDROID_SDK_ROOT = $env:ANDROID_HOME
$env:ANDROID_NDK_HOME = "$env:ANDROID_HOME\ndk\26.1.10909125"; $env:ANDROID_NDK_ROOT = $env:ANDROID_NDK_HOME
$env:MAPLESU_PROVIDER_NDK = "$env:ANDROID_HOME\ndk\28.2.13676358"; $env:MAPLESU_PYTHON = "<PY312>"
$env:PATH = "$env:JAVA_HOME\bin;$env:ANDROID_HOME\platform-tools;$env:ANDROID_HOME\cmdline-tools\latest\bin;$HOME\.cargo\bin;$env:PATH"
```
The bare shell does not resolve the verified toolchain. From `<REPO>`: `. $HOME\env.ps1`, then `python -m pip install -r requirements-native.txt` once.

## Inputs and Gradle
Restore the pinned Manager inputs once per `.github/release-inputs.json` change; the restore verifies the locked size and SHA-256.
```powershell
$lock = Get-Content .github/release-inputs.json -Raw | ConvertFrom-Json
Invoke-WebRequest "https://github.com/FengQiuFQ/MapleSU/releases/download/$($lock.tag)/$($lock.asset)" -OutFile ".build/download/$($lock.asset)"
python tools/restore_release_inputs.py --archive ".build/download/$($lock.asset)"

.\gradlew.bat :manager:testDebugUnitTest --no-build-cache --no-configuration-cache
.\gradlew.bat :manager:testDebugUnitTest --tests "dev.maplesu.manager.workmode.ui.WorkModeStateMachineTest"
.\gradlew.bat :maplesu-client:assembleRelease :maplesu-consumer:assembleDebug
.\gradlew.bat :manager:testReleaseUnitTest -Pandroid.onlyEnableUnitTestForTheTestedBuildType=false
```
Narrow failures with `--tests "com.maplesu.core.ui.webui.*"`. The Manager test task needs the restored native inputs; the release task runs before signing.

## Cargo checks (per feature)
`module-tools` has no features: `cargo check --manifest-path module-tools/Cargo.toml --locked`. Shark derivatives, one target dir per feature:
```powershell
$env:ANDROID_NDK_HOME = "<NDK28>"
foreach ($f in 'k61269','k61238','k61258','v2502','v2502w','v2562','cph2841','k66118','k61821p') {
  $env:CARGO_TARGET_DIR = ".build/cargo/rust-kplant-$f"
  cargo +1.99.1 check --manifest-path jailbreak-providers/shark/derived/rust-kplant/Cargo.toml --release --target aarch64-linux-android --no-default-features --features $f
}
cargo +1.99.1 check --manifest-path jailbreak-providers/shark/derived/rust-kplant-legacy/Cargo.toml --release --target aarch64-linux-android --no-default-features --features k61269
cargo +1.99.1 check --manifest-path jailbreak-providers/shark/derived/rust-k61821/Cargo.toml --release --target aarch64-linux-android
```
Only `k66118` is payload-wired; the rest are compile-only guards. Legacy `rust-toolchain.toml` asks for 1.100.0, hence `+1.99.1`. Override the linker if the snapshot `.cargo/config.toml` points at a foreign NDK.

## Python suites
```powershell
python tools/check_architecture.py
python tools/check_host.py
python -m unittest discover -s tools/tests -p "test_*.py" -v
python scripts/tests/test-module-permission-bits.py
python scripts/tests/test-installer-prepare-feedback.py --out .build/verify/installer-prepare
python scripts/tests/test-direct-install-slot-fallback.py --out .build/verify/slot-fallback
python -m unittest discover -s scripts/tests -p "test_claim_task_state.py" -v
```
`scripts/tests/` entries document inputs in `--help`; the full matrix is the `host` job in `.github/workflows/source.yml`. Missing inputs exit with a named error, never a pass.

## SHA and manifest checks
```powershell
(Get-FileHash ".build/download/$($lock.asset)" -Algorithm SHA256).Hash  # equals $lock.sha256
python scripts/sync-ultra-sdk-identity.py --check --manifest .build/manager-inputs/sdk/SDK-RELEASE.json --output .build/manager-inputs/sdk/SDK-IDENTITY.cmake
python tools/prepare_native_inputs.py --check
python tools/build_module_policy.py --prepare-only --offline
python third_party/kernelsu/scripts/apply_patches.py --check-only
python jailbreak-providers/shark/build_plants.py --check
python tools/release_audit.py --strict
```
For a delivered APK, run `scripts/verify-release-apk.py` against its release execution receipt.

## Windows-only failures
| Class | Examples | Release impact |
| --- | --- | --- |
| `PRODUCT_FAIL` | product-logic assertion | blocks |
| `WINDOWS_HOST_LIMIT` | directory fsync: `FileChannel.open(dir)` throws `AccessDeniedException` | local only; must be green on Linux CI |
| `MISSING_HOST_TOOL` | Git Bash, MSYS2 GCC/G++, Docker, mksh, root-only tests | local only; install it or run on Linux CI |
| `BLOCKED_PAYLOAD` | needs an upstream LKM payload | unverified, never a pass |

Never relax a product assertion, swallow the exception or fake durable success to make Windows green; assert the real Windows failure separately.

3 payload-dependent features cannot be checked on this PC without upstream LKMs. Record them as `BLOCKED (upstream LKM absent)`, not failed and not passed; they stay outside the local gate but are still required before claiming complete feature coverage.

## Acceptance gate
- [ ] `env.ps1` loaded: JDK 21, Rust 1.99.1, Android target installed, SDK/NDK variables correct.
- [ ] Release input archive matches the lock; restore completed; SHA/manifest checks green.
- [ ] `:manager:testDebugUnitTest` green, or every red classified and explained.
- [ ] `:maplesu-client:assembleRelease :maplesu-consumer:assembleDebug` green.
- [ ] Every Cargo feature check green.
- [ ] `check_architecture.py`, `check_host.py`, `tools/tests` and relevant `scripts/tests` green.
- [ ] `release_audit.py --strict` green on the exported source; release APK signed and verified against the same commit with APK/SDK hashes recorded.
- [ ] All `WINDOWS_HOST_LIMIT` and `MISSING_HOST_TOOL` reds green on Linux CI.
- [ ] The 3 payload-dependent features listed as blocked, not claimed; device install/SU/module/recovery checks recorded separately.
