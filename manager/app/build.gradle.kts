import com.google.protobuf.gradle.id
import groovy.json.JsonSlurper
import org.gradle.process.ExecOperations
import java.security.MessageDigest
import javax.inject.Inject

plugins {
    alias(libs.plugins.agp.app)
    alias(libs.plugins.compose.compiler)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.protobuf)
    id("kotlin-parcelize")
}

protobuf {
    protoc { artifact = libs.protobuf.protoc.get().toString() }
    generateProtoTasks {
        ofNonTest().forEach { task ->
            task.builtins {
                id("java") { option("lite") }
                id("kotlin") { option("lite") }
            }
        }
    }
}

val repoRoot: File = rootProject.projectDir.parentFile

data class UltraSdkIdentity(
    val buildId: String = "unknown",
    val sdkVersion: String = "unknown",
    val helperSize: Long = -1L,
    val sdkSha256: String = "unknown",
    val helperSha256: String = "unknown",
    val helperBuildId: String = "unknown",
    val source: String = "defaults",
)

fun parseJsonObject(file: File): Map<String, Any?>? = try {
    if (!file.isFile) null else {
        @Suppress("UNCHECKED_CAST")
        JsonSlurper().parse(file) as? Map<String, Any?>
    }
} catch (_: Throwable) {
    null
}

fun Map<String, Any?>.obj(key: String): Map<String, Any?>? =
    (this[key] as? Map<*, *>)?.entries?.associate { it.key.toString() to it.value }

fun Map<String, Any?>.text(key: String): String? =
    (this[key] as? String)?.trim()?.takeIf { it.isNotEmpty() }

fun Map<String, Any?>.num(key: String): Long? = when (val value = this[key]) {
    is Number -> value.toLong()
    is String -> value.trim().toLongOrNull()
    else -> null
}

fun javaString(value: String): String =
    "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

val ultraSdkDirectory = providers.gradleProperty("maplesuUltraSdkDirectory").orNull
    ?.let { File(it).let { f -> if (f.isAbsolute) f else repoRoot.resolve(it) } }
    ?: repoRoot.resolve("userspace/sdk")

val ultraSdkManifest = parseJsonObject(ultraSdkDirectory.resolve("SDK-RELEASE.json"))
val policyBootBackend = ultraSdkManifest?.obj("environmentPolicyBoot")?.obj("backend")
val policyBootSha256 = policyBootBackend?.text("sha256").orEmpty()
val policyBootBytes = policyBootBackend?.num("size") ?: 0L

val ultraSdkIdentity = UltraSdkIdentity(
    buildId = ultraSdkManifest?.text("sdkBuildId") ?: "unknown",
    sdkVersion = ultraSdkManifest?.text("sdkVersion") ?: "unknown",
    helperSize = ultraSdkManifest?.obj("helper")?.num("size") ?: -1L,
    sdkSha256 = ultraSdkManifest?.obj("archive")?.text("sha256") ?: "unknown",
    helperSha256 = ultraSdkManifest?.obj("helper")?.text("sha256") ?: "unknown",
    helperBuildId = ultraSdkManifest?.obj("helper")?.text("buildId") ?: "unknown",
    source = if (ultraSdkManifest != null) "userspace/sdk/SDK-RELEASE.json" else "defaults",
)

val acceptance = providers.gradleProperty("maplesuSdkAcceptanceRelease").orNull == "true"
val ultraComponentAppVersion = "5.2.1"
val ultraComponentVersionCode = 50201
val managerVersionName = providers.gradleProperty("maplesuManagerVersionName").orNull ?: ultraComponentAppVersion
val managerVersionCode = providers.gradleProperty("maplesuManagerVersionCode").orNull?.toIntOrNull()
    ?: ultraComponentVersionCode

android {
    namespace = "com.maplesu.core"
    compileSdk { version = release(37) { minorApiLevel = 0 } }
    buildToolsVersion = "37.0.0"
    ndkVersion = "26.1.10909125"
    dependenciesInfo { includeInApk = false }

    defaultConfig {
        applicationId = "dev.maplesu.manager"
        minSdk = 31
        targetSdk = 37
        versionCode = managerVersionCode
        versionName = managerVersionName
        buildConfigField("boolean", "IS_PR_BUILD",
            (providers.gradleProperty("maplesuPrBuild").orNull == "true").toString())
        ndk { abiFilters += "arm64-v8a" }
        externalNativeBuild {
            cmake {
                arguments += listOf(
                    "-DANDROID_STL=c++_static",
                    "-DCMAKE_SHARED_LINKER_FLAGS=-Wl,-z,max-page-size=16384",
                )
            }
        }
        val bundledKsuKernelVersion = run {
            val ksudSo = file("src/main/jniLibs/arm64-v8a/libksud_ksu.so")
            if (!ksudSo.isFile) 0 else {
                val marker = "MAPLESU_KSUD_BUILD_V1 version=".toByteArray(Charsets.US_ASCII)
                val bytes = ksudSo.readBytes()
                var version = 0
                outer@ for (i in 0..(bytes.size - marker.size - 1)) {
                    for (j in marker.indices) {
                        if (bytes[i + j] != marker[j]) continue@outer
                    }
                    var cursor = i + marker.size
                    var parsed = 0
                    var digits = 0
                    while (cursor < bytes.size && bytes[cursor].toInt().toChar().isDigit() && digits < 9) {
                        parsed = parsed * 10 + (bytes[cursor].toInt() - '0'.code)
                        cursor++
                        digits++
                    }
                    if (digits > 0) {
                        version = parsed
                        break
                    }
                }
                version
            }
        }
        buildConfigField("int", "BUNDLED_KSU_KERNEL_VERSION", bundledKsuKernelVersion.toString())
        buildConfigField("String", "ULTRA_SDK_BUILD_ID", javaString(ultraSdkIdentity.buildId))
        buildConfigField("String", "ULTRA_SDK_APP_VERSION", javaString(ultraComponentAppVersion))
        buildConfigField("String", "ULTRA_SDK_UPSTREAM_VERSION", javaString(ultraSdkIdentity.sdkVersion))
        buildConfigField("String", "ULTRA_SDK_VERSION", javaString(ultraSdkIdentity.sdkVersion))
        buildConfigField("long", "ULTRA_SDK_HELPER_SIZE", "${ultraSdkIdentity.helperSize}L")
        buildConfigField("String", "ULTRA_SDK_SHA256", javaString(ultraSdkIdentity.sdkSha256))
        buildConfigField("String", "ULTRA_SDK_HELPER_SHA256", javaString(ultraSdkIdentity.helperSha256))
        buildConfigField("String", "ULTRA_SDK_HELPER_BUILD_ID", javaString(ultraSdkIdentity.helperBuildId))
        buildConfigField("String", "ULTRA_POLICY_BACKEND_SHA256", javaString(policyBootSha256))
        buildConfigField("long", "ULTRA_POLICY_BACKEND_BYTES", "${policyBootBytes}L")
        buildConfigField("String", "ULTRA_SDK_IDENTITY_SOURCE", javaString(ultraSdkIdentity.source))
        testInstrumentationRunner = if (
            providers.gradleProperty("maplesuUiPresentationTests").orNull == "true" ||
            providers.gradleProperty("maplesuThemeIsolatedTests").orNull == "true"
        ) "com.maplesu.core.ui.PresentationTestRunner" else "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures {
        aidl = true
        buildConfig = true
        resValues = true
        compose = true
    }

    signingConfigs {
        val releaseStore = providers.environmentVariable("MAPLE_RELEASE_STORE_FILE").orNull
        if (!releaseStore.isNullOrBlank()) {
            create("mapleRelease") {
                storeFile = file(releaseStore)
                storePassword = providers.environmentVariable("MAPLE_RELEASE_STORE_PASSWORD").get()
                keyAlias = providers.environmentVariable("MAPLE_RELEASE_KEY_ALIAS").get()
                keyPassword = providers.environmentVariable("MAPLE_RELEASE_KEY_PASSWORD").get()
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = false
                enableV4Signing = false
            }
        }
    }

    buildTypes {
        debug {
            if (providers.gradleProperty("maplesuThemeIsolatedTests").orNull == "true") {
                applicationIdSuffix = ".themetest"
            }
        }
        release {
            signingConfigs.findByName("mapleRelease")?.let { signingConfig = it }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            testProguardFiles("proguard-android-test.pro")
        }
    }

    if (acceptance) {
        testBuildType = "release"
        buildTypes.getByName("release").proguardFiles("proguard-acceptance.pro")
    }

    androidResources {
        generateLocaleConfig = true
    }

    sourceSets["main"].java.srcDir("src/providers/java")
    sourceSets["main"].java.srcDir(repoRoot.resolve("third_party/t3-sdk/src/main/java"))
    sourceSets["main"].kotlin.srcDir("src/ksu/java")
    sourceSets["main"].kotlin.srcDir("src/providers/kotlin")
    if (providers.gradleProperty("maplesuThemeIsolatedTests").orNull == "true") {
        sourceSets["debug"].manifest.srcFile("src/themeTest/AndroidManifest.xml")
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }

    lint {
        abortOnError = true
        baseline = file("lint-baseline.xml")
    }

    packaging.dex.useLegacyPackaging = true
    packaging.jniLibs {
        useLegacyPackaging = true
        // Only retain exact bytes for binaries whose build-time SHA-256 is verified against a manifest;
        // those targets are stripped during their own build step. AGP strips all remaining JNI libs.
        keepDebugSymbols += listOf(
            "**/libmaplesu_policy_boot.so",
            "**/libdfroot.so",
            "**/libmaplesu_dirtyfrag_bootstrap.so",
            "**/libmaplesu_root_consumer.so",
            "**/libmaplesu_ghostlock_provider.so",
            "**/libmaplesu_ghostlock_extract.so",
        )
    }
}

val releaseSigningConfig = android.signingConfigs.findByName("mapleRelease")
if (acceptance && releaseSigningConfig != null) {
    androidComponents.onVariants { variant ->
        variant.androidTest?.signingConfig?.from(releaseSigningConfig)
    }
}

val androidSdk = androidComponents.sdkComponents.sdkDirectory
val toolSuffix = if (System.getProperty("os.name").startsWith("Windows")) ".exe" else ""
val pythonCommand = providers.gradleProperty("maplesuPython")
    .orElse(providers.environmentVariable("MAPLESU_PYTHON"))
    .getOrElse("python3")

// --- Native userspace & patch-engine CMake builds ----------------------------

val runtimeSource = repoRoot.resolve("userspace/runtime")
val runtimeBuild = layout.buildDirectory.dir("native/runtime")
val configureMapleSuRuntime = tasks.register<Exec>("configureMapleSuRuntime") {
    inputs.file(runtimeSource.resolve("CMakeLists.txt"))
    inputs.property("ultraSdkDirectory", ultraSdkDirectory.absolutePath)
    outputs.file(runtimeBuild.map { it.file("CMakeCache.txt") })
    doFirst {
        val sdk = androidSdk.get().asFile
        commandLine(
            sdk.resolve("cmake/3.22.1/bin/cmake$toolSuffix"),
            "-S", runtimeSource, "-B", runtimeBuild.get().asFile, "-G", "Ninja",
            "-DCMAKE_MAKE_PROGRAM=${sdk.resolve("cmake/3.22.1/bin/ninja$toolSuffix")}",
            "-DCMAKE_TOOLCHAIN_FILE=${sdk.resolve("ndk/26.1.10909125/build/cmake/android.toolchain.cmake")}",
            "-DANDROID_ABI=arm64-v8a", "-DANDROID_PLATFORM=android-31",
            "-DANDROID_STL=c++_static", "-DCMAKE_BUILD_TYPE=Release",
            "-DMAPLESU_ULTRA_SDK_DIRECTORY=${ultraSdkDirectory.absolutePath}",
        )
    }
}

val buildMapleSuRuntime = tasks.register<Exec>("buildMapleSuRuntime") {
    dependsOn(configureMapleSuRuntime)
    inputs.files(fileTree(runtimeSource) { include("src/**", "ultra/**", "CMakeLists.txt") })
    inputs.files(fileTree(ultraSdkDirectory) { include("SDK-IDENTITY.cmake", "lib/**", "include/**", "sdk/include/**") })
    outputs.files(
        runtimeBuild.map { it.file("maplesu-runtime") },
        runtimeBuild.map { it.file("maplesu-su") },
        runtimeBuild.map { it.file("libmaplesu_bootstrap.so") },
        runtimeBuild.map { it.file("libmaplesu_parasite.so") },
        runtimeBuild.map { it.file("libmaplesu_ultra_bridge.so") },
    )
    doFirst {
        commandLine(
            androidSdk.get().asFile.resolve("cmake/3.22.1/bin/cmake$toolSuffix"),
            "--build", runtimeBuild.get().asFile, "-j", "6",
        )
    }
}

val patchSource = repoRoot.resolve("kernel/ultra/patch-engine")
val patchBuild = layout.buildDirectory.dir("native/patchEngine")
val configureMapleSuPatch = tasks.register<Exec>("configureMapleSuPatch") {
    inputs.files(patchSource.resolve("CMakeLists.txt"), patchSource.resolve("upstream-sources.cmake"))
    outputs.file(patchBuild.map { it.file("CMakeCache.txt") })
    doFirst {
        val sdk = androidSdk.get().asFile
        commandLine(
            sdk.resolve("cmake/3.22.1/bin/cmake$toolSuffix"),
            "-S", patchSource, "-B", patchBuild.get().asFile, "-G", "Ninja",
            "-DCMAKE_MAKE_PROGRAM=${sdk.resolve("cmake/3.22.1/bin/ninja$toolSuffix")}",
            "-DCMAKE_TOOLCHAIN_FILE=${sdk.resolve("ndk/26.1.10909125/build/cmake/android.toolchain.cmake")}",
            "-DANDROID_ABI=arm64-v8a", "-DANDROID_PLATFORM=android-31",
            "-DANDROID_STL=c++_static", "-DCMAKE_BUILD_TYPE=Release",
        )
    }
}

val buildMapleSuPatch = tasks.register<Exec>("buildMapleSuPatch") {
    dependsOn(configureMapleSuPatch)
    inputs.files(fileTree(patchSource) { include("src/**", "upstream/**", "*.cmake", "CMakeLists.txt") })
    outputs.file(patchBuild.map { it.file("maplesu-kernel-patch") })
    doFirst {
        commandLine(
            androidSdk.get().asFile.resolve("cmake/3.22.1/bin/cmake$toolSuffix"),
            "--build", patchBuild.get().asFile, "--target", "maplesu-kernel-patch", "-j", "6",
        )
    }
}

val policySource = repoRoot.resolve("userspace/policy")
val policyBuild = layout.buildDirectory.dir("native/policy")
val policyHookBundles = providers.gradleProperty("maplesuPolicyHookBundles")
    .map { File(it).let { f -> if (f.isAbsolute) f else repoRoot.resolve(it) } }
    .getOrElse(repoRoot.resolve("userspace/runtime/ultra/policy/hook-bundles/policy-bundles.cpp"))

val configureMapleSuPolicy = tasks.register<Exec>("configureMapleSuPolicy") {
    inputs.file(policySource.resolve("CMakeLists.txt"))
    inputs.file(policyHookBundles)
    outputs.file(policyBuild.map { it.file("CMakeCache.txt") })
    doFirst {
        val sdk = androidSdk.get().asFile
        commandLine(
            sdk.resolve("cmake/3.22.1/bin/cmake$toolSuffix"),
            "-S", policySource, "-B", policyBuild.get().asFile, "-G", "Ninja",
            "-DCMAKE_MAKE_PROGRAM=${sdk.resolve("cmake/3.22.1/bin/ninja$toolSuffix")}",
            "-DCMAKE_TOOLCHAIN_FILE=${sdk.resolve("ndk/26.1.10909125/build/cmake/android.toolchain.cmake")}",
            "-DSELINUX_SOURCE=${repoRoot.resolve("third_party/libsepol").absolutePath}",
            "-DANDROID_ABI=arm64-v8a", "-DANDROID_PLATFORM=android-26",
            "-DANDROID_STL=c++_static", "-DCMAKE_BUILD_TYPE=Release",
            "-DMAPLESU_POLICY_HOOK_BUNDLE_SOURCE=${policyHookBundles.absolutePath}",
        )
    }
}

val buildModulePolicy = tasks.register<Exec>("buildModulePolicy") {
    dependsOn(configureMapleSuPolicy)
    inputs.files(fileTree(policySource) { include("src/**", "CMakeLists.txt") })
    inputs.files(fileTree(repoRoot.resolve("userspace/runtime/ultra/policy")) { include("*.h", "*.cpp") })
    inputs.files(fileTree(repoRoot.resolve("kernel/include")) { include("*.h") })
    inputs.file(policyHookBundles)
    outputs.file(policyBuild.map { it.file("maplesu-policy") })
    doFirst {
        commandLine(
            androidSdk.get().asFile.resolve("cmake/3.22.1/bin/cmake$toolSuffix"),
            "--build", policyBuild.get().asFile, "--target", "maplesu-policy", "-j", "6",
        )
    }
}

val moduleToolsProject = repoRoot.resolve("userspace/module-tools")
val moduleToolsBuild = layout.buildDirectory.dir("native/moduleTools")
val buildModuleTools = tasks.register<Exec>("buildModuleTools") {
    inputs.files(fileTree(moduleToolsProject) { include("src/**", "Cargo.toml", "Cargo.lock") })
    inputs.files(fileTree(repoRoot.resolve("third_party/ksu_props/src")) { include("**/*.rs", "**/Cargo.toml") })
    inputs.files(repoRoot.resolve("scripts/build_module_tools.py"), repoRoot.resolve("scripts/native_toolchain.py"))
    outputs.files(moduleToolsBuild.map { it.file("native/maplesu-tools") }, moduleToolsBuild.map { it.file("build.json") })
    workingDir(repoRoot)
    doFirst {
        val sdk = androidSdk.get().asFile
        val args = mutableListOf(
            pythonCommand,
            repoRoot.resolve("scripts/build_module_tools.py").absolutePath,
            "--ndk", sdk.resolve("ndk/26.1.10909125").absolutePath,
            "--output-dir", moduleToolsBuild.get().dir("native").asFile.absolutePath,
        )
        providers.gradleProperty("maplesuRustToolchain").orNull?.let { args += listOf("--host-toolchain", it) }
        providers.gradleProperty("maplesuMingwBin").orNull?.let { args += listOf("--mingw", it) }
        commandLine(args)
    }
}

abstract class PackageMapleSuRuntime : DefaultTask() {
    @get:InputFile abstract val runtimeExecutable: RegularFileProperty
    @get:InputFile abstract val suExecutable: RegularFileProperty
    @get:InputFile abstract val bootstrapLibrary: RegularFileProperty
    @get:InputFile abstract val parasiteLoaderLibrary: RegularFileProperty
    @get:InputFile abstract val patchExecutable: RegularFileProperty
    @get:InputFile abstract val policyExecutable: RegularFileProperty
    @get:Optional @get:InputFile abstract val policyBootLibrary: RegularFileProperty
    @get:InputFile abstract val moduleToolsExecutable: RegularFileProperty
    @get:InputFile abstract val ultraBridgeLibrary: RegularFileProperty
    @get:InputFile abstract val busyboxExecutable: RegularFileProperty
    @get:Optional @get:InputFile abstract val ksudExecutable: RegularFileProperty
    @get:OutputDirectory abstract val jniDirectory: DirectoryProperty

    @TaskAction fun packageExecutables() {
        val dir = jniDirectory.get().dir("arm64-v8a").asFile
        if (dir.isDirectory) dir.listFiles()?.forEach { it.delete() }
        dir.mkdirs()
        runtimeExecutable.get().asFile.copyTo(dir.resolve("libmaplesu_runtime.so"), overwrite = true)
        suExecutable.get().asFile.copyTo(dir.resolve("libmaplesu_su.so"), overwrite = true)
        bootstrapLibrary.get().asFile.copyTo(dir.resolve("libmaplesu_bootstrap.so"), overwrite = true)
        parasiteLoaderLibrary.get().asFile.copyTo(dir.resolve("libmaplesu_parasite.so"), overwrite = true)
        patchExecutable.get().asFile.copyTo(dir.resolve("libmaplesu_patch.so"), overwrite = true)
        policyExecutable.get().asFile.copyTo(dir.resolve("libmaplesu_policy.so"), overwrite = true)
        if (policyBootLibrary.isPresent) {
            policyBootLibrary.get().asFile.copyTo(dir.resolve("libmaplesu_policy_boot.so"), overwrite = true)
        }
        moduleToolsExecutable.get().asFile.copyTo(dir.resolve("libmaplesu_tools.so"), overwrite = true)
        busyboxExecutable.get().asFile.copyTo(dir.resolve("libmaplesu_busybox.so"), overwrite = true)
        ultraBridgeLibrary.get().asFile.copyTo(dir.resolve("libmaplesu_ultra_bridge.so"), overwrite = true)
        if (ksudExecutable.isPresent) {
            ksudExecutable.get().asFile.copyTo(dir.resolve("libksud.so"), overwrite = true)
        }
    }
}

val packageMapleSuRuntime = tasks.register<PackageMapleSuRuntime>("packageMapleSuRuntime") {
    dependsOn(buildMapleSuRuntime, buildMapleSuPatch, buildModulePolicy, buildModuleTools)
    runtimeExecutable.set(runtimeBuild.map { it.file("maplesu-runtime") })
    suExecutable.set(runtimeBuild.map { it.file("maplesu-su") })
    bootstrapLibrary.set(runtimeBuild.map { it.file("libmaplesu_bootstrap.so") })
    parasiteLoaderLibrary.set(runtimeBuild.map { it.file("libmaplesu_parasite.so") })
    patchExecutable.set(patchBuild.map { it.file("maplesu-kernel-patch") })
    policyExecutable.set(policyBuild.map { it.file("maplesu-policy") })
    policyBootBackend?.text("path")?.let { rel ->
        val candidate = ultraSdkDirectory.resolve(rel)
        if (candidate.isFile) policyBootLibrary.set(candidate)
    }
    moduleToolsExecutable.set(moduleToolsBuild.map { it.file("native/maplesu-tools") })
    ultraBridgeLibrary.set(runtimeBuild.map { it.file("libmaplesu_ultra_bridge.so") })
    busyboxExecutable.set(repoRoot.resolve("third_party/busybox/aarch64/busybox"))
    file("src/main/jniLibs/arm64-v8a/libksud_ksu.so").takeIf { it.isFile }?.let {
        ksudExecutable.set(it)
    }
    jniDirectory.set(layout.buildDirectory.dir("generated/maplesuRuntimeJni"))
}

// --- Kernel providers & policy sidecar packaging -----------------------------

val kernelProvidersDir = repoRoot.resolve("kernel/providers")
val providersBuildDir = layout.buildDirectory.dir("native/providers")
val providerNdk = providers.gradleProperty("maplesuProviderNdk")
    .orElse(providers.environmentVariable("MAPLESU_PROVIDER_NDK"))
    .orElse(providers.provider { androidSdk.get().asFile.resolve("ndk/28.2.13676358").absolutePath })
val providerKoVariant = providers.gradleProperty("maplesuKoVariant").getOrElse("minimal")
val providerRootCanary = providers.gradleProperty("maplesuRootCanary").map { it.toBoolean() }.getOrElse(false)

val specgenHost by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
}

val buildJailbreakProviders = tasks.register<Exec>("buildJailbreakProviders") {
    group = "providers"
    inputs.files(specgenHost)
    inputs.files(fileTree(kernelProvidersDir) {
        include("**/*.py", "**/*.c", "**/*.cpp", "**/*.h", "**/*.hpp", "**/*.cmake", "**/*.json",
            "**/*.S", "**/*.sh", "**/*.in", "**/*.rs", "**/*.toml", "**/Cargo.lock", "**/*.proto", "**/CMakeLists.txt")
        exclude("**/__pycache__/**")
    })
    inputs.files(fileTree(repoRoot.resolve("kernel/ultra/boot-sdk")), fileTree(repoRoot.resolve("kernel/ultra/policy-hook")))
    inputs.files(policyHookBundles, policyHookBundles.resolveSibling("${policyHookBundles.nameWithoutExtension}.json"))
    outputs.dir(providersBuildDir)
    workingDir(repoRoot)
    doFirst {
        val args = mutableListOf(
            pythonCommand,
            kernelProvidersDir.resolve("build.py").absolutePath,
            "--dirtyfrag-adapter",
            "--ghostlock-adapter",
            "--ko-variant", providerKoVariant,
        )
        if (providerRootCanary) args += "--root-canary"
        environment("MAPLESU_SPECGEN_JARS", specgenHost.resolve().joinToString(File.pathSeparator) { it.absolutePath })
        environment("GRADLE_USER_HOME", gradle.gradleUserHomeDir.absolutePath)
        if (System.getenv("JAVA_HOME").isNullOrBlank()) {
            environment("JAVA_HOME", System.getProperty("java.home"))
        }
        environment("MAPLESU_POLICY_HOOK_BUNDLES", policyHookBundles.absolutePath)
        environment("MAPLESU_MINGW_BIN", providers.gradleProperty("maplesuMingwBin")
            .orElse(providers.environmentVariable("MAPLESU_MINGW_BIN")).getOrElse(""))
        environment("MAPLESU_RUST_TOOLCHAIN", providers.gradleProperty("maplesuRustToolchain")
            .orElse(providers.environmentVariable("MAPLESU_RUST_TOOLCHAIN")).getOrElse(""))
        args += listOf(
            "--sdk", androidSdk.get().asFile.absolutePath,
            "--ndk-dir", providerNdk.get(),
            "--output", providersBuildDir.get().asFile.absolutePath,
        )
        commandLine(args)
    }
}

abstract class PackageJailbreakProviders : DefaultTask() {
    @get:InputFile abstract val buildReport: RegularFileProperty
    @get:Input abstract val providersPath: Property<String>
    @get:Input abstract val repoRootPath: Property<String>
    @get:Input abstract val pythonExecutable: Property<String>
    @get:OutputDirectory abstract val jniDirectory: DirectoryProperty
    @get:OutputDirectory abstract val assetsDirectory: DirectoryProperty
    @get:Inject abstract val execOperations: ExecOperations

    @TaskAction fun packageEntries() {
        jniDirectory.get().asFile.mkdirs()
        assetsDirectory.get().asFile.mkdirs()
        val manifest = assetsDirectory.get().file("maplesu-jailbreak-artifacts.json").asFile
        execOperations.exec {
            workingDir(File(repoRootPath.get()))
            commandLine(
                pythonExecutable.get(),
                File(providersPath.get(), "package.py").absolutePath,
                "--build", buildReport.get().asFile.parentFile.absolutePath,
                "--jni", jniDirectory.get().asFile.absolutePath,
                "--manifest", manifest.absolutePath,
            )
        }
    }
}

val packageJailbreakProviders = tasks.register<PackageJailbreakProviders>("packageJailbreakProviders") {
    dependsOn(buildJailbreakProviders)
    buildReport.set(providersBuildDir.map { it.file("build.json") })
    providersPath.set(kernelProvidersDir.absolutePath)
    repoRootPath.set(repoRoot.absolutePath)
    pythonExecutable.set(pythonCommand)
    jniDirectory.set(layout.buildDirectory.dir("generated/providersJni"))
    assetsDirectory.set(layout.buildDirectory.dir("generated/providersAssets"))
}

abstract class PackagePolicyHooks : DefaultTask() {
    @get:InputFile abstract val bundles: RegularFileProperty
    @get:Input abstract val contractsDir: Property<String>
    @get:Input abstract val repoRootPath: Property<String>
    @get:Input abstract val pythonExecutable: Property<String>
    @get:Input abstract val ndkDirectory: Property<String>
    @get:OutputDirectory abstract val buildDirectory: DirectoryProperty
    @get:OutputDirectory abstract val assetsDirectory: DirectoryProperty
    @get:Inject abstract val execOperations: ExecOperations

    @TaskAction fun packageEntries() {
        val root = File(repoRootPath.get())
        val args = mutableListOf(
            pythonExecutable.get(),
            root.resolve("scripts/build_policy_hooks.py").absolutePath,
            "--bundles", bundles.get().asFile.absolutePath,
            "--output", buildDirectory.get().asFile.absolutePath,
            "--assets", assetsDirectory.get().asFile.absolutePath,
            "--ndk", ndkDirectory.get(),
        )
        listOf(
            "family-6.1.json",
            "6.6.89-android15-8-g7e1f3c083cc6-abogki467167594-4k.json",
            "family-6.12.json",
        ).forEach { name ->
            args += listOf("--contract", File(contractsDir.get(), name).absolutePath)
        }
        execOperations.exec {
            workingDir(root)
            commandLine(args)
        }
    }
}

val packagePolicyHooks = tasks.register<PackagePolicyHooks>("packagePolicyHooks") {
    bundles.set(policyHookBundles.resolveSibling("${policyHookBundles.nameWithoutExtension}.json"))
    contractsDir.set(repoRoot.resolve("kernel/ultra/policy-hook/contracts").absolutePath)
    repoRootPath.set(repoRoot.absolutePath)
    inputs.files(
        repoRoot.resolve("scripts/build_policy_hooks.py"),
        fileTree(repoRoot.resolve("kernel/ultra/policy-hook")) { include("*.py", "*.c", "*.h", "*.S", "contracts/*.json") },
    )
    pythonExecutable.set(pythonCommand)
    ndkDirectory.set(providerNdk)
    buildDirectory.set(layout.buildDirectory.dir("native/policyHooks"))
    assetsDirectory.set(layout.buildDirectory.dir("generated/policyHookAssets"))
}

androidComponents.onVariants { variant ->
    variant.sources.jniLibs?.addGeneratedSourceDirectory(packageMapleSuRuntime, PackageMapleSuRuntime::jniDirectory)
    variant.sources.jniLibs?.addGeneratedSourceDirectory(packageJailbreakProviders, PackageJailbreakProviders::jniDirectory)
    variant.sources.assets?.addGeneratedSourceDirectory(packageJailbreakProviders, PackageJailbreakProviders::assetsDirectory)
    variant.sources.assets?.addGeneratedSourceDirectory(packagePolicyHooks, PackagePolicyHooks::assetsDirectory)
}

dependencies {
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
    implementation(project(":image-core"))
    implementation(project(":installer-core"))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.core.splashscreen)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation("androidx.concurrent:concurrent-futures:1.2.0")
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.navigationevent.compose)
    implementation(libs.com.github.topjohnwu.libsu.core)
    implementation(project(":libsu-service"))
    implementation(libs.com.github.topjohnwu.libsu.io)
    implementation(libs.dev.rikka.rikkax.parcelablelist)
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.commonmark)
    implementation(libs.commonmark.ext.gfm.tables)
    implementation(libs.commonmark.ext.gfm.strikethrough)
    implementation(libs.commonmark.ext.autolink)
    implementation(libs.commonmark.ext.task.list.items)
    implementation(libs.androidx.webkit)
    implementation(libs.hiddenapibypass)
    implementation(libs.miuix.ui)
    implementation(libs.miuix.icons)
    implementation(libs.miuix.nav)
    implementation(libs.miuix.preference)
    implementation(libs.miuix.blur)
    implementation(platform(libs.okhttp.bom))
    implementation(libs.okhttp)
    implementation(libs.material.kolor)
    implementation(libs.appiconloader)
    implementation(libs.commons.compress)
    implementation(libs.xz)
    implementation(libs.protobuf.kotlin.lite)
    testImplementation(libs.junit)
    testImplementation("org.json:json:20240303")
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation(project(":installer-core"))

    specgenHost("org.jetbrains.kotlin:kotlin-compiler-embeddable:${libs.versions.kotlin.get()}")
    specgenHost("org.jetbrains.kotlin:kotlin-stdlib:${libs.versions.kotlin.get()}")
    specgenHost("org.jetbrains:annotations:23.0.0")
    specgenHost("org.jetbrains.kotlinx:kotlinx-serialization-json-jvm:${libs.versions.kotlinx.serialization.get()}")
    specgenHost("org.jetbrains.kotlinx:kotlinx-serialization-core-jvm:${libs.versions.kotlinx.serialization.get()}")
    specgenHost("org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:${libs.versions.kotlinx.coroutines.get()}")
    specgenHost(libs.xz)
}

kotlin {
    compilerOptions {
        freeCompilerArgs.addAll(
            "-opt-in=androidx.compose.material3.ExperimentalMaterial3Api",
            "-opt-in=androidx.compose.material3.ExperimentalMaterial3ExpressiveApi",
        )
    }
}

tasks.withType<org.gradle.api.tasks.testing.Test>().configureEach {
    dependsOn(":image-core:testClasses")
    maxHeapSize = "2g"
    jvmArgs("-XX:MaxMetaspaceSize=1g")
    testLogging {
        events("failed")
        showExceptions = true
        showCauses = true
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.SHORT
    }
}
