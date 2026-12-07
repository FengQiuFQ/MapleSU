// UI and dependency catalog: 7kimisu dafd0a96 (GPL-3.0-or-later).
import com.android.build.api.artifact.SingleArtifact
import com.google.protobuf.gradle.id
import groovy.json.JsonSlurper
import groovy.json.JsonOutput
import org.gradle.process.ExecOperations
import javax.inject.Inject
import java.security.MessageDigest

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

// The selected source delivery supplies both Kotlin and native build identities.
// Configuration supports source-only checks; preBuild checks the selected archive identity.
data class UltraSdkIdentity(
    val buildId: String = "unknown",
    val sdkVersion: String = "unknown",
    val helperSize: Long = -1L,
    val sdkSha256: String = "unknown",
    val helperSha256: String = "unknown",
    val helperBuildId: String = "unknown",
    val source: String = "defaults",
)

fun ultraSdkJson(file: File): Map<String, Any?>? = try {
    if (!file.isFile) null else {
        @Suppress("UNCHECKED_CAST")
        JsonSlurper().parse(file) as? Map<String, Any?>
    }
} catch (t: Throwable) {
    // The build task reports a missing or malformed selected identity.
    null
}

fun Map<String, Any?>.ultraSdkObject(key: String): Map<String, Any?>? =
    (this[key] as? Map<*, *>)?.entries?.associate { it.key.toString() to it.value }

fun Map<String, Any?>.ultraSdkText(key: String): String? =
    (this[key] as? String)?.trim()?.takeIf { it.isNotEmpty() }

fun Map<String, Any?>.ultraSdkNumber(key: String): Long? = when (val value = this[key]) {
    is Number -> value.toLong()
    is String -> value.trim().toLongOrNull()
    else -> null
}

fun ultraSdkJavaString(value: String): String =
    "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

val ultraSdkDirectory = providers.gradleProperty("maplesuUltraSdkDirectory").orNull
    ?.let { rootProject.file(it) } ?: rootProject.file(".build/manager-inputs/sdk")
val ultraSdkIdentityManifest = ultraSdkJson(ultraSdkDirectory.resolve("SDK-RELEASE.json"))
val policyBootBackend = ultraSdkIdentityManifest?.ultraSdkObject("environmentPolicyBoot")?.ultraSdkObject("backend")
val policyBootExpectedSha256 = policyBootBackend?.ultraSdkText("sha256").orEmpty()
val policyBootExpectedBytes = policyBootBackend?.ultraSdkNumber("size") ?: 0L
require(policyBootBackend == null || policyBootExpectedSha256.matches(Regex("[0-9a-f]{64}")) && policyBootExpectedBytes in 64L..33_554_432L &&
    policyBootBackend.ultraSdkText("path") != null) {
    "Boot backend identity is incomplete"
}
if (providers.gradleProperty("maplesuUltraSdkDirectory").isPresent) {
    require(ultraSdkIdentityManifest != null && ultraSdkDirectory.resolve("SDK-IDENTITY.cmake").isFile) {
        "An explicit SDK directory requires its verified release and generated identity"
    }
}
val ultraSdkIdentity = UltraSdkIdentity(
    buildId = ultraSdkIdentityManifest?.ultraSdkText("sdkBuildId") ?: "unknown",
    sdkVersion = ultraSdkIdentityManifest?.ultraSdkText("sdkVersion") ?: "unknown",
    helperSize = ultraSdkIdentityManifest?.ultraSdkObject("helper")?.ultraSdkNumber("size") ?: -1L,
    sdkSha256 = ultraSdkIdentityManifest?.ultraSdkObject("archive")?.ultraSdkText("sha256") ?: "unknown",
    helperSha256 = ultraSdkIdentityManifest?.ultraSdkObject("helper")?.ultraSdkText("sha256") ?: "unknown",
    helperBuildId = ultraSdkIdentityManifest?.ultraSdkObject("helper")?.ultraSdkText("buildId") ?: "unknown",
    source = if (ultraSdkIdentityManifest != null)
        ultraSdkDirectory.resolve("SDK-RELEASE.json").relativeTo(rootProject.projectDir).invariantSeparatorsPath else "defaults",
)

// 5.0.5 验收开关：只有显式 -PmaplesuSdkAcceptanceRelease=true 才把 instrumentation 跑在
// release 变体上；默认（不加该属性）与本改动之前完全一致。
val acceptance = providers.gradleProperty("maplesuSdkAcceptanceRelease").orNull == "true"

// Component publication identity remains independent of the Manager release channel.
val ultraComponentAppVersion = "5.2.1"
val ultraComponentVersionCode = 50201
val managerVersionName = providers.gradleProperty("maplesuManagerVersionName").orNull
val managerVersionCode = providers.gradleProperty("maplesuManagerVersionCode").orNull
require((managerVersionName == null) == (managerVersionCode == null)) {
    "Manager version name and code must be supplied together"
}
require(managerVersionName == null || managerVersionName.matches(Regex("Beta-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9a-f]{8}"))) {
    "Manager prerelease version must contain its UTC date and source commit"
}
val selectedManagerVersionCode = managerVersionCode?.toIntOrNull()
require(managerVersionCode == null || selectedManagerVersionCode != null &&
    selectedManagerVersionCode in 100001..2_100_000_000) { "Invalid Manager version code" }

android {
    namespace = "com.maplesu.core"
    compileSdk { version = release(37) { minorApiLevel = 0 } }
    buildToolsVersion = "37.0.0"
    ndkVersion = "26.1.10909125"
    // Normal's kernel APK verifier accepts v2 signatures and verity padding only.
    // AGP dependency metadata adds block 0x504b4453 and prevents manager recognition.
    dependenciesInfo { includeInApk = false }
    defaultConfig {
        applicationId = "dev.maplesu.manager"
        minSdk = 31
        targetSdk = 37
        versionCode = selectedManagerVersionCode ?: ultraComponentVersionCode
        versionName = managerVersionName ?: ultraComponentAppVersion
        buildConfigField("boolean", "IS_PR_BUILD", "false")
        ndk { abiFilters += "arm64-v8a" }
        externalNativeBuild {
            cmake {
                arguments += listOf("-DANDROID_STL=c++_static",
                    "-DCMAKE_SHARED_LINKER_FLAGS=-Wl,-z,max-page-size=16384")
            }
        }
        // Values describe the selected, verified source delivery.
        buildConfigField("String", "ULTRA_SDK_BUILD_ID", ultraSdkJavaString(ultraSdkIdentity.buildId))
        buildConfigField("String", "ULTRA_SDK_APP_VERSION", ultraSdkJavaString(ultraComponentAppVersion))
        buildConfigField(
            "String", "ULTRA_SDK_UPSTREAM_VERSION", ultraSdkJavaString(ultraSdkIdentity.sdkVersion))
        buildConfigField("String", "ULTRA_SDK_VERSION", ultraSdkJavaString(ultraSdkIdentity.sdkVersion))
        buildConfigField("long", "ULTRA_SDK_HELPER_SIZE", "${ultraSdkIdentity.helperSize}L")
        buildConfigField("String", "ULTRA_SDK_SHA256", ultraSdkJavaString(ultraSdkIdentity.sdkSha256))
        buildConfigField(
            "String", "ULTRA_SDK_HELPER_SHA256", ultraSdkJavaString(ultraSdkIdentity.helperSha256))
        buildConfigField(
            "String", "ULTRA_SDK_HELPER_BUILD_ID", ultraSdkJavaString(ultraSdkIdentity.helperBuildId))
        buildConfigField("String", "ULTRA_POLICY_BACKEND_SHA256", ultraSdkJavaString(policyBootExpectedSha256))
        buildConfigField("long", "ULTRA_POLICY_BACKEND_BYTES", "${policyBootExpectedBytes}L")
        buildConfigField(
            "String", "ULTRA_SDK_IDENTITY_SOURCE", ultraSdkJavaString(ultraSdkIdentity.source))
        testInstrumentationRunner = if (providers.gradleProperty("maplesuUiPresentationTests").orNull == "true" ||
            providers.gradleProperty("maplesuThemeIsolatedTests").orNull == "true")
            "com.maplesu.core.ui.PresentationTestRunner" else "androidx.test.runner.AndroidJUnitRunner"
    }
    buildFeatures { aidl = true; buildConfig = true; resValues = true; compose = true }
    signingConfigs {
        val releaseStore = providers.environmentVariable("MAPLE_RELEASE_STORE_FILE").orNull
        if (!releaseStore.isNullOrBlank()) {
            create("mapleRelease") {
                storeFile = file(releaseStore)
                storePassword = providers.environmentVariable("MAPLE_RELEASE_STORE_PASSWORD").get()
                keyAlias = providers.environmentVariable("MAPLE_RELEASE_KEY_ALIAS").get()
                keyPassword = providers.environmentVariable("MAPLE_RELEASE_KEY_PASSWORD").get()
                // Keep the APK signing block compatible with the Normal kernel parser.
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = false
                enableV4Signing = false
            }
        }
    }
    buildTypes {
        debug {
            // Opt-in device test install: preserve the user's installed manager and backend data.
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
    // 验收模式：instrumentation 跑在 release 变体上；不加属性时保持 AGP 默认（debug）。
    if (acceptance) {
        testBuildType = "release"
        buildTypes.getByName("release").proguardFiles("proguard-acceptance.pro")
    }
    androidResources {
        generateLocaleConfig = true
        // 2026-11-01 55-asset-slim：`noCompress += "xz"` 随 `assets/boot-stock/**` 一并删除
        // （本构建 assets 里已无任何 `.xz`）。若将来重新随包 xz 资产，必须把这条加回来，
        // 否则 AAPT2 会再 deflate 一遍；**绝不能**把 "img" 加进来（104 MiB 裸镜像会直接爆体积闸门）。
    }
    // Provider, lease and artefact Java live in their own tree so the jailbreak
    // provider work stays reviewable and independent of the runtime sources.
    sourceSets["main"].java.srcDir(rootProject.file("jailbreak-providers/android/src/main/java"))
    sourceSets["main"].java.srcDir(rootProject.file("third_party/t3-sdk/src/main/java"))
    if (providers.gradleProperty("maplesuThemeIsolatedTests").orNull == "true") {
        sourceSets["debug"].manifest.srcFile("src/themeTest/AndroidManifest.xml")
    }
    // Vendored upstream Ghostlock profile-core (byte-for-byte, see
    // jailbreak-providers/ghostlock/profile-core/vendored.json): the HOCON profile
    // must be turned into the typed wire v2 document the native decoder accepts.
    sourceSets["main"].kotlin.srcDir(
        rootProject.file("jailbreak-providers/ghostlock/profile-core/src/main/kotlin"))
    // Ghostlock OTA/local inputs and offsets.conf imports. The App delegates
    // image analysis to the retained native reference; helpers are host-tested.
    sourceSets["main"].kotlin.srcDir(
        rootProject.file("jailbreak-providers/ghostlock/extractor/src/main/kotlin"))
    sourceSets["test"].java.srcDir(rootProject.file("jailbreak-providers/android/src/test/java"))
    sourceSets["test"].kotlin.srcDir(
        rootProject.file("jailbreak-providers/ghostlock/extractor/src/test/kotlin"))
    // MapleSU 双工作模式：KSU 后端独立目录（W10/W11）。D5 要求「独立 sourceSet」，
    // 但 AGP 不把任意命名的 sourceSet 编进 variant，故使用单 sourceSet
    // 多目录方案并入 main；边界由 KsuSourceIsolationTest 机器校验（目录 + import 规则）。
    sourceSets["main"].kotlin.srcDir("src/ksu/java")
    sourceSets["main"].kotlin.srcDir(rootProject.file("jailbreak-providers/maplesu-93260/src/main/kotlin"))
    // Current Normal JNI comes from CMake; retained companions have one generated source.
    sourceSets["main"].jniLibs.setSrcDirs(emptyList<String>())
    externalNativeBuild {
        cmake {
            path = rootProject.file("third_party/kernelsu/applied/manager/app/src/main/cpp/CMakeLists.txt")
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
        keepDebugSymbols += "**/libmaplesu_runtime.so"
        keepDebugSymbols += "**/libmaplesu_su.so"
        keepDebugSymbols += "**/libmaplesu_patch.so"
        keepDebugSymbols += "**/libmaplesu_policy.so"
        keepDebugSymbols += "**/libmaplesu_policy_boot.so"
        // Parasite loader (hidden mode): the host's DT_NEEDED entry resolves to these
        // exact bytes and the activation receipt records their sha256.
        keepDebugSymbols += "**/libmaplesu_parasite.so"
        // Module tool host is published by digest and symlinked at deploy time;
        // stripping it would change the bytes the deployment receipt records.
        keepDebugSymbols += "**/libmaplesu_tools.so"
        // Provider entries are digest-bound by the packaged manifest; stripping
        // them would change the bytes the App verifies at runtime.
        keepDebugSymbols += "**/libdfroot.so"
        keepDebugSymbols += "**/libmaplesu_dirtyfrag_bootstrap.so"
        keepDebugSymbols += "**/libmaplesu_root_consumer.so"
        keepDebugSymbols += "**/libmaplesu_ghostlock_provider.so"
        keepDebugSymbols += "**/libmaplesu_ghostlock_extract.so"
        // Ultra bridge: the imported SDK archive is prebuilt and its bytes are recorded in
        // runtime/maplesu-sdk/PROVENANCE.json. Stripping the bridge would change the
        // bytes the deployment receipt records, so keep them.
        keepDebugSymbols += "**/libmaplesu_ultra_bridge.so"
        // Normal JNI is compiled from the current applied source with 16KB page alignment.
        // Keep exact source-built bytes for final APK provenance verification.
        keepDebugSymbols += "**/libmaplesu_ksu.so"
        keepDebugSymbols += "**/libksud_ksu.so"
        keepDebugSymbols += "**/libadbroot.so"
    }
}

abstract class PackageNormalRetainedJni : DefaultTask() {
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val libraries: ConfigurableFileCollection
    @get:InputDirectory abstract val sourceDirectory: DirectoryProperty
    @get:OutputDirectory abstract val jniDirectory: DirectoryProperty
    @get:OutputFile abstract val provenance: RegularFileProperty

    private fun digest(file: File): String =
        MessageDigest.getInstance("SHA-256").digest(file.readBytes())
            .joinToString("") { "%02x".format(it.toInt() and 255) }

    @TaskAction fun packageLibraries() {
        val source = sourceDirectory.get().asFile
        val output = jniDirectory.get().asFile
        // The L3 NativeSu JNI shim is built from manager/src/main/cpp/maplesu_su.c
        // by buildVerifiedSuShimJni. A staged copy under the restored Normal payload
        // is a hand-maintained artifact - the 2026-12 incident packaged exactly such
        // an archived stale build, which lacked the NativeSuControl.apply export and
        // failed on device with HOOK_SU_COMPAT_NATIVE_FAILED:UnsatisfiedLinkError.
        // Refuse it explicitly rather than trusting a future edit to keep the
        // exclusion list intact.
        val stagedShim = libraries.firstOrNull { it.name == "libmaplesu_l3_su.so" }
        check(stagedShim == null) {
            "Normal payload staged libmaplesu_l3_su.so at ${stagedShim!!.absolutePath}; " +
                "the L3 JNI shim is built from manager/src/main/cpp/maplesu_su.c " +
                "(task buildVerifiedSuShimJni). Exclude the staged copy instead of packaging it."
        }
        if (output.isDirectory) output.listFiles()?.forEach { it.deleteRecursively() }
        val records = mutableListOf<Map<String, Any>>()
        libraries.forEach { library ->
            val target = output.resolve(library.relativeTo(source))
            target.parentFile.mkdirs()
            library.copyTo(target, overwrite = true)
            records += mapOf(
                "path" to library.relativeTo(source).invariantSeparatorsPath,
                "size" to library.length(),
                "sha256" to digest(library),
            )
        }
        // Digest record for the retained companions that are still packaged from the
        // pinned input archive (libksud_ksu.so today). The source-built shim is
        // recorded separately by buildVerifiedSuShimJni so the two provenances never
        // blur into "some file was copied".
        val report = mapOf(
            "schema" to "maplesu-normal-retained-jni/1",
            "sourceDirectory" to source.absolutePath,
            "sourceBuilt" to listOf(mapOf(
                "path" to "arm64-v8a/libmaplesu_l3_su.so",
                "task" to "buildVerifiedSuShimJni",
              "note" to "compiled from manager/src/main/cpp/maplesu_su.c, never copied from the payload")),
            "libraries" to records.sortedBy { it["path"] as String },
        )
        provenance.get().asFile.parentFile.mkdirs()
        provenance.get().asFile.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(report)) + "\n")
    }
}
val normalPayloadDirectory = providers.gradleProperty("maplesuNormalPayloadDirectory")
    .map { rootProject.file(it) }.getOrElse(rootProject.file(".build/manager-inputs/normal"))
val packageNormalRetainedJni = tasks.register<PackageNormalRetainedJni>("packageNormalRetainedJni") {
    sourceDirectory.set(normalPayloadDirectory)
    libraries.from(fileTree(normalPayloadDirectory) {
        include("**/*.so")
        // libmaplesu_ksu.so and libadbroot.so are compiled by the module's CMake.
        // libmaplesu_l3_su.so is compiled by buildVerifiedSuShimJni; the pinned input
        // archive carried a stale build of it, which is exactly the provenance bug
        // this exclusion fixes.
        exclude("**/libmaplesu_ksu.so", "**/libadbroot.so", "**/libmaplesu_l3_su.so")
    })
    jniDirectory.set(layout.buildDirectory.dir("generated/normalRetainedJni"))
    provenance.set(layout.buildDirectory.file("reports/normal-retained-jni/provenance.json"))
}
androidComponents.onVariants { variant ->
    variant.sources.jniLibs?.addGeneratedSourceDirectory(packageNormalRetainedJni, PackageNormalRetainedJni::jniDirectory)
}

// androidTest 签名（5.0.5 验收）：`testBuildType = "release"` 只决定测试组件按哪个变体
// 构建，装到设备上的测试 APK 还必须与受测 APK 同证书，否则安装会被
// INSTALL_FAILED_TEST_APP_SIGNATURE_MISMATCH 拒绝。AGP 对 application 模块没有
// `androidTest.signingConfig` 的 DSL 块，但 Variant API 暴露了 AndroidTest.signingConfig，
// 所以验收模式下把 release 的整份签名配置（现有 mapleRelease）复制给测试 APK。
// 没有 MAPLE_RELEASE_STORE_FILE 时不存在 mapleRelease 配置：此时不做任何改动，保持原行为
// （AGP 默认签名），失败只发生在真的缺密钥无法签 release 的时候。
val releaseSigningConfig = android.signingConfigs.findByName("mapleRelease")
if (acceptance && releaseSigningConfig != null) {
    androidComponents.onVariants { variant ->
        variant.androidTest?.signingConfig?.from(releaseSigningConfig)
    }
}

// Android executes this PIE from the package-owned nativeLibraryDir. Build the
// original userspace sources here rather than importing a research binary.
val runtimeSource = rootProject.layout.projectDirectory.dir("runtime")
val runtimeBuild = layout.buildDirectory.dir("maplesuRuntime")
val runtimeJni = layout.buildDirectory.dir("generated/maplesuRuntimeJni")
val runtimeSdk = androidComponents.sdkComponents.sdkDirectory
val runtimeToolSuffix = if (System.getProperty("os.name").startsWith("Windows")) ".exe" else ""

// --- L3 NativeSu JNI shim: a generated build input with a provenance gate -----
// The shim used to be a hand-staged file. The pinned Manager input archive ships
// normal/arm64-v8a/libmaplesu_l3_su.so, PackageNormalRetainedJni copied every .so,
// and the archived stale build (no NativeSuControl.apply export) therefore won
// over the correct source. Device effect:
//   HOOK_SU_COMPAT_NATIVE_FAILED: UnsatisfiedLinkError: No implementation found
//   for NativeSuControl.apply
// The fix has three parts, all here so they cannot drift apart:
//   1. buildVerifiedSuShimJni compiles manager/src/main/cpp/maplesu_su.c with the
//      pinned NDK clang on every packaging run and feeds jniLibs directly;
//   2. PackageNormalRetainedJni excludes (and refuses) the staged copy;
//   3. verify<Variant>PackagedSuShim reads the shim back out of the final APK and
//      fails assemble<Variant> unless it exports the source-declared JNI symbols
//      and its .text matches the source-built reference (AGP's llvm-strip only
//      drops .symtab, so .text/.dynsym are strip-invariant).
// gate implementation: tools/check_su_jni_shim.py (host-tested).
val suShimSource = rootProject.layout.projectDirectory.file("manager/src/main/cpp/maplesu_su.c")
val suShimBuilder = rootProject.layout.projectDirectory.file("tools/build_su_jni_shim.py")
val suShimChecker = rootProject.layout.projectDirectory.file("tools/check_su_jni_shim.py")
val suShimBuildDirectory = layout.buildDirectory.dir("generated/suShimJni")
val suShimReportDirectory = layout.buildDirectory.dir("reports/su-shim")
// Same NDK the jailbreak providers pin (ndk;28.2.13676358): it is the toolchain
// that produced the checked-in source-built reference
// manager/src/main/jniLibs/arm64-v8a/libmaplesu_l3_su.so and the one
// tools/build_su_client.sh defaults to, so a manual rebuild and Gradle agree.
val suShimNdk = providers.gradleProperty("maplesuSuShimNdk")
    .orElse(providers.environmentVariable("MAPLESU_SU_SHIM_NDK"))
    .orElse(providers.provider {
        runtimeSdk.get().asFile.resolve("ndk/28.2.13676358").absolutePath
    })
val suShimPython = providers.gradleProperty("maplesuPython")
    .orElse(providers.environmentVariable("MAPLESU_PYTHON")).getOrElse("python")

abstract class BuildVerifiedSuShim : DefaultTask() {
    @get:InputFile abstract val source: RegularFileProperty
    @get:InputFile abstract val builder: RegularFileProperty
    @get:InputFile abstract val checker: RegularFileProperty
    @get:Input abstract val ndkDirectory: Property<String>
    @get:Input abstract val api: Property<Int>
    @get:Input abstract val pythonExecutable: Property<String>
    @get:OutputDirectory abstract val jniDirectory: DirectoryProperty
    @get:OutputFile abstract val buildProvenance: RegularFileProperty
    @get:OutputFile abstract val verificationReport: RegularFileProperty
    @get:Inject abstract val execOperations: ExecOperations

    @TaskAction fun buildAndVerify() {
        val output = jniDirectory.get().file("arm64-v8a/libmaplesu_l3_su.so").asFile
        output.parentFile.mkdirs()
        // A failed compile must never leave a previous shim behind to be packaged.
        if (output.exists() && !output.delete()) error("cannot replace " + output.absolutePath)
        buildProvenance.get().asFile.parentFile.mkdirs()
        execOperations.exec {
            commandLine(pythonExecutable.get(), builder.get().asFile.absolutePath,
                "--source", source.get().asFile.absolutePath,
                "--ndk", ndkDirectory.get(),
                "--api", api.get().toString(),
                "--output", output.absolutePath,
                "--provenance", buildProvenance.get().asFile.absolutePath)
        }
        execOperations.exec {
            commandLine(pythonExecutable.get(), checker.get().asFile.absolutePath,
                "--shim", output.absolutePath,
                "--expected-from-source", source.get().asFile.absolutePath,
                "--report", verificationReport.get().asFile.absolutePath)
        }
    }
}

val buildVerifiedSuShim = tasks.register<BuildVerifiedSuShim>("buildVerifiedSuShimJni") {
    source.set(suShimSource)
    builder.set(suShimBuilder)
    checker.set(suShimChecker)
    ndkDirectory.set(suShimNdk.map { rootProject.file(it).absolutePath })
    api.set(21)
    pythonExecutable.set(suShimPython)
    jniDirectory.set(suShimBuildDirectory)
    buildProvenance.set(suShimReportDirectory.map { it.file("build.json") })
    verificationReport.set(suShimReportDirectory.map { it.file("generated.json") })
}

abstract class VerifyPackagedSuShim : DefaultTask() {
    /** The final APK directory; wired from SingleArtifact.APK so Gradle runs the packaging task first. */
    @get:InputDirectory abstract val apkDirectory: DirectoryProperty
    /** The source-built shim the packaged bytes must equal (strip-invariant .text). */
    @get:InputFile abstract val reference: RegularFileProperty
    @get:InputFile abstract val source: RegularFileProperty
    @get:InputFile abstract val checker: RegularFileProperty
    @get:Input abstract val pythonExecutable: Property<String>
    @get:OutputFile abstract val report: RegularFileProperty
    @get:Inject abstract val execOperations: ExecOperations

    @TaskAction fun verify() {
        val apks = apkDirectory.get().asFile.listFiles { file -> file.isFile && file.extension == "apk" }
            .orEmpty().sortedBy { it.name }
        check(apks.size == 1) {
            "expected exactly one packaged APK in ${apkDirectory.get().asFile}, found " +
                apks.joinToString { it.name }.ifEmpty { "none" }
        }
        val reportFile = report.get().asFile
        reportFile.parentFile.mkdirs()
        execOperations.exec {
            commandLine(pythonExecutable.get(), checker.get().asFile.absolutePath,
                "--apk", apks.single().absolutePath,
                "--entry", "lib/arm64-v8a/libmaplesu_l3_su.so",
                "--reference", reference.get().asFile.absolutePath,
                "--expected-from-source", source.get().asFile.absolutePath,
                "--report", reportFile.absolutePath)
        }
    }
}

androidComponents.onVariants { variant ->
    // Packaging consumes the generated shim before any .so merge/copy task runs.
    variant.sources.jniLibs?.addGeneratedSourceDirectory(buildVerifiedSuShim, BuildVerifiedSuShim::jniDirectory)
    val variantName = variant.name.replaceFirstChar { it.uppercaseChar() }
    val verifyPackaged = tasks.register<VerifyPackagedSuShim>("verify${variantName}PackagedSuShim") {
        apkDirectory.set(variant.artifacts.get(SingleArtifact.APK))
        reference.set(buildVerifiedSuShim.flatMap { it.jniDirectory.file("arm64-v8a/libmaplesu_l3_su.so") })
        dependsOn(buildVerifiedSuShim)
        source.set(suShimSource)
        checker.set(suShimChecker)
        pythonExecutable.set(suShimPython)
        report.set(suShimReportDirectory.map { it.file("${variant.name}-packaged.json") })
    }
    // toListenTo declares the APK dependency without producing another artifact.
    variant.artifacts.use(verifyPackaged).wiredWith { it.apkDirectory }.toListenTo(SingleArtifact.APK)
    // Both normal build entry points must fail if the packaged shim is not the
    // source-built one; a bare `assemble` must never be a way around the gate.
    for (lifecycle in listOf("assemble$variantName", "install$variantName")) {
        tasks.matching { it.name == lifecycle }.configureEach { dependsOn(verifyPackaged) }
    }
}

val configureMapleSuRuntime = tasks.register<Exec>("configureMapleSuRuntime") {
    inputs.file(runtimeSource.file("CMakeLists.txt"))
    inputs.property("ultraSdkDirectory", ultraSdkDirectory.absolutePath)
    inputs.file(ultraSdkDirectory.resolve("SDK-IDENTITY.cmake"))
    outputs.file(runtimeBuild.map { it.file("CMakeCache.txt") })
    doFirst {
        val sdk = runtimeSdk.get().asFile
        commandLine(
            sdk.resolve("cmake/3.22.1/bin/cmake$runtimeToolSuffix"),
            "-S", runtimeSource.asFile, "-B", runtimeBuild.get().asFile, "-G", "Ninja",
            "-DCMAKE_MAKE_PROGRAM=${sdk.resolve("cmake/3.22.1/bin/ninja$runtimeToolSuffix")}",
            "-DCMAKE_TOOLCHAIN_FILE=${sdk.resolve("ndk/26.1.10909125/build/cmake/android.toolchain.cmake")}",
            "-DANDROID_ABI=arm64-v8a", "-DANDROID_PLATFORM=android-31",
            "-DANDROID_STL=c++_static", "-DCMAKE_BUILD_TYPE=Release",
            "-DMAPLESU_ULTRA_SDK_DIRECTORY=${ultraSdkDirectory.absolutePath}",
        )
    }
}
val buildMapleSuRuntime = tasks.register<Exec>("buildMapleSuRuntime") {
    dependsOn(configureMapleSuRuntime)
    inputs.files(fileTree(runtimeSource) {
        include("src/**", "upstream/**", "CMakeLists.txt")
        // Fixed prebuilt Ultra SDK import plus the production bridge that links it.
        include("maplesu-sdk/**", "ultra/**")
        exclude("maplesu-sdk/sdk/build/**")
        // IDA analysis databases are not runtime build inputs.
        exclude("**/*.id0", "**/*.id1", "**/*.id2", "**/*.nam", "**/*.til", "**/*.i64", "**/*.i64.crash-*/**")
    })
    inputs.files(fileTree(ultraSdkDirectory) { include("SDK-IDENTITY.cmake", "SDK-RELEASE.json", "lib/**", "include/**") })
    outputs.files(runtimeBuild.map { it.file("maplesu-runtime") }, runtimeBuild.map { it.file("maplesu-su") },
        runtimeBuild.map { it.file("libmaplesu_bootstrap.so") },
        runtimeBuild.map { it.file("libmaplesu_parasite.so") },
        runtimeBuild.map { it.file("libmaplesu_ultra_bridge.so") })
    doFirst {
        commandLine(runtimeSdk.get().asFile.resolve("cmake/3.22.1/bin/cmake$runtimeToolSuffix"),
            "--build", runtimeBuild.get().asFile, "-j", "6")
    }
}
val patchSource = rootProject.layout.projectDirectory.dir("patch-engine")
val patchBuild = layout.buildDirectory.dir("maplesuPatch")
val configureMapleSuPatch = tasks.register<Exec>("configureMapleSuPatch") {
    inputs.files(patchSource.file("CMakeLists.txt"), patchSource.file("upstream-sources.cmake"))
    outputs.file(patchBuild.map { it.file("CMakeCache.txt") })
    doFirst {
        val sdk = runtimeSdk.get().asFile
        commandLine(
            sdk.resolve("cmake/3.22.1/bin/cmake$runtimeToolSuffix"),
            "-S", patchSource.asFile, "-B", patchBuild.get().asFile, "-G", "Ninja",
            "-DCMAKE_MAKE_PROGRAM=${sdk.resolve("cmake/3.22.1/bin/ninja$runtimeToolSuffix")}",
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
        commandLine(runtimeSdk.get().asFile.resolve("cmake/3.22.1/bin/cmake$runtimeToolSuffix"),
            "--build", patchBuild.get().asFile, "--target", "maplesu-kernel-patch", "-j", "6")
    }
}
val policySource = rootProject.layout.projectDirectory.dir("module-policy")
val policyBuild = policySource.dir("build/arm64-v8a")
val policyBootBundleManifest = ultraSdkIdentityManifest?.ultraSdkObject("environmentPolicyBoot")
    ?.ultraSdkObject("delivery")?.ultraSdkObject("bundleManifest")?.ultraSdkText("path")?.let { rootProject.file(it) }
val policyHookBundles = providers.gradleProperty("maplesuPolicyHookBundles")
    .map { rootProject.file(it) }
    .getOrElse(policyBootBundleManifest?.let { it.resolveSibling("${it.nameWithoutExtension}.cpp") }
        ?: rootProject.file("runtime/ultra/policy/hook-bundles/policy-bundles.cpp"))
if (policyBootBundleManifest != null) {
    val expected = ultraSdkJson(policyBootBundleManifest)?.ultraSdkText("generatedSourceSha256")
    val actual = policyHookBundles.takeIf { it.isFile }?.readBytes()?.let {
        MessageDigest.getInstance("SHA-256").digest(it).joinToString("") { byte -> "%02x".format(byte) }
    }
    require(expected != null && actual == expected) {
        "The policy tool and SDK backend require the same verified bundle"
    }
}
val buildModulePolicy = tasks.register<Exec>("buildModulePolicy") {
    inputs.files(fileTree(policySource) {
        include("src/**", "tests/**", "upstream/**", "derived/**", "CMakeLists.txt")
    })
    inputs.files(rootProject.file("tools/build_module_policy.py"), rootProject.file("tools/native_toolchain.py"))
    inputs.files(rootProject.fileTree("runtime/ultra/policy") { include("**/*.h", "**/*.cpp", "**/*.c", "**/*.S", "**/*.json", "**/Makefile") })
    inputs.files(rootProject.fileTree("jailbreak-providers/root-loader") {
        include("policy_hook_abi.h", "boot_sdk_abi.h", "selinux_hide_abi.h")
    })
    inputs.files(policyHookBundles, policyHookBundles.resolveSibling("${policyHookBundles.nameWithoutExtension}.json"))
    inputs.files(rootProject.fileTree("third_party/kernelsu/applied/uapi") { include("*.h") })
    outputs.files(policyBuild.file("maplesu-policy"), policyBuild.file("build.json"))
    // Validate the pinned checkout and retained upstream hashes on every build.
    outputs.upToDateWhen { false }
    workingDir(rootProject.projectDir)
    doFirst {
        val sdk = runtimeSdk.get().asFile
        val python = providers.gradleProperty("maplesuPython")
            .orElse(providers.environmentVariable("MAPLESU_PYTHON")).getOrElse("python")
        commandLine(python, rootProject.file("tools/build_module_policy.py"),
            "--ndk", sdk.resolve("ndk/26.1.10909125"),
            "--cmake", sdk.resolve("cmake/3.22.1/bin/cmake$runtimeToolSuffix"),
            "--offline", "--hook-bundles", policyHookBundles)
    }
}
// MapleSU module tool host, built from the pinned ksu_props attribute library.
// Shape mirrors the KSU userspace contract: one host executable, with `resetprop`
// published as a symlink to it (assets.rs:26-28) and dispatched by argv[0]
// (cli.rs:521-524). The resetprop CLI source is included from the pinned checkout
// rather than reimplemented, so flags/exit codes stay upstream.
val moduleToolsProject = rootProject.layout.projectDirectory.dir("module-tools")
val moduleToolsBuild = layout.buildDirectory.dir("moduleTools")
val buildModuleTools = tasks.register<Exec>("buildModuleTools") {
    inputs.files(fileTree(moduleToolsProject) { include("src/**", "Cargo.toml", "Cargo.lock") })
    inputs.files(fileTree(rootProject.layout.projectDirectory.dir("third_party/ksu_props")) {
        include("SOURCE.json", "src/Cargo.toml", "src/Cargo.lock", "src/crates/**/Cargo.toml", "src/crates/**/src/**",
            "src/tools/resetprop/src/**")
    })
    inputs.files(rootProject.file("tools/build_module_tools.py"), rootProject.file("tools/native_toolchain.py"))
    outputs.files(moduleToolsBuild.map { it.file("native/maplesu-tools") }, moduleToolsBuild.map { it.file("build.json") })
    // Verify the pinned checkout, the reused CLI source and the dispatch contract
    // on every build; a silent drift here would change module-visible behaviour.
    outputs.upToDateWhen { false }
    workingDir(rootProject.projectDir)
    doFirst {
        val sdk = runtimeSdk.get().asFile
        val python = providers.gradleProperty("maplesuPython")
            .orElse(providers.environmentVariable("MAPLESU_PYTHON")).getOrElse("python")
        val arguments = mutableListOf(python, rootProject.file("tools/build_module_tools.py").absolutePath,
            "--ndk", sdk.resolve("ndk/26.1.10909125").absolutePath,
            "--output-dir", moduleToolsBuild.get().dir("native").asFile.absolutePath)
        providers.gradleProperty("maplesuRustToolchain").orNull?.let { arguments += listOf("--host-toolchain", it) }
        providers.gradleProperty("maplesuMingwBin").orNull?.let { arguments += listOf("--mingw", it) }
        commandLine(arguments)
    }
}
abstract class PackageMapleSuRuntime : DefaultTask() {
    @get:InputFile abstract val runtimeExecutable: RegularFileProperty
    @get:InputFile abstract val suExecutable: RegularFileProperty
    @get:InputFile abstract val bootstrapLibrary: RegularFileProperty
    // Hidden mode: the loader that is placed next to a host app's own native libraries
    // and named by the DT_NEEDED entry the backend adds. Same bytes the injection
    // receipt records, so AGP must not strip them.
    @get:InputFile abstract val parasiteLoaderLibrary: RegularFileProperty
    @get:InputFile abstract val patchExecutable: RegularFileProperty
    @get:InputFile abstract val policyExecutable: RegularFileProperty
    @get:Optional @get:InputFile abstract val policyBootLibrary: RegularFileProperty
    @get:Input abstract val policyBootSha256: Property<String>
    @get:Input abstract val policyBootBytes: Property<Long>
    @get:InputFile abstract val moduleToolsExecutable: RegularFileProperty
    // Ultra bridge: a SHARED library that links the fixed prebuilt SDK archive. Its own
    // target in runtime/CMakeLists.txt keeps it away from every Lite target.
    @get:InputFile abstract val ultraBridgeLibrary: RegularFileProperty
    // Fixed upstream BusyBox input, pinned by SHA-256 in
    // third_party/busybox/PROVENANCE.md. It is not a MapleSU source build.
    @get:InputFile abstract val busyboxExecutable: RegularFileProperty
    @get:OutputDirectory abstract val jniDirectory: DirectoryProperty

    @TaskAction fun packageExecutable() {
        val directory = jniDirectory.get().dir("arm64-v8a").asFile
        // Clear previous outputs first: a stale entry from an earlier build would be
        // packaged alongside the current set and become a second, unintended artifact
        // on the device (for example an old standalone resetprop next to the new
        // multicall host, which is exactly the duplicate-tool case to avoid).
        if (directory.isDirectory) directory.listFiles()?.forEach { it.delete() }
        val target = jniDirectory.get().file("arm64-v8a/libmaplesu_runtime.so").asFile
        target.parentFile.mkdirs()
        runtimeExecutable.get().asFile.copyTo(target, overwrite = true)
        suExecutable.get().asFile.copyTo(jniDirectory.get().file("arm64-v8a/libmaplesu_su.so").asFile, overwrite = true)
        bootstrapLibrary.get().asFile.copyTo(jniDirectory.get().file("arm64-v8a/libmaplesu_bootstrap.so").asFile, overwrite = true)
        parasiteLoaderLibrary.get().asFile.copyTo(
            jniDirectory.get().file("arm64-v8a/libmaplesu_parasite.so").asFile, overwrite = true)
        patchExecutable.get().asFile.copyTo(jniDirectory.get().file("arm64-v8a/libmaplesu_patch.so").asFile,
            overwrite = true)
        policyExecutable.get().asFile.copyTo(jniDirectory.get().file("arm64-v8a/libmaplesu_policy.so").asFile,
            overwrite = true)
        if (policyBootLibrary.isPresent) {
            val bytes = policyBootLibrary.get().asFile.readBytes()
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
                .joinToString("") { "%02x".format(it.toInt() and 255) }
            check(bytes.size.toLong() == policyBootBytes.get() && digest == policyBootSha256.get()) {
                "Boot backend bytes differ from the helper-bound release identity"
            }
            jniDirectory.get().file("arm64-v8a/libmaplesu_policy_boot.so").asFile.writeBytes(bytes)
        }
        // One host entry; module tool names are symlinks created at deployment.
        moduleToolsExecutable.get().asFile.copyTo(jniDirectory.get().file("arm64-v8a/libmaplesu_tools.so").asFile,
            overwrite = true)
        busyboxExecutable.get().asFile.copyTo(jniDirectory.get().file("arm64-v8a/libmaplesu_busybox.so").asFile,
            overwrite = true)
        // Published in the same atomic pass: the directory was cleared above, so a second
        // parallel copy task would be wiped by this one.
        ultraBridgeLibrary.get().asFile.copyTo(jniDirectory.get().file("arm64-v8a/libmaplesu_ultra_bridge.so").asFile,
            overwrite = true)
    }
}
val packageMapleSuRuntime = tasks.register<PackageMapleSuRuntime>("packageMapleSuRuntime") {
    dependsOn(buildMapleSuRuntime, buildMapleSuPatch, buildModulePolicy, buildModuleTools)
    runtimeExecutable.set(runtimeBuild.map { it.file("maplesu-runtime") })
    suExecutable.set(runtimeBuild.map { it.file("maplesu-su") })
    bootstrapLibrary.set(runtimeBuild.map { it.file("libmaplesu_bootstrap.so") })
    parasiteLoaderLibrary.set(runtimeBuild.map { it.file("libmaplesu_parasite.so") })
    patchExecutable.set(patchBuild.map { it.file("maplesu-kernel-patch") })
    policyExecutable.set(policyBuild.file("maplesu-policy"))
    policyBootBackend?.ultraSdkText("path")?.let { policyBootLibrary.set(rootProject.file(it)) }
    policyBootSha256.set(policyBootExpectedSha256)
    policyBootBytes.set(policyBootExpectedBytes)
    moduleToolsExecutable.set(moduleToolsBuild.map { it.file("native/maplesu-tools") })
    ultraBridgeLibrary.set(runtimeBuild.map { it.file("libmaplesu_ultra_bridge.so") })
    busyboxExecutable.set(rootProject.layout.projectDirectory.file("third_party/busybox/aarch64/busybox"))
    jniDirectory.set(runtimeJni)
}
androidComponents.onVariants { variant ->
    variant.sources.jniLibs?.addGeneratedSourceDirectory(packageMapleSuRuntime, PackageMapleSuRuntime::jniDirectory)
}

// --- Jailbreak provider edge -------------------------------------------------
// Builds the retained-source provider entries offline and packages them with the
// digest manifest the App verifies before it starts an attempt. No provider is
// started here and no device is touched.
val jailbreakProviders = rootProject.layout.projectDirectory.dir("jailbreak-providers")
val jailbreakBuild = layout.buildDirectory.dir("jailbreakProviders")
val jailbreakJni = layout.buildDirectory.dir("generated/jailbreakJni")
val jailbreakAssets = layout.buildDirectory.dir("generated/jailbreakAssets")
val jailbreakManifest = layout.buildDirectory.file("generated/jailbreakManifest/maplesu-jailbreak-artifacts.json")
val jailbreakKoVariant = providers.gradleProperty("maplesuKoVariant").getOrElse("minimal")
// Step-2 canary packaging (default off). When on, the product in-kernel slot carries
// a non-ELF stub, the canary slot carries a freshly built maplesu_root.ko, and the
// canary helper is packaged as an asset the App stages 0700. A default build is
// byte-for-byte the product one.
val jailbreakRootCanary = providers.gradleProperty("maplesuRootCanary")
    .map { it.toBoolean() }.getOrElse(false)
val providerNdk = providers.gradleProperty("maplesuUltraviderNdk")
    .orElse(providers.environmentVariable("MAPLESU_PROVIDER_NDK"))
    .orElse(providers.provider { runtimeSdk.get().asFile.resolve("ndk/28.2.13676358").absolutePath })
/**
 * Explicit structural audit for jailbreak-providers/contracts/detection-baseline.json.
 * Kept separate from provider compilation so code-shape checks do not block builds.
 */
val checkProviderTracelessInvariants = tasks.register<Exec>("checkProviderTracelessInvariants") {
    group = "jailbreak"
    description = "Verifies the provider traceless invariants (snapshot, verified restore, disarm handshake)"
    inputs.files(fileTree(jailbreakProviders) {
        include("**/*.py", "**/*.c", "**/*.cpp")
        exclude("**/__pycache__/**")
    })
    outputs.upToDateWhen { false }
    workingDir(rootProject.projectDir)
    doFirst {
        val python = providers.gradleProperty("maplesuPython")
            .orElse(providers.environmentVariable("MAPLESU_PYTHON")).getOrElse("python")
        commandLine(python,
            jailbreakProviders.file("check_traceless_invariants.py").asFile.absolutePath)
    }
}

val buildJailbreakProviders = tasks.register<Exec>("buildJailbreakProviders") {
    group = "jailbreak"
    description = "Builds the pinned Ghostlock/DirtyFrag provider entries and the shared lease consumer"
    inputs.files(fileTree(jailbreakProviders) {
        include("**/*.py", "**/*.c", "**/*.cpp", "**/*.h", "**/*.hpp", "**/*.cmake", "**/*.json",
            "**/*.S", "**/*.sh", "**/*.in", "**/*.rs", "**/*.toml", "**/Cargo.lock", "**/*.proto",
            "**/CMakeLists.txt")
        exclude("**/__pycache__/**")
    })
    inputs.files(policyHookBundles, policyHookBundles.resolveSibling("${policyHookBundles.nameWithoutExtension}.json"))
    outputs.dir(jailbreakBuild)
    // Retained upstream bytes are re-verified on every build, so this task must
    // run even when its own inputs look unchanged.
    outputs.upToDateWhen { false }
    workingDir(rootProject.projectDir)
    doFirst {
        val python = providers.gradleProperty("maplesuPython")
            .orElse(providers.environmentVariable("MAPLESU_PYTHON")).getOrElse("python")
        val arguments = mutableListOf(
            python, jailbreakProviders.file("build.py").asFile.absolutePath,
            "--dirtyfrag-adapter", "--ghostlock-adapter",
            "--ko-variant", jailbreakKoVariant)
        if (jailbreakRootCanary) arguments += "--root-canary"
        environment("MAPLESU_POLICY_HOOK_BUNDLES", policyHookBundles.absolutePath)
        environment("MAPLESU_MINGW_BIN", providers.gradleProperty("maplesuMingwBin")
            .orElse(providers.environmentVariable("MAPLESU_MINGW_BIN")).getOrElse(""))
        environment("MAPLESU_RUST_TOOLCHAIN", providers.gradleProperty("maplesuRustToolchain")
            .orElse(providers.environmentVariable("MAPLESU_RUST_TOOLCHAIN"))
            .getOrElse(if (System.getProperty("os.name").startsWith("Windows")) "stable-x86_64-pc-windows-gnu" else "stable"))
        arguments += listOf("--sdk", runtimeSdk.get().asFile.absolutePath, "--ndk-dir", providerNdk.get(),
            "--output", jailbreakBuild.get().asFile.absolutePath)
        commandLine(arguments)
    }
}
abstract class PackageJailbreakProviders : DefaultTask() {
    @get:InputFile abstract val buildReport: RegularFileProperty
    @get:InputDirectory abstract val providerDirectory: DirectoryProperty
    @get:Input abstract val koVariant: Property<String>
    @get:Input abstract val pythonExecutable: Property<String>
    @get:OutputDirectory abstract val jniDirectory: DirectoryProperty
    @get:OutputDirectory abstract val assetsDirectory: DirectoryProperty
    @get:Inject abstract val execOperations: ExecOperations

    @TaskAction fun packageEntries() {
        jniDirectory.get().asFile.mkdirs()
        assetsDirectory.get().asFile.mkdirs()
        val manifest = assetsDirectory.get().file("maplesu-jailbreak-artifacts.json").asFile
        val result = execOperations.exec {
            workingDir(project.rootProject.projectDir)
            commandLine(pythonExecutable.get(),
                providerDirectory.get().file("package.py").asFile.absolutePath,
                "--build", buildReport.get().asFile.parentFile.absolutePath,
                "--jni", jniDirectory.get().asFile.absolutePath,
                "--manifest", manifest.absolutePath)
        }
        check(result.exitValue == 0) { "provider packaging failed" }
    }
}
val packageJailbreakProviders = tasks.register<PackageJailbreakProviders>("packageJailbreakProviders") {
    dependsOn(buildJailbreakProviders)
    buildReport.set(jailbreakBuild.map { it.file("build.json") })
    providerDirectory.set(jailbreakProviders)
    koVariant.set(jailbreakKoVariant)
    pythonExecutable.set(providers.gradleProperty("maplesuPython")
        .orElse(providers.environmentVariable("MAPLESU_PYTHON")).getOrElse("python"))
    jniDirectory.set(jailbreakJni)
    assetsDirectory.set(jailbreakAssets)
}
abstract class PackagePolicyHooks : DefaultTask() {
    @get:InputFile abstract val bundles: RegularFileProperty
    @get:InputDirectory abstract val sourceDirectory: DirectoryProperty
    @get:Input abstract val pythonExecutable: Property<String>
    @get:Input abstract val ndkDirectory: Property<String>
    @get:OutputDirectory abstract val buildDirectory: DirectoryProperty
    @get:OutputDirectory abstract val assetsDirectory: DirectoryProperty
    @get:Inject abstract val execOperations: ExecOperations
    @TaskAction fun packageEntries() {
        val arguments = mutableListOf(pythonExecutable.get(),
            project.rootProject.file("tools/build_policy_hook_package.py").absolutePath,
            "--bundles", bundles.get().asFile.absolutePath,
            "--output", buildDirectory.get().asFile.absolutePath,
            "--assets", assetsDirectory.get().asFile.absolutePath,
            "--ndk", ndkDirectory.get())
        listOf("family-6.1.json", "6.6.89-android15-8-g7e1f3c083cc6-abogki467167594-4k.json", "family-6.12.json")
            .forEach { arguments += listOf("--contract", sourceDirectory.file("contracts/$it").get().asFile.absolutePath) }
        val result = execOperations.exec { workingDir(project.rootProject.projectDir); commandLine(arguments) }
        check(result.exitValue == 0) { "temporary policy backend packaging failed" }
    }
}
val packagePolicyHooks = tasks.register<PackagePolicyHooks>("packagePolicyHooks") {
    bundles.set(policyHookBundles.resolveSibling("${policyHookBundles.nameWithoutExtension}.json"))
    sourceDirectory.set(jailbreakProviders.dir("root-loader"))
    inputs.files(rootProject.file("tools/build_policy_hook_package.py"))
    pythonExecutable.set(providers.gradleProperty("maplesuPython")
        .orElse(providers.environmentVariable("MAPLESU_PYTHON")).getOrElse("python"))
    ndkDirectory.set(providerNdk)
    buildDirectory.set(layout.buildDirectory.dir("policyHookBackend"))
    assetsDirectory.set(layout.buildDirectory.dir("generated/policyHookAssets"))
    outputs.upToDateWhen { false }
}
// Select a fresh claim cohort without retaining duplicate static payload assets.
abstract class PackageUltraManagerClaim : DefaultTask() {
    @get:Input abstract val appVersion: Property<String>
    @get:Input abstract val releaseVersionCode: Property<Int>
    @get:InputFiles abstract val routeInputs: ConfigurableFileCollection
    @get:Input abstract val pythonExecutable: Property<String>
    @get:Inject abstract val execOperations: ExecOperations
    @get:InputDirectory abstract val claimDirectory: DirectoryProperty
    @get:InputFile @get:Optional abstract val publicationReceipt: RegularFileProperty
    @get:InputDirectory abstract val mainAssetsDirectory: DirectoryProperty
    @get:OutputDirectory abstract val assetsDirectory: DirectoryProperty

    private fun readClaimJson(file: File): Map<String, Any?>? = try {
        if (!file.isFile) null else {
            @Suppress("UNCHECKED_CAST")
            JsonSlurper().parse(file) as? Map<String, Any?>
        }
    } catch (_: Throwable) {
        null
    }

    private fun Map<String, Any?>.claimObject(key: String): Map<String, Any?>? =
        (this[key] as? Map<*, *>)?.entries?.associate { it.key.toString() to it.value }

    private fun digest(file: File): String {
        val sha = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(65536)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                sha.update(buffer, 0, count)
            }
        }
        return sha.digest().joinToString("") { "%02x".format(it) }
    }

    private fun publicationSourceInputs(manifest: Map<String, Any?>,
        inputs: Map<String, Any?>): Map<String, String> {
        if (!publicationReceipt.isPresent) return emptyMap()
        fun objectValue(value: Any?): Map<String, Any?> =
            (value as? Map<*, *>)?.entries?.associate { it.key.toString() to it.value }
                ?: error("ULTRA_CLAIM_PUBLICATION_OBJECT")
        fun rows(value: Any?) = (value as? List<*>)?.map { objectValue(it) }
            ?: error("ULTRA_CLAIM_PUBLICATION_ROWS")
        val checked = mutableSetOf<String>()
        fun bound(value: Any?, file: File? = null): File {
            val row = objectValue(value)
            val actual = file ?: project.rootProject.file(row["path"] as? String
                ?: error("ULTRA_CLAIM_PUBLICATION_PATH"))
            val key = actual.canonicalPath + ":" + row["bytes"] + ":" + row["sha256"]
            if (checked.add(key)) check(actual.isFile &&
                actual.length() == (row["bytes"] as? Number)?.toLong() && digest(actual) == row["sha256"]) {
                "ULTRA_CLAIM_PUBLICATION_IDENTITY:${actual.path}"
            }
            return actual
        }
        fun document(value: Any?) = readClaimJson(bound(value))
            ?: error("ULTRA_CLAIM_PUBLICATION_JSON")
        val receipt = readClaimJson(publicationReceipt.get().asFile)
            ?: error("ULTRA_CLAIM_PUBLICATION_REQUIRED")
        check(receipt["schema"] == "maplesu-claim-publication-input-adoption/1" &&
            receipt["passed"] == true && receipt["rawManifestBytesPreserved"] == true &&
            receipt["rawCompilationProvenanceChanged"] == false) { "ULTRA_CLAIM_PUBLICATION_SCHEMA" }
        val manifestFile = claimDirectory.get().file("manifest.json").asFile
        bound(receipt["manifest"], manifestFile)
        bound(receipt["originalManifest"], manifestFile)
        val original = document(receipt["originalPublication"])
        check(original["schema"] == "maplesu-existing-claim-publication/1" &&
            original["inputs"] == inputs && original["moduleRoutes"] == manifest["moduleRoutes"] &&
            receipt["nativeModuleRoutes"] == manifest["moduleRoutes"] &&
            (receipt["publicationInputs"] as? Number)?.toInt() == inputs.size) {
            "ULTRA_CLAIM_PUBLICATION_RAW_BINDING"
        }
        bound(original["manifest"], manifestFile)
        val binding = document(receipt["binding"])
        check(binding["schema"] == "maplesu-native-owner-final-binding/1" &&
            binding["deltas"] == receipt["publicationOnlyDeltas"]) { "ULTRA_CLAIM_PUBLICATION_NATIVE_BINDING" }
        val deltas = rows(binding["deltas"])
        val names = setOf("Kbuild", "package.py", "legacy_direct_modpost.py",
            "legacy_cfi_contract.py", "task_profile_legacy.py")
        val expectedPaths = names.map { "runtime/ultra/boot/init-bridge/$it" }.toSet()
        check(deltas.size == expectedPaths.size && deltas.map { it["path"] }.toSet() == expectedPaths &&
            deltas.all { it["kind"] == "productionTool" }) { "ULTRA_CLAIM_PUBLICATION_DELTA_SET" }
        val consumers = rows(receipt["consumerSourceDeltas"])
        check(consumers.size == 1 && consumers.single()["path"] == "manager/build.gradle.kts") {
            "ULTRA_CLAIM_PUBLICATION_CONSUMER_SET"
        }
        bound(receipt["consumerSourceBaseline"])
        check(objectValue(consumers.single()["before"]).let { before ->
            val baseline = objectValue(receipt["consumerSourceBaseline"])
            before["bytes"] == baseline["bytes"] && before["sha256"] == baseline["sha256"]
        }) { "ULTRA_CLAIM_PUBLICATION_CONSUMER_BEFORE" }
        val current = document(binding["current"])
        val currentFiles = rows(current["files"]).associateBy { it["logicalPath"] }
        val currentTools = rows(current["tools"]).associateBy { it["path"] }
        val adopted = (deltas + consumers).associate { row ->
            val path = row["path"] as String
            val before = objectValue(row["before"])
            val after = objectValue(row["after"])
            check(inputs.entries.single { it.key.replace('\\', '/') == path }.value == before["sha256"]) {
                "ULTRA_CLAIM_PUBLICATION_BEFORE:$path"
            }
            bound(after, project.rootProject.file(path))
            if (path in expectedPaths) {
                val selected = currentFiles[path]?.get("after") ?: currentTools[path]
                check(objectValue(selected).let { it["bytes"] == after["bytes"] && it["sha256"] == after["sha256"] }) {
                    "ULTRA_CLAIM_PUBLICATION_NATIVE_SOURCE:$path"
                }
            }
            path to (after["sha256"] as String)
        }
        fun compiledSource(value: Any?, copy: File? = null) {
            val row = objectValue(value)
            val path = (row["path"] as String).replace('\\', '/')
            check(path.substringAfterLast('/') !in names + "build.gradle.kts") {
                "ULTRA_CLAIM_PUBLICATION_COMPILED_DELTA:$path"
            }
            bound(row)
            if (copy != null) bound(row, copy)
        }
        val families = rows(original["families"])
        val dependencySets = rows(receipt["rawDependencyReceipts"])
        check(families.map { it["kernel"] }.toSet() == objectValue(manifest["payloads"]).keys &&
            families.size == objectValue(manifest["payloads"]).size &&
            dependencySets.map { it["kernel"] }.toSet() == families.map { it["kernel"] }.toSet() &&
            dependencySets.size == families.size) { "ULTRA_CLAIM_PUBLICATION_FAMILY_SET" }
        families.forEach { family ->
            val compiledFile = bound(family["inputs"])
            val target = compiledFile.parentFile
            val compiled = readClaimJson(compiledFile) ?: error("ULTRA_CLAIM_PUBLICATION_COMPILED_INPUTS")
            val rawSelection = objectValue(compiled["runtimeLayoutSourceSelection"])
            val rawFreeze = document(rawSelection["identity"])
            fun normalizedSources(value: Any?) = rows(value).map { row ->
                val source = objectValue(row["after"])
                row + ("after" to (source + ("path" to project.rootProject.file(source["path"] as String).canonicalPath)))
            }
            check(normalizedSources(rawFreeze["files"]) == normalizedSources(rawSelection["files"])) {
                "ULTRA_CLAIM_PUBLICATION_RAW_FREEZE"
            }
            rows(rawFreeze["files"]).forEach { source ->
                check(inputs.entries.single { it.key.replace('\\', '/') == source["logicalPath"] }.value ==
                    objectValue(source["after"])["sha256"]) { "ULTRA_CLAIM_PUBLICATION_RAW_SOURCE" }
            }
            rows(compiled["inputs"]).forEach { source ->
                compiledSource(source["sourceIdentity"], target.resolve(source["copy"] as String))
            }
            rows(compiled["buildTools"]).forEach { compiledSource(it) }
            val dependencies = target.resolve("build-dependencies").listFiles { file -> file.extension == "json" }
                ?: error("ULTRA_CLAIM_PUBLICATION_DEPENDENCIES")
            check(dependencies.isNotEmpty()) { "ULTRA_CLAIM_PUBLICATION_DEPENDENCIES" }
            val expectedDependencies = rows(dependencySets.single { it["kernel"] == family["kernel"] }["receipts"])
            check(expectedDependencies.map { project.rootProject.file(it["path"] as String).canonicalPath }.toSet() ==
                dependencies.map { it.canonicalPath }.toSet() && expectedDependencies.size == dependencies.size) {
                "ULTRA_CLAIM_PUBLICATION_DEPENDENCY_SET"
            }
            expectedDependencies.forEach { bound(it) }
            dependencies.forEach { file ->
                val proof = readClaimJson(file) ?: error("ULTRA_CLAIM_PUBLICATION_DEPENDENCY_JSON")
                check(proof["complete"] == true) { "ULTRA_CLAIM_PUBLICATION_DEPENDENCY_INCOMPLETE" }
                for ((key, name) in mapOf("objectIdentity" to "${file.nameWithoutExtension}.o",
                    "commandIdentity" to ".${file.nameWithoutExtension}.o.cmd",
                    "workingDirectoryIdentity" to "kbuild-working-directory.txt")) bound(proof[key], target.resolve(name))
                bound(proof["sourceIdentity"], target.resolve("${file.nameWithoutExtension}.c"))
                rows(proof["dependencies"]).forEach { dependency ->
                    check((dependency["path"] as String).replace('\\', '/').substringAfterLast('/') !in names + "build.gradle.kts") {
                        "ULTRA_CLAIM_PUBLICATION_COMPILED_DELTA"
                    }
                    bound(dependency, target.resolve(dependency["archivePath"] as String))
                }
            }
        }
        objectValue(manifest["support"]).values.forEach { support ->
            rows(document(objectValue(support)["sourceInputsIdentity"])["files"]).forEach { source ->
                compiledSource(source["selectedSource"])
                compiledSource(source["compiledCopy"])
            }
        }
        return adopted
    }

    @TaskAction fun packageEntries() {
        val claim = claimDirectory.get().asFile
        val manifest = readClaimJson(claim.resolve("manifest.json"))
            ?: error("ULTRA_CLAIM_MANIFEST_REQUIRED")
        check(manifest["appVersion"] == appVersion.get() &&
            (manifest["versionCode"] as? Int) == releaseVersionCode.get()) {
            "ULTRA_CLAIM_RELEASE_VERSION_MISMATCH"
        }
        val payloads = manifest.claimObject("payloads") ?: error("ULTRA_CLAIM_PAYLOADS_REQUIRED")
        val families = setOf("android12-5.10", "android13-5.15", "android14-6.1",
            "android15-6.6", "android16-6.12", "android17-6.18")
        val moduleRoutes = manifest.claimObject("moduleRoutes")
        val expectedRaw = if (moduleRoutes == null) families else families - setOf("android12-5.10", "android13-5.15")
        check((if (moduleRoutes == null) payloads.keys.containsAll(expectedRaw) else payloads.keys == expectedRaw) &&
            payloads.keys.all { it.matches(Regex("android[0-9]+-[0-9]+\\.[0-9]+")) }) {
            "ULTRA_CLAIM_FAMILY_CLOSURE"
        }
        if (moduleRoutes != null) {
            val catalogName = if (moduleRoutes["schema"] == "maplesu-claim-module-routes/2") "catalog-kmi.json" else "catalog.json"
            val catalog = project.layout.buildDirectory.file("generated/ultraInitBridgeAssets/ultra-init-bridge/$catalogName").get().asFile
            check(catalog.isFile) { "ULTRA_CLAIM_MODULE_CATALOG_REQUIRED" }
            execOperations.exec {
                commandLine(pythonExecutable.get(), project.rootProject.file("scripts/policy_claim_routes.py").absolutePath,
                    "--claim-manifest", claim.resolve("manifest.json").absolutePath, "--catalog", catalog.absolutePath)
            }.assertNormalExitValue()
        }
        val support = manifest.claimObject("support") ?: error("ULTRA_CLAIM_SUPPORT_REQUIRED")
        check(support.keys == setOf("bootstrap", "materializer", "permissions")) {
            "ULTRA_CLAIM_SUPPORT_CLOSURE"
        }
        val expectedFiles = mutableSetOf("manifest.json")
        check((manifest["schemaVersion"] as? Number)?.toInt() in setOf(1, 2)) {
            "ULTRA_CLAIM_SCHEMA"
        }
        fun verify(relative: String, row: Any?) {
            check(relative.matches(Regex("[A-Za-z0-9._/-]+")) &&
                relative.split('/').all { it.isNotEmpty() && it != "." && it != ".." } &&
                expectedFiles.add(relative)) { "ULTRA_CLAIM_FILE_PATH:$relative" }
            val identity = (row as? Map<*, *>) ?: error("ULTRA_CLAIM_IDENTITY:$relative")
            val file = claim.resolve(relative)
            check(file.canonicalFile.toPath().startsWith(claim.canonicalFile.toPath())) {
                "ULTRA_CLAIM_FILE_PATH:$relative"
            }
            check(file.isFile && file.length() == (identity["bytes"] as? Number)?.toLong() &&
                digest(file) == identity["sha256"]) { "ULTRA_CLAIM_FILE_CHANGED:$relative" }
        }
        payloads.forEach { (family, row) ->
            verify("$family/claim.so", row)
            val descriptorRow = row as? Map<*, *> ?: error("ULTRA_CLAIM_METADATA:$family")
            if (descriptorRow.containsKey("support")) {
                val overrides = descriptorRow["support"] as? Map<*, *>
                    ?: error("ULTRA_CLAIM_SUPPORT_OVERRIDE:$family")
                check(overrides.keys == setOf("bootstrap")) { "ULTRA_CLAIM_SUPPORT_OVERRIDE:$family" }
                val bootstrap = overrides["bootstrap"] as? Map<*, *>
                    ?: error("ULTRA_CLAIM_BOOTSTRAP:$family")
                val allowed = setOf("bytes", "sha256", "entryOffset", "imports", "relocations",
                    "sourceInputsIdentity", "retirement", "bootEntryOffset", "deploymentBootEntryOffset",
                    "deploymentAnchorVersion", "deploymentBindingBytes", "deploymentConfigBytes",
                    "deploymentRecordBytes", "path", "nativeCfiPolicy", "nativeCommandIdentity",
                    "deploymentSourceBootEntryOffset", "sourceAnchorVersion", "sourceAnchorBytes",
                    "sourceBindingBytes", "sourceConfigBytes", "sourceRecordBytes")
                check(bootstrap.keys.all { it in allowed } &&
                    bootstrap["path"] == "$family/bootstrap.bin") { "ULTRA_CLAIM_BOOTSTRAP_PATH:$family" }
                if (bootstrap.containsKey("nativeCfiPolicy") || bootstrap.containsKey("nativeCommandIdentity")) {
                    val cfi = bootstrap["nativeCfiPolicy"] as? Map<*, *>
                        ?: error("ULTRA_CLAIM_BOOTSTRAP_CFI:$family")
                    val command = bootstrap["nativeCommandIdentity"] as? Map<*, *>
                        ?: error("ULTRA_CLAIM_BOOTSTRAP_COMMAND:$family")
                    check(cfi.keys == setOf("kcfiOptionPresent", "kcfiEnabled", "normalizeIntegers") &&
                        cfi.values.all { it is Boolean } && cfi["kcfiOptionPresent"] == true &&
                        cfi["kcfiEnabled"] == true && cfi["normalizeIntegers"] ==
                        (bootstrap["retirement"] as? Map<*, *>)?.get("normalizeIntegers")) {
                        "ULTRA_CLAIM_BOOTSTRAP_CFI:$family"
                    }
                    check(command.keys == setOf("path", "bytes", "sha256") &&
                        (command["path"] as? String)?.isNotBlank() == true &&
                        ((command["bytes"] as? Number)?.toLong() ?: 0L) > 0L &&
                        (command["sha256"] as? String)?.matches(Regex("[0-9a-f]{64}")) == true) {
                        "ULTRA_CLAIM_BOOTSTRAP_COMMAND:$family"
                    }
                }
                val bytes = (bootstrap["bytes"] as? Number)?.toLong() ?: 0L
                val entry = (bootstrap["entryOffset"] as? Number)?.toLong() ?: -1L
                check(bytes > 0L && entry == 0L && bootstrap["imports"] == emptyList<Any>() &&
                    (bootstrap["relocations"] as? Number)?.toInt() == 0) {
                    "ULTRA_CLAIM_BOOTSTRAP_ENTRY:$family"
                }
                val sourceFacts = mapOf("sourceAnchorVersion" to 5, "sourceAnchorBytes" to 96,
                    "sourceBindingBytes" to 56, "sourceConfigBytes" to 88, "sourceRecordBytes" to 24)
                val sourceKeys = sourceFacts.keys + "deploymentSourceBootEntryOffset"
                val materializer = support["materializer"] as? Map<*, *> ?: error("ULTRA_CLAIM_MATERIALIZER")
                val materializerFacts = mapOf("sourceProtocolVersion" to 4, "sourceHeaderBytes" to 56,
                    "sourceBytesOffset" to 52, "sourceChunkBytes" to 8)
                val materializerKeys = materializerFacts.keys + "sourceEntryOffset"
                if (sourceKeys.any(bootstrap::containsKey) || materializerKeys.any(materializer::containsKey)) {
                    val sourceEntry = bootstrap["deploymentSourceBootEntryOffset"] as? Int ?: -1
                    val materializerEntry = materializer["sourceEntryOffset"] as? Int ?: -1
                    check(sourceFacts.all { (key, value) -> bootstrap[key] == value } &&
                        materializerFacts.all { (key, value) -> materializer[key] == value } &&
                        sourceEntry >= 0 && sourceEntry % 4 == 0 && sourceEntry.toLong() + 4 <= bytes &&
                        sourceEntry != bootstrap["bootEntryOffset"] && sourceEntry != bootstrap["deploymentBootEntryOffset"] &&
                        materializerEntry > 0 && materializerEntry % 4 == 0 &&
                        materializerEntry.toLong() + 4 <= ((materializer["bytes"] as? Number)?.toLong() ?: 0L)) {
                        "ULTRA_CLAIM_SOURCE_SUPPORT:$family"
                    }
                }
                verify("$family/bootstrap.bin", bootstrap)
            }
            if ((manifest["schemaVersion"] as? Number)?.toInt() == 2) {
                val descriptor = row as? Map<*, *> ?: error("ULTRA_CLAIM_METADATA:$family")
                val encoding = descriptor["metadataEncoding"]
                check(encoding in setOf("gzip-chunks-v1", "xz-chunks-v1")) { "ULTRA_CLAIM_METADATA:$family" }
                val codec = if (encoding == "xz-chunks-v1") "xz" else "gzip"
                val chunks = descriptor["chunks"] as? List<*> ?: error("ULTRA_CLAIM_CHUNKS:$family")
                check(chunks.size in 1..8) { "ULTRA_CLAIM_CHUNKS:$family" }
                val paths = mutableSetOf<String>()
                val compressedDigest = MessageDigest.getInstance("SHA-256")
                var compressedBytes = 0L
                chunks.forEach { value ->
                    val chunk = value as? Map<*, *> ?: error("ULTRA_CLAIM_CHUNK:$family")
                    val path = chunk["path"] as? String ?: error("ULTRA_CLAIM_CHUNK_PATH:$family")
                    check(path.startsWith("$family/") && path.matches(Regex("[A-Za-z0-9._/-]+")) &&
                        path.split('/').all { it.isNotEmpty() && it != "." && it != ".." } && paths.add(path)) {
                        "ULTRA_CLAIM_CHUNK_PATH:$family"
                    }
                    val bytes = (chunk["bytes"] as? Number)?.toLong() ?: 0L
                    check(bytes in 1L..524288L) { "ULTRA_CLAIM_CHUNK_SIZE:$path" }
                    verify(path, chunk)
                    compressedBytes += bytes
                    check(compressedBytes <= 4194304L) { "ULTRA_CLAIM_METADATA_SIZE:$family" }
                    claim.resolve(path).inputStream().use { input ->
                        val buffer = ByteArray(65536)
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            compressedDigest.update(buffer, 0, count)
                        }
                    }
                }
                check(compressedBytes == (descriptor["${codec}Bytes"] as? Number)?.toLong() &&
                    compressedDigest.digest().joinToString("") { "%02x".format(it) } == descriptor["${codec}Sha256"]) {
                    "ULTRA_CLAIM_METADATA_CHANGED:$family"
                }
            }
        }
        support.forEach { (name, row) -> verify("$name.bin", row) }
        check(claim.walkTopDown().filter { it.isFile }.map {
            it.relativeTo(claim).invariantSeparatorsPath
        }.toSet() == expectedFiles) { "ULTRA_CLAIM_FILE_SET" }
        val inputs = manifest.claimObject("inputs") ?: error("ULTRA_CLAIM_SOURCES_REQUIRED")
        check(inputs.isNotEmpty()) { "ULTRA_CLAIM_SOURCES_EMPTY" }
        val publicationInputs = publicationSourceInputs(manifest, inputs)
        inputs.forEach { (path, sha) ->
            val source = project.rootProject.file(path.replace('\\', '/'))
            check(source.isFile && digest(source) == (publicationInputs[path.replace('\\', '/')] ?: sha)) {
                "ULTRA_CLAIM_SOURCE_CHANGED:$path"
            }
        }
        project.sync {
            from(mainAssetsDirectory) { exclude("ultra-manager-claim/**") }
            from(claimDirectory) { into("ultra-manager-claim") }
            into(assetsDirectory)
        }
    }
}
val ultraManagerClaimDirectory = providers.gradleProperty("maplesuUltraClaimDirectory").orNull
val packageUltraManagerClaim = tasks.register<PackageUltraManagerClaim>("packageUltraManagerClaim") {
    appVersion.set(ultraComponentAppVersion)
    releaseVersionCode.set(ultraComponentVersionCode)
    if (ultraManagerClaimDirectory != null) claimDirectory.set(rootProject.file(ultraManagerClaimDirectory))
    providers.gradleProperty("maplesuUltraClaimPublicationReceipt").orNull?.let {
        publicationReceipt.set(rootProject.file(it))
        outputs.upToDateWhen { false }
    }
    pythonExecutable.set(providers.gradleProperty("maplesuPython")
        .orElse(providers.environmentVariable("MAPLESU_PYTHON")).getOrElse("python"))
    routeInputs.from(rootProject.file("scripts/policy_claim_routes.py"),
        layout.buildDirectory.dir("generated/ultraInitBridgeAssets/ultra-init-bridge"),
        rootProject.fileTree("runtime/ultra/boot/init-bridge") { include("*.py") })
    mainAssetsDirectory.set(layout.projectDirectory.dir("src/main/assets"))
    assetsDirectory.set(layout.buildDirectory.dir("generated/selectedMainAssets"))
}
if (ultraManagerClaimDirectory != null) {
    android.sourceSets["main"].assets.setSrcDirs(emptyList<String>())
}
abstract class PackageUltraInitBridge : DefaultTask() {
    @get:InputDirectory abstract val sourceDirectory: DirectoryProperty
    @get:Input abstract val targetArguments: MapProperty<String, String>
    @get:Input abstract val catalogPlanPath: Property<String>
    @get:Input abstract val componentCatalogPlanPath: Property<String>
    @get:InputFiles abstract val targetFiles: ConfigurableFileCollection
    @get:Input abstract val pythonExecutable: Property<String>
    @get:OutputDirectory abstract val assetsDirectory: DirectoryProperty
    @get:OutputFile abstract val receiptFile: RegularFileProperty
    @get:Inject abstract val execOperations: ExecOperations

    private fun identity(file: File): Map<String, Any> {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(65536)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return mapOf("path" to file.absolutePath, "bytes" to file.length(),
            "sha256" to digest.digest().joinToString("") { "%02x".format(it) })
    }

    @TaskAction fun packageEntries() {
        val required = listOf("target-boot", "kernel-image", "kernel-build", "target-config",
            "symvers", "bridge", "handoff", "handoff-verifier", "target-identity", "target-contract")
        val selected = targetArguments.get()
        val exactBundle = selected.isNotEmpty()
        val exactCatalog = catalogPlanPath.get().isNotEmpty()
        val missing = (if (exactBundle) required.filter { selected[it].isNullOrBlank() } else emptyList()).toMutableList()
        if (!exactBundle && !exactCatalog && componentCatalogPlanPath.get().isEmpty()) {
            missing += "catalog plan or exact target inputs"
        }
        selected.filterKeys { it != "credential-symbol" }.forEach { (name, path) ->
            val file = project.rootProject.file(path)
            if (if (name == "kernel-build") !file.isDirectory else !file.isFile) missing += "$name:$path"
        }
        if (selected.containsKey("credential-file") != selected.containsKey("credential-symbol")) {
            missing += "credential-file/credential-symbol pair"
        }
        val assets = assetsDirectory.get().asFile
        val bundle = assets.resolve("ultra-init-bridge")
        val receipt = receiptFile.get().asFile
        receipt.parentFile.mkdirs()
        val result = linkedMapOf<String, Any>("schema" to "maplesu-init-bridge-package/1",
            "targetArguments" to selected, "missingInputs" to missing,
            "source" to identity(sourceDirectory.get().file("package.py").asFile),
            "status" to "MISSING_TARGET_INPUTS", "artifactQualified" to false)
        fun saveReceipt() { receipt.writeText(JsonOutput.prettyPrint(JsonOutput.toJson(result)) + "\n") }
        result["inputs"] = targetFiles.files.filter { it.isFile }.sortedBy { it.absolutePath }.map(::identity)
        saveReceipt()
        check(missing.isEmpty()) { "ULTRA_BRIDGE_TARGET_INPUTS_REQUIRED: ${missing.joinToString()}; receipt=$receipt" }
        // package.py publishes its manifest last and requires a fresh output directory.
        project.delete(bundle)
        assets.mkdirs()
        if (!exactBundle && !exactCatalog) bundle.mkdirs()
        val arguments = mutableListOf(pythonExecutable.get(),
            sourceDirectory.get().file("package.py").asFile.absolutePath)
        selected.forEach { (name, value) -> arguments += listOf("--$name",
            if (name == "credential-symbol") value else project.rootProject.file(value).absolutePath) }
        arguments += listOf("--output", bundle.absolutePath)
        if (exactBundle) result["command"] = arguments
        else result["packageMode"] = if (exactCatalog) "exact-catalog-only" else "component-catalog-only"
        result["status"] = "RUNNING"
        saveReceipt()
        val exitCode = if (exactBundle) execOperations.exec {
            workingDir(project.rootProject.projectDir)
            commandLine(arguments)
            isIgnoreExitValue = true
        }.exitValue else 0
        result["exitCode"] = exitCode
        if (exitCode == 0 && catalogPlanPath.get().isNotEmpty()) {
            val catalogArguments = listOf(pythonExecutable.get(),
                sourceDirectory.get().file("package_catalog.py").asFile.absolutePath,
                "--plan", project.rootProject.file(catalogPlanPath.get()).absolutePath,
                "--output", bundle.absolutePath) + (if (exactBundle) listOf("--append-to-default") else emptyList())
            result["catalogCommand"] = catalogArguments
            result["status"] = "CATALOG_RUNNING"
            saveReceipt()
            val catalogExecution = execOperations.exec {
                workingDir(project.rootProject.projectDir)
                commandLine(catalogArguments)
                isIgnoreExitValue = true
            }
            result["catalogExitCode"] = catalogExecution.exitValue
            if (catalogExecution.exitValue != 0) {
                result["status"] = "CATALOG_FAILED"
                saveReceipt()
                error("Ultra init bridge catalog packaging failed; receipt=$receipt")
            }
        }
        if (exitCode == 0 && componentCatalogPlanPath.get().isNotEmpty()) {
            val componentArguments = listOf(pythonExecutable.get(),
                sourceDirectory.get().file("package_catalog.py").asFile.absolutePath,
                "--plan", project.rootProject.file(componentCatalogPlanPath.get()).absolutePath,
                "--output", bundle.absolutePath, "--append-to-default")
            result["componentCatalogCommand"] = componentArguments
            result["status"] = "COMPONENT_CATALOG_RUNNING"
            saveReceipt()
            val componentExecution = execOperations.exec {
                workingDir(project.rootProject.projectDir)
                commandLine(componentArguments)
                isIgnoreExitValue = true
            }
            result["componentCatalogExitCode"] = componentExecution.exitValue
            if (componentExecution.exitValue != 0) {
                result["status"] = "COMPONENT_CATALOG_FAILED"
                saveReceipt()
                error("Ultra KMI component catalog packaging failed; receipt=$receipt")
            }
        }
        result["status"] = if (exitCode == 0) "PACKAGED" else "PACKAGE_FAILED"
        if (exitCode == 0) {
            check(bundle.resolve(if (exactBundle || exactCatalog) "manifest.json" else "catalog-kmi.json").isFile) {
                "ULTRA_BRIDGE_MANIFEST_MISSING"
            }
            result["files"] = bundle.walkTopDown().filter { it.isFile }.sortedBy { it.path }.map(::identity).toList()
        }
        saveReceipt()
        check(exitCode == 0) { "Ultra init bridge packaging failed; receipt=$receipt" }
    }
}
val ultraInitBridgeArguments = listOf("target-boot", "kernel-image", "kernel-build", "target-config", "symvers",
    "bridge", "handoff", "handoff-verifier", "target-identity", "target-contract",
    "btf", "session-abi", "task-profile-abi", "credential-file", "credential-symbol").mapNotNull { name ->
    providers.gradleProperty("maplesuInitBridge." + name).orNull?.let { name to it }
}.toMap()
val ultraInitBridgeComponentPlan = providers.gradleProperty("maplesuInitBridge.component-catalog-plan").orElse("")
val packageUltraInitBridge = tasks.register<PackageUltraInitBridge>("packageUltraInitBridge") {
    sourceDirectory.set(rootProject.layout.projectDirectory.dir("runtime/ultra/boot/init-bridge"))
    targetArguments.set(ultraInitBridgeArguments)
    catalogPlanPath.set(providers.gradleProperty("maplesuInitBridge.catalog-plan").orElse(""))
    componentCatalogPlanPath.set(ultraInitBridgeComponentPlan)
    fun catalogInputs(value: String): List<File> =
        if (value.isEmpty()) emptyList<File>() else {
            val plan = rootProject.file(value)
            check(plan.isFile) { "ULTRA_CATALOG_PLAN_MISSING:$plan" }
            val declared = JsonSlurper().parse(plan) as? Map<*, *> ?: error("ULTRA_CATALOG_PLAN_SCHEMA")
            val rowsKey = if (declared["schema"] == "maplesu-init-bridge-catalog-plan/2") "components" else "variants"
            val rows = declared[rowsKey] as? List<*> ?: error("ULTRA_CATALOG_PLAN_VARIANTS")
            val inputs = mutableListOf(plan)
            fun planFile(value: String): File = File(value).let { if (it.isAbsolute) it else File(plan.parentFile, value) }
            rows.forEach { value ->
                val row = value as? Map<*, *> ?: error("ULTRA_CATALOG_PLAN_VARIANT")
                val bundle = planFile(row["bundle"] as? String ?: error("ULTRA_CATALOG_PLAN_BUNDLE"))
                val selection = planFile(row["sourceSelection"] as? String ?: error("ULTRA_CATALOG_PLAN_SELECTION"))
                val build = planFile(row["strictBuild"] as? String ?: error("ULTRA_CATALOG_PLAN_BUILD"))
                inputs += listOf(selection, build)
                inputs += bundle.walkTopDown().filter { it.isFile }.toList()
                check(selection.isFile) { "ULTRA_CATALOG_SOURCE_SELECTION_MISSING:$selection" }
                val sources = JsonSlurper().parse(selection) as? Map<*, *> ?: error("ULTRA_CATALOG_SOURCE_SELECTION")
                (sources["inputs"] as? List<*> ?: error("ULTRA_CATALOG_SOURCE_INPUTS")).forEach { item ->
                    val selected = (item as? Map<*, *>)?.get("selected") as? Map<*, *> ?: error("ULTRA_CATALOG_SOURCE_SELECTED")
                    inputs += File(selected["path"] as? String ?: error("ULTRA_CATALOG_SOURCE_PATH"))
                }
                val manifest = JsonSlurper().parse(bundle.resolve("manifest.json")) as? Map<*, *> ?: error("ULTRA_CATALOG_MANIFEST")
                val provenance = JsonSlurper().parse(bundle.resolve(manifest["bundleSources"] as? String
                    ?: error("ULTRA_CATALOG_BUNDLE_SOURCES"))) as? Map<*, *> ?: error("ULTRA_CATALOG_BUNDLE_SOURCES")
                val original = ((provenance["inputs"] as? Map<*, *>)?.get("bridge") as? Map<*, *>)?.get("path") as? String
                    ?: error("ULTRA_CATALOG_ORIGINAL_MODULE")
                inputs += File(original)
                if (rowsKey == "components" || (manifest["schemaVersion"] as? Number)?.toInt() == 3) {
                    (provenance["inputs"] as? Map<*, *> ?: error("ULTRA_CATALOG_COMPONENT_INPUTS")).values.forEach { item ->
                        val path = (item as? Map<*, *>)?.get("path") as? String ?: error("ULTRA_CATALOG_COMPONENT_SOURCE")
                        inputs += File(path)
                    }
                }
            }
            inputs.distinctBy { it.absolutePath }
        }
    targetFiles.from(catalogPlanPath.map { catalogInputs(it) }, componentCatalogPlanPath.map { catalogInputs(it) })
    targetFiles.from(targetArguments.map { selected -> selected.filterKeys { it != "credential-symbol" }
        .flatMap { (name, path) ->
            val file = rootProject.file(path)
            if (name == "kernel-build") listOf(file.resolve(".config"), file.resolve("Module.symvers"),
                file.resolve("include/generated/utsrelease.h")) else listOf(file)
        } })
    pythonExecutable.set(providers.gradleProperty("maplesuPython")
        .orElse(providers.environmentVariable("MAPLESU_PYTHON")).getOrElse("python"))
    assetsDirectory.set(layout.buildDirectory.dir("generated/ultraInitBridgeAssets"))
    receiptFile.set(layout.buildDirectory.file("reports/ultraInitBridge/package-receipt.json"))
}
packageUltraManagerClaim.configure { dependsOn(packageUltraInitBridge) }
androidComponents.onVariants { variant ->
    if (ultraManagerClaimDirectory != null) {
        variant.sources.assets?.addGeneratedSourceDirectory(packageUltraManagerClaim,
            PackageUltraManagerClaim::assetsDirectory)
    }
    // Normal uses its embedded KMI modules; Ultra boot uses the image patcher.
    // Only the separate Ultra init_boot carrier consumes this target-specific bundle.
    // Any supplied bridge input still selects the complete, strict packaging task.
    if (ultraInitBridgeArguments.isNotEmpty() || ultraInitBridgeComponentPlan.get().isNotEmpty() ||
        providers.gradleProperty("maplesuInitBridge.catalog-plan").isPresent) {
        variant.sources.assets?.addGeneratedSourceDirectory(packageUltraInitBridge, PackageUltraInitBridge::assetsDirectory)
    }
    variant.sources.assets?.addGeneratedSourceDirectory(packagePolicyHooks, PackagePolicyHooks::assetsDirectory)
    variant.sources.jniLibs?.addGeneratedSourceDirectory(packageJailbreakProviders,
        PackageJailbreakProviders::jniDirectory)
    variant.sources.assets?.addGeneratedSourceDirectory(packageJailbreakProviders,
        PackageJailbreakProviders::assetsDirectory)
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
    // Android UI tests use 1.2.0; both tested variants must resolve the same runtime.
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
    // JVM receipt tests need real JSON behavior instead of Android's mockable stubs.
    testImplementation("org.json:json:20240303")
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation(project(":installer-core"))
}

kotlin {
    compilerOptions {
        freeCompilerArgs.addAll(
            "-opt-in=androidx.compose.material3.ExperimentalMaterial3Api",
            "-opt-in=androidx.compose.material3.ExperimentalMaterial3ExpressiveApi",
        )
    }
}

// Identity is generated from the same release manifest consumed by BuildConfig.
val verifyUltraSdkIdentity by tasks.registering(Exec::class) {
    inputs.files(rootProject.file("scripts/sync-ultra-sdk-identity.py"))
    inputs.dir(ultraSdkDirectory)
    workingDir(rootProject.projectDir)
    doFirst {
        val python = providers.gradleProperty("maplesuPython")
            .orElse(providers.environmentVariable("MAPLESU_PYTHON")).getOrElse("python")
        commandLine(python, rootProject.file("scripts/sync-ultra-sdk-identity.py"), "--check",
            "--manifest", ultraSdkDirectory.resolve("SDK-RELEASE.json"),
            "--output", ultraSdkDirectory.resolve("SDK-IDENTITY.cmake"))
    }
}
tasks.named("preBuild") { dependsOn(verifyUltraSdkIdentity) }

// Real-kernel generator regressions (e.g. the vivo 6.12.58 cave-allocation case) hold a ~41 MB
// Image plus its decoded copies, so the forked unit-test JVM needs more than the default heap.
tasks.withType<org.gradle.api.tasks.testing.Test>().configureEach {
    maxHeapSize = "2g"
    jvmArgs("-XX:MaxMetaspaceSize=1g")
}
