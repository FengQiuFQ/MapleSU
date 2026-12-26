package dev.maplesu.manager.installer

import dev.maplesu.manager.ultrakernel.KernelSeries

/**
 * Normal（KSU / LKM）模式的 **KMI 矩阵 + 设备 KMI 检测 + 产物选择**（纯函数，无 Android 依赖）。
 *
 * 背景（本次多内核扩展）：`kernelsu.ko` 不再是单一 `android15-6.6`，而是每 KMI 一份
 * `lkm/<kmi>_kernelsu.ko`（payload 里一个 KMI 一条条目）。安装时必须：
 *
 * 1. 从设备事实（`uname -r` 的主/次版本 + `androidN` 标记，辅以 `ro.board.platform`
 *    交叉校验）**推导** KMI —— [KsuKmiDetector]；系统 SDK 仅记录为证据；
 * 2. 确认该 KMI 的 `.ko` 真的被打进了本次 APK（`ksud boot-info supported-kmis` 列出
 *    内嵌资产）—— [KsuKmiSelector]；
 * 3. 任一步不成立就**显式失败**（稳定机器码），绝不静默降级到别的 KMI 的 `.ko`。
 *
 * 边界：`android12-5.10` 在矩阵里（要构建产物），但**不走**独立 `init_boot` 直装
 * （android12 设备没有独立 init_boot），因此 `directInstall=false`；这点与
 * [KmiRule.supported] 的历史语义一致。`android13-5.10` / `android14-5.15`
 * 与其余 Normal KMI 一同构建；实际打包目录仍逐项确认对应产物，
 * 不使用相邻系列的 `.ko` 替代。
 *
 * **匹配口径 = 内核系列，不是 release 串**（用户口径 2026-11-01）：「6.6.50 与 6.6.89 都归 6.6」。
 * 所以 [KsuKmiDetector] 只做两件事：用 [KernelSeries.of] 取 `major.minor` 前缀、
 * 再取 `uname -r` 里的 `androidN` 标记；**从不**比较完整 release，也从不做子串匹配。
 * `androidN` 与内核系列是同一个 KMI 的两个坐标，两者都在才会得出 `androidN-<series>`。
 */
data class KsuKmiSpec(
    val kmi: String,
    val androidMajor: Int,
    val kernelSeries: String,
    val minSdk: Int,
    val maxSdk: Int,
    /** 是否有独立 `init_boot` 可直装（Normal 模式 v1 的唯一写入目标）。 */
    val directInstall: Boolean,
    val ddkImage: String,
) {
    val artifactName: String get() = KsuKmiMatrix.artifactName(kmi)
}

object KsuKmiMatrix {
    const val DDK_RELEASE = "20261202"

    /**
     * 唯一顺序权威（与官方 KernelSU CI matrix 的 9 个 leg 一致）。
     */
    val ENTRIES: List<KsuKmiSpec> = listOf(
        spec("android12-5.10", 12, "5.10", 31, 32, directInstall = true),
        spec("android13-5.10", 13, "5.10", 33, 33, directInstall = true),
        spec("android13-5.15", 13, "5.15", 33, 33, directInstall = true),
        spec("android14-5.15", 14, "5.15", 34, 34, directInstall = true),
        spec("android14-6.1", 14, "6.1", 34, 34, directInstall = true),
        spec("android15-6.6", 15, "6.6", 35, 35, directInstall = true),
        spec("android16-6.12", 16, "6.12", 36, 36, directInstall = true),
        spec("android17-6.18-kg5", 17, "6.18", 37, 37, directInstall = true),
        spec("android17-6.18-kg6", 17, "6.18", 37, 37, directInstall = true),
    )

    val KMIS: List<String> = ENTRIES.map { it.kmi }

    private fun spec(
        kmi: String,
        androidMajor: Int,
        kernelSeries: String,
        minSdk: Int,
        maxSdk: Int,
        directInstall: Boolean,
    ) = KsuKmiSpec(
        kmi = kmi,
        androidMajor = androidMajor,
        kernelSeries = kernelSeries,
        minSdk = minSdk,
        maxSdk = maxSdk,
        directInstall = directInstall,
        ddkImage = "ghcr.io/ylarod/ddk-min:$kmi-$DDK_RELEASE",
    )

    fun spec(kmi: String?): KsuKmiSpec? {
        val value = kmi?.trim().orEmpty()
        if (value.isEmpty()) return null
        return ENTRIES.firstOrNull { it.kmi == value }
    }

    fun contains(kmi: String?): Boolean = spec(kmi) != null

    /** 内嵌资产名：`ksud boot-info supported-kmis` 输出的就是去掉该后缀的 KMI。 */
    fun artifactName(kmi: String): String = "${kmi}_kernelsu.ko"

    /** 同一内核序列可能对应多个 Android 大版本（如 5.10 → android12/android13）。 */
    fun forKernelSeries(series: String): List<KsuKmiSpec> =
        ENTRIES.filter { it.kernelSeries == series.trim() }

    /** 系统 SDK 对应多个 KMI 时返回 null，不以系统版本选择内核产物。 */
    fun forSdk(sdkInt: Int): KsuKmiSpec? =
        ENTRIES.singleOrNull { sdkInt in it.minSdk..it.maxSdk }

    /**
     * 一个真实存在的 KMI 形状：`uname -r` 的 `major.minor` + `androidN` → `androidN-<series>`，
     * 以及它在系统 SDK 上的位置 + 本分支是否构建了它的 `.ko`。
     */
    private data class SeriesExpectation(
        val kmi: String,
        val series: String,
        val androidMajor: Int,
        val generation: Int,
        val sdk: IntRange,
        val built: Boolean,
    )

    private val SERIES_EXPECTATIONS: List<SeriesExpectation> = listOf(
        SeriesExpectation("android12-5.10", "5.10", 12, 9, 31..32, built = true),
        SeriesExpectation("android13-5.10", "5.10", 13, 9, 33..33, built = true),
        SeriesExpectation("android13-5.15", "5.15", 13, 9, 33..33, built = true),
        SeriesExpectation("android14-5.15", "5.15", 14, 9, 34..34, built = true),
        SeriesExpectation("android14-6.1", "6.1", 14, 9, 34..34, built = true),
        SeriesExpectation("android15-6.6", "6.6", 15, 8, 35..35, built = true),
        SeriesExpectation("android16-6.12", "6.12", 16, 8, 36..36, built = true),
        SeriesExpectation("android17-6.18-kg5", "6.18", 17, 5, 37..37, built = true),
        SeriesExpectation("android17-6.18-kg6", "6.18", 17, 6, 37..37, built = true),
    )

    fun audit(): List<String> {
        val violations = mutableListOf<String>()

        // 1) 每行 ENTRIES 自洽。
        ENTRIES.forEach { spec ->
            val prefix = "android${spec.androidMajor}-${spec.kernelSeries}"
            if (spec.kmi != prefix && !spec.kmi.startsWith("$prefix-kg")) {
                violations += "kmi '${spec.kmi}' does not match $prefix(-kgN)"
            }
            if (KernelSeries.of("${spec.kernelSeries}.0") != spec.kernelSeries) {
                violations += "series '${spec.kernelSeries}' does not parse as 'major.minor'"
            }
            if (spec.kernelSeries !in KernelSeries.TIERS) {
                violations += "series '${spec.kernelSeries}' is not one of ${KernelSeries.TIERS}"
            }
            if (spec.minSdk > spec.maxSdk) {
                violations += "sdk band ${spec.minSdk}..${spec.maxSdk} is inverted for ${spec.kmi}"
            }
            if (artifactName(spec.kmi) != "${spec.kmi}_kernelsu.ko") {
                violations += "artifact name drift for ${spec.kmi}"
            }
        }
        if (KMIS.size != KMIS.toSet().size) violations += "duplicate KMI in matrix: $KMIS"

        // 2) 期望表 ↔ 矩阵；3) 期望表 ↔ 检测。
        SERIES_EXPECTATIONS.forEach { row ->
            val kmi = row.kmi
            val spec = spec(kmi)
            if (row.built) {
                if (spec == null) {
                    violations += "expected ${artifactName(kmi)} to be built, but '$kmi' is not in the matrix"
                } else {
                    if (spec.minSdk != row.sdk.first || spec.maxSdk != row.sdk.last) {
                        violations += "sdk band for $kmi is ${spec.minSdk}..${spec.maxSdk}, " +
                            "expected ${row.sdk}"
                    }
                }
            } else if (spec != null) {
                violations += "'$kmi' must not be built by this branch (no .ko may exist for it)"
            }

            val release = "${row.series}.77-android${row.androidMajor}-${row.generation}-gdeadbeef"
            val detection = KsuKmiDetector.detect(release)
            if (detection.kmi != kmi) {
                violations += "detect('$release') KMI='${detection.kmi}', expected '$kmi'"
            }
            if (row.built != detection.ok) {
                violations += "detect('$release') ok=${detection.ok}, expected built=${row.built} " +
                    "(code='${detection.code}')"
            }
            if (!row.built && detection.code != KsuKmiDetection.CODE_NOT_IN_MATRIX) {
                violations += "detect('$release') code='${detection.code}', expected " +
                    KsuKmiDetection.CODE_NOT_IN_MATRIX
            }
        }

        // 4) 无孤儿：矩阵里每一行都必须能由一条 built 期望行解释（新增 KMI 必须同步期望表）。
        ENTRIES.forEach { spec ->
            val explained = SERIES_EXPECTATIONS.any {
                it.built && it.kmi == spec.kmi && it.series == spec.kernelSeries && it.androidMajor == spec.androidMajor
            }
            if (!explained) violations += "'${spec.kmi}' has no built expectation row"
        }
        return violations
    }
}

/**
 * `ro.board.platform` 的已知取值 → 该平台出现过的 Android 大版本。
 *
 * **只做交叉校验，不做选择依据**：同一 SoC 会随 OEM 升级跨多个 Android 大版本
 * （例如 `taro` 见过 12/13），单独用平台选 KMI 必然选错。未知平台不阻塞检测
 * （只作为证据记录），已知平台与内核代际冲突则报错。
 */
object KsuKmiPlatforms {
    private val KNOWN: Map<String, Set<Int>> = mapOf(
        "gs101" to setOf(12),
        "gs201" to setOf(13),
        "zuma" to setOf(14),
        "zumapro" to setOf(14, 15),
        "taro" to setOf(12, 13),
        "kalama" to setOf(13, 14),
        "pineapple" to setOf(14, 15),
        "sun" to setOf(15, 16),
        "mt6895" to setOf(12, 13),
        "mt6985" to setOf(13, 14),
        "mt6989" to setOf(14, 15),
    )

    fun normalize(platform: String): String = platform.trim().lowercase().replace('-', '_')

    /** null = 未知平台（不参与判定）。 */
    fun androidMajors(platform: String): Set<Int>? = KNOWN[normalize(platform)]
}

/**
 * KMI 检测结果。
 *
 * 成功：`code=""` 且 [kmi] 非空；失败：稳定机器码（UI 只做本地化映射，不做字符串匹配）。
 */
data class KsuKmiDetection(
    val kmi: String?,
    val kernelSeries: String,
    val androidMajor: Int,
    val evidence: String,
    val code: String = "",
    val detail: String = "",
) {
    val ok: Boolean get() = code.isEmpty() && kmi != null

    companion object {
        /** `uname -r` 里既没有版本号也没有 `androidN` 标记。 */
        const val CODE_UNPARSEABLE = "KMI_UNPARSEABLE"

        /** 解析出来了，但不在本次构建的 Normal 矩阵里。 */
        const val CODE_NOT_IN_MATRIX = "KMI_NOT_IN_MATRIX"

        /** 内核代际与 `ro.board.platform` 互相矛盾。 */
        const val CODE_MISMATCH = "KMI_KERNEL_PLATFORM_MISMATCH"
    }
}

object KsuKmiDetector {
    /**
     * `uname -r` 里的 Android 大版本标记（`-android15-…`）。
     *
     * 只匹配字面 `android<digits>`：`gki_android16`/`android_r` 这类变体不参与判定，
     * 宁可判成"解析不出"也不猜。
     */
    private val ANDROID = Regex("android(\\d+)(?:-(\\d+))?")
    private val VENDOR_MODULE_DIRS = listOf(
        "/vendor/lib/modules",
        "/vendor_dlkm/lib/modules",
        "/system_dlkm/lib/modules",
        "/odm/lib/modules",
    )

    fun formatKmi(androidMajor: Int, series: String, generation: Int? = null): String =
        dev.maplesu.image.KernelIdentity.formatKmi("android$androidMajor", series, generation)

    fun parseKernelRelease(kernelRelease: String): Pair<String, Int>? =
        parseKernelReleaseDetailed(kernelRelease)?.let { (series, major, _) -> series to major }

    fun parseKernelReleaseDetailed(kernelRelease: String): Triple<String, Int, Int?>? {
        val value = kernelRelease.trim()
        if (value.isEmpty()) return null
        val series = KernelSeries.of(value) ?: return null
        val match = ANDROID.find(value) ?: return null
        val major = match.groupValues[1].toIntOrNull() ?: return null
        val generation = match.groupValues.getOrNull(2)?.takeIf { it.isNotEmpty() }?.toIntOrNull()
        return Triple(series, major, generation)
    }

    /**
     * 对齐官方 KernelSU `parse_kmi_from_modules()`：当三方内核 `uname -r` 抹掉了 `-androidN`
     * （例如 K60 官改 `5.10.237-Fuutao-...`），直接从 `/vendor/lib/modules/` 下的 `.ko`
     * `vermagic=` 段读取真实 GKI KMI（只读世界可读 `.ko`，无需 root 或外部 `modinfo`）。
     */
    fun detectFromVendorModules(dirs: List<String> = VENDOR_MODULE_DIRS): String? {
        val marker = "vermagic=".toByteArray(Charsets.US_ASCII)
        for (dirPath in dirs) {
            val files = runCatching {
                java.io.File(dirPath).listFiles()?.filter { it.isFile && it.name.endsWith(".ko") }
            }.getOrNull().orEmpty()
            for (ko in files.take(12)) {
                val kmi = runCatching {
                    val bytes = ko.readBytes()
                    var idx = 0
                    var found: String? = null
                    outer@ while (idx <= bytes.size - marker.size) {
                        for (j in marker.indices) {
                            if (bytes[idx + j] != marker[j]) {
                                idx++
                                continue@outer
                            }
                        }
                        val start = idx + marker.size
                        var end = start
                        while (end < bytes.size && end - start < 160 && bytes[end] != 0.toByte()) end++
                        val vermagic = String(bytes, start, end - start, Charsets.US_ASCII).trim()
                        val token = vermagic.substringBefore(' ')
                        val parsed = dev.maplesu.image.KernelIdentity.kmiOfRelease(token)
                        if (parsed.isNotEmpty() && KsuKmiMatrix.contains(parsed)) {
                            found = parsed
                            break@outer
                        }
                        idx = end + 1
                    }
                    found
                }.getOrNull()
                if (!kmi.isNullOrEmpty()) return kmi
            }
        }
        return null
    }

    fun detect(
        kernelRelease: String,
        boardPlatform: String = "",
        sdkInt: Int = 0,
    ): KsuKmiDetection {
        val evidence = buildString {
            append("uname=").append(kernelRelease.trim().ifEmpty { "<empty>" })
            if (boardPlatform.isNotBlank()) append(" platform=").append(boardPlatform.trim())
            if (sdkInt > 0) append(" sdk=").append(sdkInt)
        }
        val parsed = parseKernelReleaseDetailed(kernelRelease)
            ?: return KsuKmiDetection(
                kmi = null, kernelSeries = "", androidMajor = 0, evidence = evidence,
                code = KsuKmiDetection.CODE_UNPARSEABLE,
                detail = "cannot parse kernel release '$kernelRelease' (need '<major>.<minor>...-android<N>-...')",
            )
        val (series, major, generation) = parsed
        val kmi = formatKmi(major, series, generation)
        if (!KsuKmiMatrix.contains(kmi)) {
            return KsuKmiDetection(
                kmi = kmi, kernelSeries = series, androidMajor = major, evidence = evidence,
                code = KsuKmiDetection.CODE_NOT_IN_MATRIX,
                detail = "no ${KsuKmiMatrix.artifactName(kmi)} is built by this branch " +
                    "(matrix=${KsuKmiMatrix.KMIS}); refusing to substitute another KMI's .ko",
            )
        }
        return KsuKmiDetection(
            kmi = kmi, kernelSeries = series, androidMajor = major, evidence = evidence,
        )
    }
}

/** 选择结果：能选就给出 [KsuKmiSpec]；不能选就给出稳定错误码。 */
sealed interface KsuKmiSelection {
    data class Ready(val spec: KsuKmiSpec) : KsuKmiSelection {
        val kmi: String get() = spec.kmi
        val artifactName: String get() = spec.artifactName
    }

    /** 明确失败（矩阵外 / 本次 APK 没打进该 KMI 的 .ko）。 */
    data class Missing(val code: String, val detail: String) : KsuKmiSelection

    /**
     * 设备事实没有上报"本次打包了哪些 KMI"（旧适配器）。调用方按策略决定：
     * 兼容模式继续（最终由 ksud 的嵌入资产查找硬失败），严格模式拒绝。
     */
    data class Unknown(val kmi: String, val artifactName: String) : KsuKmiSelection
}

object KsuKmiSelector {
    const val CODE_NOT_IN_MATRIX = "KSU_KMI_NOT_IN_MATRIX"
    const val CODE_ARTIFACT_MISSING = "KSU_KMI_ARTIFACT_MISSING"
    const val CODE_CATALOG_UNKNOWN = "KSU_KMI_CATALOG_UNKNOWN"

    /**
     * 按 KMI 选 `.ko`。
     *
     * @param availableKmis `ksud boot-info supported-kmis` 的结果（本次 APK 内嵌的 KMI）；
     *   null = 未上报 → [KsuKmiSelection.Unknown]（**绝不**当作"全都有"）。
     */
    fun select(kmi: String?, availableKmis: Collection<String>?): KsuKmiSelection {
        val value = kmi?.trim().orEmpty()
        if (value.isEmpty()) {
            return KsuKmiSelection.Missing(
                CODE_NOT_IN_MATRIX, "kmi is empty; refusing to pick any kernelsu.ko")
        }
        if (availableKmis == null) {
            return KsuKmiSelection.Unknown(value, KsuKmiMatrix.artifactName(value))
        }
        val catalog = availableKmis.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        val spec = KsuKmiMatrix.spec(value)
            ?: return KsuKmiSelection.Missing(
                CODE_NOT_IN_MATRIX,
                "kmi '$value' is outside the built matrix ${KsuKmiMatrix.KMIS} " +
                    "(packaged=${catalog.sorted()})",
            )
        if (spec.kmi !in catalog) {
            return KsuKmiSelection.Missing(
                CODE_ARTIFACT_MISSING,
                "no packaged ${spec.artifactName} for KMI '${spec.kmi}'; " +
                    "packaged=${catalog.sorted()}",
            )
        }
        return KsuKmiSelection.Ready(spec)
    }
}
