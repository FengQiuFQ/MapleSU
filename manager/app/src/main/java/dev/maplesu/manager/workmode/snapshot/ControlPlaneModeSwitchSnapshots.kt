package dev.maplesu.manager.workmode.snapshot

import android.content.Context
import android.content.pm.PackageManager
import android.util.Log
import dev.maplesu.manager.workmode.Hashes
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.control.ControlPaths
import dev.maplesu.manager.workmode.control.schema.AppSnapshotFacts
import dev.maplesu.manager.workmode.detect.BootIdSource
import dev.maplesu.manager.workmode.detect.Clock
import dev.maplesu.manager.workmode.detect.ProcBootIdSource
import dev.maplesu.manager.workmode.detect.WallClock
import dev.maplesu.manager.workmode.superuser.DirectRootScriptRunner
import dev.maplesu.manager.workmode.superuser.LiteImplantScripts
import dev.maplesu.manager.workmode.superuser.RootScriptRunner
import dev.maplesu.manager.workmode.switch.GatewayOutcome
import dev.maplesu.manager.workmode.switch.ModeSwitchCodes
import dev.maplesu.manager.workmode.switch.ModeSwitchRequest
import dev.maplesu.manager.workmode.switch.ModeSwitchSnapshots
import java.io.File
import java.io.IOException
import kotlin.coroutines.cancellation.CancellationException

/**
 * 回滚恢复 API（B）：供 r3 在 `ModeSwitchBindings.restoreAfterRollback` 接线。
 * 失败必须体现为 [RestoreResult.blockers] 非空（调用方映射 `SNAPSHOT_RESTORE_FAILED`），
 * 绝不允许"假成功"。
 */
interface SwitchSnapshotsRestorer {
    /** 恢复 `mode` 最近一次（或指定 revision）快照；缺快照/损坏/部分失败进 blockers。 */
    suspend fun restoreForRollback(mode: WorkMode, revision: Long? = null): RestoreResult
}

/**
 * 控制面快照桥（root 侧文件操作）：App 只写自己的私有 staging，再由 root 脚本
 * `cp -a + chown/chmod + mv` 发布到 `/data/adb/maplesu-workmode/snapshots`。
 * 主机测试注入本地 fake（temp dir copy）即可验证整条编排。
 */
interface ControlPlaneSnapshotBridge {
    fun controlPlaneAvailable(): Boolean

    /** 该模式下控制面已有快照的 revision 列表；读不到 → null（调用方 fail-closed）。 */
    fun listSnapshotRevisions(mode: WorkMode): List<Long>?

    /** 把本地快照目录发布到控制面 [destination]（测试/真机都要求 manifest sha 校验通过）。 */
    fun publishSnapshot(localSnapshotDir: File, destination: String, expectedManifestSha256: String): Boolean

    /** 把控制面快照 [source] 物化到本地 staging 目录（restore 读本地副本）。 */
    fun materializeSnapshot(source: String, localSnapshotDir: File): Boolean
}

/**
 * 快照 root 脚本回执失败：[message] 有界（进 UI 状态），[receipt] 保留完整
 * 原生错误码/detail/输出供 `snapshotError` 写脱敏有界摘要（长度/摘要哈希/
 * 脱敏首尾摘录）；完整原文不进 logcat，避免路径等内容随 bugreport 外泄。
 */
private class SnapshotReceiptException(
    message: String,
    val phase: String,
    val receipt: dev.maplesu.manager.workmode.superuser.RootScriptResult,
) : IOException(message)

/** 有界保留首尾：开头是错误名/早期字段，结尾是最后的失败行，中间省略。 */
private fun boundedReceiptText(value: String): String =
    if (value.length <= 200) value else value.take(97) + "..." + value.takeLast(100)

private val receiptSecretAssignment =
    Regex("""(?i)\b(token|password|passwd|secret|authorization|cookie)\b\s*[:=]\s*\S+""")
private val receiptAbsolutePath = Regex("""/[^\s:'"()\[\]]+""")
private val receiptLongHex = Regex("""\b[0-9a-fA-F]{16,}\b""")

/**
 * 回执进日志前的脱敏：root 脚本输出含快照/应用绝对路径、manifest 哈希，
 * 理论上还可能回显凭据类赋值。保留错误名与失败行结构（可诊断），去掉
 * 路径、长十六进制串与凭据值。先脱敏再截断，避免截断把路径切成漏网片段。
 */
private fun redactedReceiptText(value: String): String = value
    .replace(receiptSecretAssignment) { match -> "${match.groupValues[1]}=<redacted>" }
    .replace(receiptAbsolutePath, "<path>")
    .replace(receiptLongHex, "<hex>")

/** 脱敏后的有界首尾摘录：比 UI 消息长一截，仍不写完整回执。 */
private fun receiptLogExcerpt(value: String): String {
    val redacted = redactedReceiptText(value)
    return if (redacted.length <= 1200) redacted
    else redacted.take(597) + "..." + redacted.takeLast(600)
}

/**
 * 按 UTF-8 编码字节分块（logcat 单条 payload 上限约 4068 字节，3000 字节
 * 给 tag/前缀留足余量）：`chunked(3000)` 按字符切时 3000 个 CJK 字符是
 * 9000 字节，会被截断。按码点推进，不切开代理对。
 */
private fun byteBoundedChunks(value: String, maxBytes: Int = 3000): List<String> {
    if (value.isEmpty()) return emptyList()
    val chunks = mutableListOf<String>()
    var start = 0
    var bytes = 0
    var index = 0
    while (index < value.length) {
        val codePoint = Character.codePointAt(value, index)
        val charCount = Character.charCount(codePoint)
        val byteCount = when {
            codePoint < 0x80 -> 1
            codePoint < 0x800 -> 2
            codePoint < 0x10000 -> 3
            else -> 4
        }
        if (bytes + byteCount > maxBytes && index > start) {
            chunks += value.substring(start, index)
            start = index
            bytes = 0
        }
        bytes += byteCount
        index += charCount
    }
    if (start < value.length) chunks += value.substring(start)
    return chunks
}

/**
 * 真机实现（root 脚本）：发布走 tmp → chown/chmod → sha 读回 → mv（原子替换）；
 * 读取先 `test -f manifest.json` 再复制，失败返回 false（不静默回落到 filesDir）。
 */
class RootScriptSnapshotBridge(
    private val runner: RootScriptRunner,
    private val snapshotsRoot: String = ControlPaths.SNAPSHOTS,
    private val controlRoot: String = ControlPaths.ROOT,
) : ControlPlaneSnapshotBridge {

    private fun quote(value: String): String = LiteImplantScripts.quote(value)

    override fun controlPlaneAvailable(): Boolean = runCatching {
        runner.run(
            "set -eu\n" +
                "test -d ${quote(controlRoot)}\n" +
                "test -w ${quote(controlRoot)}\n" +
                "/system/bin/printf 'OK\\n'\n",
        ).code == 0
    }.getOrDefault(false)

    override fun listSnapshotRevisions(mode: WorkMode): List<Long> {
        val directory = "$snapshotsRoot/${mode.suffix}"
        val result = runner.run(
            "set -eu\numask 077\n" +
                "/system/bin/mkdir -p ${quote(directory)}\n" +
                "/system/bin/ls -1 ${quote(directory)}\n" +
                "/system/bin/printf 'LISTED\\n'\n",
        )
        requireReceipt(result, "READ", "LISTED")
        return result.out.lineSequence()
            .mapNotNull { line -> Regex("^rev-(\\d+)-${mode.suffix}$").find(line.trim()) }
            .mapNotNull { it.groupValues[1].toLongOrNull() }
            .toList()
    }

    private fun requireReceipt(result: dev.maplesu.manager.workmode.superuser.RootScriptResult,
                               phase: String, expected: String) {
        if (result.code != 0 || expected !in result.out.lineSequence().map(String::trim)) {
            // The message stays bounded (the UI maps the SNAPSHOT_ prefix and the
            // rest lands in UI state; full root output can reach tens of KB), but
            // keep the head as well as the tail so the native error name / early
            // fields survive. The complete receipt rides on the exception so
            // snapshotError can log a redacted, bounded summary of it; the raw
            // receipt itself is never copied into the message or the log.
            throw SnapshotReceiptException(
                "SNAPSHOT_$phase:exit=${result.code};" +
                    "${boundedReceiptText(result.detail)};output=${boundedReceiptText(result.out)}",
                phase,
                result,
            )
        }
    }

    override fun publishSnapshot(
        localSnapshotDir: File,
        destination: String,
        expectedManifestSha256: String,
    ): Boolean {
        val temporary = "$snapshotsRoot/.tmp-${System.nanoTime()}"
        val script = buildString {
            appendLine("set -eu")
            appendLine("TMP=${quote(temporary)}")
            appendLine("DST=${quote(destination)}")
            appendLine("OUT=${quote("$snapshotsRoot/.out")}")
            appendLine("/system/bin/mkdir -p ${quote(snapshotsRoot)}")
            appendLine("TMP=\$(/system/bin/mktemp -d ${quote("$snapshotsRoot/.tmp-XXXXXX")})")
            appendLine("/system/bin/cp -a ${quote(localSnapshotDir.absolutePath)}/. \"\$TMP/\"")
            appendLine("/system/bin/chown -R 0:0 \"\$TMP\"")
            appendLine("/system/bin/find \"\$TMP\" -type d -exec /system/bin/chmod 0700 {} +")
            appendLine("/system/bin/find \"\$TMP\" -type f -exec /system/bin/chmod 0600 {} +")
            appendLine("SHA=\$(/system/bin/sha256sum \"\$TMP/manifest.json\" | /system/bin/cut -d' ' -f1)")
            appendLine("if [ \"\$SHA\" != ${quote(expectedManifestSha256)} ]; then /system/bin/rm -rf \"\$TMP\"; exit 5; fi")
            appendLine("/system/bin/rm -rf \"\$DST\"")
            appendLine("/system/bin/mkdir -p \"\$(/system/bin/dirname \"\$DST\")\"")
            appendLine("/system/bin/mv \"\$TMP\" \"\$DST\"")
            appendLine("/system/bin/printf 'PUBLISHED:%s\\n' \"\$SHA\"")
        }
        val result = runner.run(script)
        requireReceipt(result, "PUBLISH", "PUBLISHED:$expectedManifestSha256")
        return true
    }

    override fun materializeSnapshot(source: String, localSnapshotDir: File): Boolean {
        val script = buildString {
            appendLine("set -eu")
            appendLine("test -f ${quote("$source/manifest.json")}")
            appendLine("/system/bin/rm -rf ${quote(localSnapshotDir.absolutePath)}")
            appendLine("/system/bin/mkdir -p ${quote(localSnapshotDir.absolutePath)}")
            appendLine("/system/bin/cp -a ${quote(source)}/. ${quote(localSnapshotDir.absolutePath)}/")
            appendLine("/system/bin/printf 'MATERIALIZED\\n'")
        }
        val result = runner.run(script)
        requireReceipt(result, "RESTORE", "MATERIALIZED")
        return true
    }

    companion object {
        fun snapshotDirectory(mode: WorkMode, revision: Long): String =
            "${ControlPaths.SNAPSHOTS}/${mode.suffix}/rev-$revision-${mode.suffix}"
    }
}

/**
 * A+B：把 S1 快照**发布到控制面**（`/data/adb/maplesu-workmode/snapshots`，清数据不丢），
 * 并提供真实的回滚恢复（`restoreAfterRollback` 不再返回 DEFERRED）。
 *
 * 流程：
 * - S1：控制面不可用 → `SNAPSHOT_FAILED`（**不**静默退 filesDir）；本地 staging 生成
 *   manifest/payload → root 脚本发布（sha 读回校验）→ 成功才返回 ok；
 * - 回滚：控制面快照 → 本地 staging → `FileSnapshotService.restore`（merge 语义/顺序）→
 *   缺快照/损坏 → `SNAPSHOT_RESTORE_FAILED`（不假装成功）。
 */
class ControlPlaneModeSwitchSnapshots(
    private val appDir: File,
    private val stagingRoot: File,
    private val bridge: ControlPlaneSnapshotBridge,
    private val appFactsProvider: () -> AppSnapshotFacts?,
    private val clock: Clock = WallClock,
    private val bootIdSource: BootIdSource = ProcBootIdSource,
) : ModeSwitchSnapshots, SwitchSnapshotsRestorer {

    override suspend fun preSwitchSnapshot(request: ModeSwitchRequest): GatewayOutcome {
        val facts = runCatching { appFactsProvider() }.getOrNull()
            ?: return failed(ModeSwitchCodes.SNAPSHOT_FAILED, "APP_FACTS_UNKNOWN")
        val revisions = runCatching { bridge.listSnapshotRevisions(request.fromMode) }.getOrElse { error ->
            return failed(ModeSwitchCodes.SNAPSHOT_FAILED, snapshotError(error))
        } ?: return failed(ModeSwitchCodes.SNAPSHOT_FAILED, "CONTROL_PLANE_UNREADABLE")
        val revision = (revisions.maxOrNull() ?: 0L) + 1
        val staging = File(stagingRoot, "switch-${request.switchId}")
        // 用显式 revision（控制面已有快照数 +1）写入 staging，发布后同一 revision 永不复用。
        val created = FileSnapshotWriter(appDir, staging, clock, bootIdSource)
            .create(request.fromMode, revision, facts, SnapshotReason.PRE_SWITCH)
        if (created !is SnapshotResult.Ok) {
            val detail = when (created) {
                is SnapshotResult.Skipped -> "SNAPSHOT_SKIPPED:${created.reason}"
                is SnapshotResult.Failed -> created.code.ifEmpty { ModeSwitchCodes.SNAPSHOT_FAILED } +
                    created.detail.takeIf(String::isNotBlank)?.let { ":$it" }.orEmpty()
                else -> ModeSwitchCodes.SNAPSHOT_FAILED
            }
            runCatching { staging.deleteRecursively() }
            return failed(ModeSwitchCodes.SNAPSHOT_FAILED, detail)
        }
        val manifestFile = File(created.storePath, "manifest.json")
        val manifestSha = runCatching { Hashes.sha256(manifestFile.readBytes()) }.getOrNull()
            ?: return failed(ModeSwitchCodes.SNAPSHOT_FAILED, "MANIFEST_UNREADABLE")
        val destination = "${ControlPaths.SNAPSHOTS}/${request.fromMode.suffix}/${created.manifest.id}"
        val published = try {
            bridge.publishSnapshot(File(created.storePath), destination, manifestSha)
        } catch (error: Exception) {
            return failed(ModeSwitchCodes.SNAPSHOT_FAILED, snapshotError(error))
        } finally {
            runCatching { staging.deleteRecursively() }
        }
        return if (published) GatewayOutcome(true, "", detail = destination)
        else failed(ModeSwitchCodes.SNAPSHOT_FAILED, "CONTROL_PLANE_PUBLISH_FAILED")
    }

    override suspend fun restoreAfterRollback(request: ModeSwitchRequest): GatewayOutcome {
        val result = restoreForRollback(request.fromMode)
        return if (result.blockers.any { it in FATAL_BLOCKERS }) {
            failed(SNAPSHOT_RESTORE_FAILED, result.blockers.joinToString(","))
        } else {
            GatewayOutcome(true, "", detail = result.blockers.joinToString(","))
        }
    }

    override suspend fun restoreForRollback(mode: WorkMode, revision: Long?): RestoreResult {
        val revisions = runCatching { bridge.listSnapshotRevisions(mode) }.getOrElse { error ->
            return restoreFailure(snapshotError(error))
        } ?: return restoreFailure("CONTROL_PLANE_UNREADABLE")
        val chosen = revision ?: revisions.maxOrNull()
            ?: return restoreFailure(SnapshotErrors.SNAPSHOT_NOT_FOUND)
        if (chosen !in revisions) return restoreFailure(SnapshotErrors.SNAPSHOT_NOT_FOUND)

        val directoryName = "rev-$chosen-${mode.suffix}"
        val localSnapshot = File(stagingRoot, "snapshots/${mode.suffix}/$directoryName")
        val materialized = runCatching {
            bridge.materializeSnapshot(
                "${ControlPaths.SNAPSHOTS}/${mode.suffix}/$directoryName",
                localSnapshot,
            )
        }.getOrElse { error -> return restoreFailure(snapshotError(error)) }
        if (!materialized) return restoreFailure(SNAPSHOT_RESTORE_FAILED)

        val service = FileSnapshotService(
            appDir = appDir,
            storeRoot = stagingRoot,
            rootAvailable = { true },
            appFactsProvider = { null },
            clock = clock,
            bootIdSource = bootIdSource,
        )
        return service.restore(
            RestoreRequest(
                mode = mode,
                allowOverwrite = false,
                reason = RestoreReason.SWITCH_COMMITTED,
                revision = chosen,
            ),
        )
    }

    private fun snapshotError(error: Throwable): String {
        if (error is CancellationException) throw error
        if (error is InterruptedException) {
            Thread.currentThread().interrupt()
            throw CancellationException("SNAPSHOT_INTERRUPTED").also { it.initCause(error) }
        }
        if (error is SnapshotReceiptException) logReceiptSummary(error)
        return error.message.orEmpty().ifEmpty { error.javaClass.simpleName }
    }

    /**
     * 回执只以脱敏有界摘要进日志：阶段/退出码/长度/内容哈希前缀（可与同一次
     * 失败的其它记录关联）加脱敏首尾摘录，完整原文不写 logcat（bugreport
     * 会带走它）。摘录按 UTF-8 字节分块，避开单条 logcat 截断。同样不进
     * GatewayOutcome.detail / blockers —— 那条路通向 UI 状态，必须保持有界。
     * runCatching 挡主机 JVM 测试里的 android.util.Log stub。
     */
    private fun logReceiptSummary(error: SnapshotReceiptException) {
        val receipt = error.receipt
        runCatching {
            fun digestPrefix(value: String): String =
                Hashes.sha256(value.toByteArray(Charsets.UTF_8)).take(12)
            Log.w(
                "MapleSuSnapshot",
                "SNAPSHOT_${error.phase} receipt exit=${receipt.code} " +
                    "detailChars=${receipt.detail.length} outputChars=${receipt.out.length} " +
                    "detailSha256=${digestPrefix(receipt.detail)} " +
                    "outputSha256=${digestPrefix(receipt.out)}",
            )
            byteBoundedChunks(receiptLogExcerpt(receipt.detail)).forEachIndexed { index, chunk ->
                Log.w("MapleSuSnapshot", "SNAPSHOT_${error.phase} detail[$index]=$chunk")
            }
            byteBoundedChunks(receiptLogExcerpt(receipt.out)).forEachIndexed { index, chunk ->
                Log.w("MapleSuSnapshot", "SNAPSHOT_${error.phase} output[$index]=$chunk")
            }
        }
    }

    private fun failed(code: String, detail: String): GatewayOutcome =
        GatewayOutcome(false, "", code, detail)

    private fun restoreFailure(code: String): RestoreResult =
        RestoreResult(0, 0, false, 0, false, listOf(code))

    companion object {
        /** 部分失败/缺快照/损坏都算失败（不得当成功）。NO_ROOT/CONFIRM_REQUIRED 记 detail。 */
        const val SNAPSHOT_RESTORE_FAILED = "SNAPSHOT_RESTORE_FAILED"
        val FATAL_BLOCKERS: Set<String> = setOf(
            SnapshotErrors.SNAPSHOT_NOT_FOUND,
            SnapshotErrors.SNAPSHOT_CORRUPT,
            SNAPSHOT_RESTORE_FAILED,
            "CONTROL_PLANE_UNAVAILABLE",
            "CONTROL_PLANE_UNREADABLE",
        )
    }
}

/**
 * 生产装配（Application 启动接线）：
 * `ModeSwitchRuntime.initialize(this, hooks = w19Hooks,
 *   snapshots = controlPlaneModeSwitchSnapshots(this))`
 */
fun controlPlaneModeSwitchSnapshots(context: Context): ModeSwitchSnapshots {
    val appContext = context.applicationContext
    return ControlPlaneModeSwitchSnapshots(
        appDir = appContext.filesDir,
        stagingRoot = File(appContext.filesDir, "workmode/snapshot-staging"),
        bridge = RootScriptSnapshotBridge(DirectRootScriptRunner(appContext)),
        appFactsProvider = { appSnapshotFacts(appContext) },
    )
}

@Suppress("UnusedReceiverParameter")
private fun appSnapshotFacts(context: Context): AppSnapshotFacts? = runCatching {
    val packageName = context.packageName
    val info = context.packageManager.getPackageInfo(
        packageName, PackageManager.GET_SIGNING_CERTIFICATES,
    )
    val signers = info.signingInfo?.apkContentsSigners.orEmpty().map { signature ->
        Hashes.sha256(signature.toByteArray())
    }
    val apk = File(context.applicationInfo.sourceDir)
    AppSnapshotFacts(
        packageName = packageName,
        versionCode = info.longVersionCode,
        apkSha256 = Hashes.sha256(apk.readBytes()),
        signerSha256 = signers,
        settingsRevision = 0,
        appPrefsRevision = 0,
    )
}.getOrNull()
