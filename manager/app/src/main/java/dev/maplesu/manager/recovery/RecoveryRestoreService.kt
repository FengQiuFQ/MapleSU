package dev.maplesu.manager.recovery

import kotlinx.serialization.Serializable

/** 一次 root 命令（daemon/恢复步骤用；主机测试注入 fake）。 */
data class RecoveryCommandResult(
    val code: Int,
    val output: String,
    val detail: String = "",
    /** Original SDK JSON, retained in memory and never appended to shell output or logs. */
    val nativeReceipt: String? = null,
    /** Positive local admission fact; an absent/unknown acknowledgement never permits replay. */
    val notSubmitted: Boolean = false,
)

fun interface RecoveryCommandRunner {
    fun run(script: String): RecoveryCommandResult
}

/** 恢复步骤报告（每步独立结果，失败不合并成"成功"）。 */
@Serializable
data class RecoveryRestoreReport(
    val ok: Boolean,
    val code: String = "",
    val steps: List<String> = emptyList(),
    val detail: String = "",
    val awaitingConfirmation: Boolean = false,
    val completed: Boolean = false,
    val restoring: Boolean = false,
) {
    /** Only fixed status fields, never shell output, confirmation nonce or access token. */
    fun diagnosticLine(confirmation: Boolean = false): String {
        val safeCode = code.takeIf { it.matches(Regex("^[A-Z][A-Z0-9_]{0,79}$")) }
            ?: if (ok) "OK" else "UNSPECIFIED"
        val safeSteps = steps.map { it.substringBefore('(') }
            .filter { it.matches(Regex("^[a-z0-9_]+:(ok|pending|failed)$")) }
        val safeDiag = extractDiagnosticScalars(detail)
        return "MAPLESU_RESTORE phase=${if (confirmation) "confirm" else "install"} " +
            "ok=$ok awaiting=$awaitingConfirmation code=$safeCode steps=${safeSteps.joinToString(",")}" +
            if (safeDiag.isNotEmpty()) " diag=$safeDiag" else ""
    }

    companion object {
        private val DIAGNOSTIC_SCALAR_TOKEN = Regex(
            """\b(already_absent|(?:authority|sdk|sdkError|error|code|sdkCode|sdkErrorCode|nativeCode|errno|systemErrno|primary|phase|result|actionStage|actionCode|actionErrno|syncCode|syncErrno|managementStatus|managementEffects|closeCode|closeErrno|business|exit|uid|rev)=[A-Za-z0-9_:-]{1,64})\b""",
        )

        internal fun extractDiagnosticScalars(detail: String): String {
            if (detail.isBlank()) return ""
            return DIAGNOSTIC_SCALAR_TOKEN.findAll(detail)
                .map { it.value }
                .distinct()
                .take(16)
                .joinToString(",")
                .take(256)
        }
    }
}

object RestoreCodes {
    const val VERIFY_FAILED = "RECOVERY_VERIFY_FAILED"
    const val APK_SHA_MISMATCH = "RECOVERY_APK_SHA_MISMATCH"
    const val APK_STAGE_FAILED = "RECOVERY_APK_STAGE_FAILED"
    const val APK_INSTALL_FAILED = "RECOVERY_APK_INSTALL_FAILED"
    const val APK_INSTALL_VERIFY_FAILED = "RECOVERY_APK_INSTALL_VERIFY_FAILED"
    const val HIDDEN_OFF_FAILED = "RECOVERY_HIDDEN_OFF_FAILED"
    const val LAUNCHER_FAILED = "RECOVERY_LAUNCHER_FAILED"
    const val DATA_VERIFY_FAILED = "RECOVERY_DATA_VERIFY_FAILED"
    const val PARASITE_CLEANUP_FAILED = "RECOVERY_PARASITE_CLEANUP_FAILED"
}

data class RecoveryCleanupResult(
    val ok: Boolean,
    val code: String = "",
    val steps: List<String> = emptyList(),
    val detail: String = "",
)

/**
 * `pm install` 的 APK **必须先搬到 `/data/local/tmp`**。
 *
 * 真机实测：`pm install -r /data/adb/maplesu/recovery/manager.apk` 会失败——
 * system_server 无权读 `adb_data_file`（"System server has no access to read file context
 * u:object_r:adb_data_file:s0"）。`/data/local/tmp` 是 `shell_data_file`，安装会话可读。
 * 返回落盘路径；失败返回 null（调用方 fail-closed，不继续安装）。
 */
internal fun stageApkForInstall(
    runner: (String) -> RecoveryCommandResult,
    apkPath: String,
): String? {
    val token = java.util.UUID.randomUUID().toString().replace("-", "").take(12)
    val staged = "/data/local/tmp/.pkg-$token.apk"
    var ready = false
    try {
        val copy = runner("cp -f '$apkPath' '$staged' && chmod 0644 '$staged' && echo LITE_OK")
        ready = copy.code == 0 && copy.output.contains("LITE_OK")
        return if (ready) staged else null
    } finally {
        if (!ready) cleanupStagedApk(runner, staged)
    }
}

internal fun cleanupStagedApk(runner: (String) -> RecoveryCommandResult, staged: String) {
    runner("rm -f '$staged' /data/local/tmp/maplesu-install-*.apk 2>/dev/null; echo LITE_OK")
}

internal fun installStagedApk(
    runner: (String) -> RecoveryCommandResult,
    staged: String,
): RecoveryCommandResult = try {
    runner(
        "(trap 'rm -f \"$staged\"' EXIT; " +
            "trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM; " +
            "pm install -r -d '$staged' 2>&1 || pm install -r '$staged' 2>&1)",
    )
} finally {
    cleanupStagedApk(runner, staged)
}

/**
 * 恢复管理器 APK（`POST /api/restore {action:"full"}` 的服务端实现）：
 * 一步完成回装（若已安装则直接复用）→ 启用桌面入口 → 尽力修复 CE/DE 数据 UID →
 * 还原宿主并移除 loader/授权 → 清理备份与旧票据 → `lite_hidden=0` → 拉起管理器。
 */
class RecoveryRestoreService(
    private val bundle: RecoveryBundle,
    private val runner: RecoveryCommandRunner,
    private val packageName: String = "dev.maplesu.manager",
    private val apkPath: String = RecoveryPaths.APK,
    private val hiddenStatePath: String = RecoveryPaths.HIDDEN_STATE,
    private val cleanup: (() -> RecoveryCleanupResult)? = null,
    private val retainedUid: () -> Int? = { null },
    private val finalizeRestoration: () -> RecoveryCleanupResult = { RecoveryCleanupResult(true) },
    private val prepareHandover: (() -> RecoveryCleanupResult)? = null,
) {
    fun restoreFull(): RecoveryRestoreReport {
        val steps = mutableListOf<String>()
        val apkExists = runner.run("[ -f '$apkPath' ] && echo MAPLESU_APK_PRESENT || echo MAPLESU_APK_MISSING")
        if (apkExists.output.contains("MAPLESU_APK_PRESENT")) {
            // pm install 从 /data/adb 读不到（system_server 无权读 adb_data_file）→ 先搬到 /data/local/tmp。
            var stageReceipt = apkExists
            val staged = stageApkForInstall({ script ->
                runner.run(script).also { if (script.startsWith("cp -f ")) stageReceipt = it }
            }, apkPath)
            steps += "apk_stage:${if (staged != null) "ok" else "failed"}"
            if (staged == null) {
                return RecoveryRestoreReport(false, RestoreCodes.APK_STAGE_FAILED, steps, commandDetail(stageReceipt))
            }
            val install = installStagedApk(runner::run, staged)
            val installed = install.code == 0 && install.output.lineSequence().any { it.trim() == "Success" }
            steps += "pm_install:${if (installed) "ok" else "failed"}"
            if (!installed) {
                return RecoveryRestoreReport(false, RestoreCodes.APK_INSTALL_FAILED, steps, commandDetail(install))
            }
        }

        val pathProbe = runner.run("pm path '$packageName'")
        val pathOk = pathProbe.code == 0 && pathProbe.output.lineSequence().any { line ->
            val trimmed = line.trim()
            trimmed.startsWith("package:") && trimmed.endsWith(".apk")
        }
        steps += "pm_path:${if (pathOk) "ok" else "failed"}"
        if (!pathOk) {
            return RecoveryRestoreReport(false, RestoreCodes.APK_INSTALL_FAILED, steps, commandDetail(pathProbe))
        }

        val launcher = runner.run(
            "pm unhide --user 0 '$packageName' >/dev/null 2>&1 || true\n" +
                "pm enable --user 0 '$packageName' && " +
                "pm enable --user 0 '$packageName/com.maplesu.core.ui.LauncherAlias' && " +
                "echo MAPLESU_RESTORE_LAUNCHER_OK",
        )
        if (launcher.code != 0 || !marker(launcher.output, "MAPLESU_RESTORE_LAUNCHER_OK")) {
            steps += "launcher:failed"
            return RecoveryRestoreReport(false, RestoreCodes.LAUNCHER_FAILED, steps, commandDetail(launcher))
        }
        steps += "launcher:ok"

        val oldUid = runCatching { retainedUid() }.getOrNull()?.takeIf { it >= 10000 }
        val dataResult = runner.run(managerDataVerificationScript(packageName, oldUid, 0L))
        if (dataResult.code != 0 || !marker(dataResult.output, "MAPLESU_RESTORE_DATA_OK")) {
            steps += "data:failed"
            return RecoveryRestoreReport(false, RestoreCodes.DATA_VERIFY_FAILED, steps, commandDetail(dataResult))
        }
        if (marker(dataResult.output, "MAPLESU_RESTORE_UID_CHANGED")) {
            steps += "data_uid:ok"
        }
        steps += "data:ok"

        val cleaned = runCleanup { cleanup?.invoke() ?: RecoveryCleanupResult(true) }
        steps += cleaned.steps
        if (!cleaned.ok) {
            return RecoveryRestoreReport(false, cleaned.code, steps, cleaned.detail)
        }

        val finalized = runCleanup(finalizeRestoration)
        steps += finalized.steps
        if (!finalized.ok) {
            return RecoveryRestoreReport(false, finalized.code, steps, finalized.detail)
        }

        val hiddenOff = runner.run(
            "mkdir -p '${hiddenStatePath.substringBeforeLast('/')}' && " +
                "printf '0' > '$hiddenStatePath' && chmod 600 '$hiddenStatePath' && " +
                "[ \"\$(cat '$hiddenStatePath' 2>/dev/null)\" = '0' ] && " +
                "rm -f '${ManagerRestoreHandover.PATH}' '${ManagerRestoreHandover.PATH}.tmp' " +
                "'${dev.maplesu.manager.litehidden.ParasitePaths.CLEANUP_CHECKPOINT}' " +
                "'${dev.maplesu.manager.litehidden.ParasitePaths.CLEANUP_CHECKPOINT}.tmp' " +
                "'${dev.maplesu.manager.litehidden.ParasitePaths.START_SCRIPT}' && echo MAPLESU_RESTORE_HIDDEN_OFF_OK",
        )
        val hiddenOk = hiddenOff.code == 0 && marker(hiddenOff.output, "MAPLESU_RESTORE_HIDDEN_OFF_OK")
        steps += "hidden_off:${if (hiddenOk) "ok" else "failed"}"
        if (!hiddenOk) {
            return RecoveryRestoreReport(false, RestoreCodes.HIDDEN_OFF_FAILED, steps, commandDetail(hiddenOff))
        }

        val launch = runner.run(
            "am start --user 0 -n '$packageName/com.maplesu.core.ui.MainActivity' 2>&1",
        )
        steps += "launch_manager:${if (launch.code == 0) "ok" else "failed"}"
        return RecoveryRestoreReport(
            ok = true,
            code = "",
            steps = steps,
            detail = if (launch.code == 0) "" else "launch_manager:${commandDetail(launch)}",
            awaitingConfirmation = false,
            completed = true,
        )
    }

    private fun marker(output: String, value: String): Boolean =
        output.lineSequence().map(String::trim).count { it == value } == 1

    private fun commandDetail(result: RecoveryCommandResult): String =
        "code=${result.code};${result.detail};${result.output}"

    private fun runCleanup(action: () -> RecoveryCleanupResult): RecoveryCleanupResult = try {
        action()
    } catch (error: kotlinx.coroutines.CancellationException) {
        throw error
    } catch (error: InterruptedException) {
        Thread.currentThread().interrupt()
        throw error
    } catch (error: Exception) {
        RecoveryCleanupResult(false, RestoreCodes.PARASITE_CLEANUP_FAILED,
            detail = "${error.javaClass.simpleName}: ${error.message.orEmpty()}")
    }
}
