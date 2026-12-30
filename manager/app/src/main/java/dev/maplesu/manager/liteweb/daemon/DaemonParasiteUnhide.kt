package dev.maplesu.manager.liteweb.daemon

import dev.maplesu.manager.litehidden.HostManifestCodec
import dev.maplesu.manager.litehidden.ParasiteMarkers
import dev.maplesu.manager.litehidden.ParasitePaths
import dev.maplesu.manager.litehidden.ParasitePolicy
import dev.maplesu.manager.litehidden.ParasiteScripts
import dev.maplesu.manager.litehidden.RecoveryIdentityScripts
import dev.maplesu.manager.liteweb.LiteHiddenPort
import dev.maplesu.manager.liteweb.LiteHiddenResult
import dev.maplesu.manager.liteweb.LiteWebRestoreStep
import dev.maplesu.manager.liteweb.LiteWebUnhideCodes
import dev.maplesu.manager.liteweb.LiteWebUnhidePort
import dev.maplesu.manager.liteweb.LiteWebUnhideSteps
import dev.maplesu.manager.recovery.ManagerRestoreHandover
import java.io.File
import java.time.LocalDate
import java.time.format.DateTimeFormatter

/**
 * daemon 侧「完整解除寄生」实现（纯 JDK，可注入 fake root 做主机测试）。
 *
 * 直接还原所有发现的宿主备份目录（兼容宿主已更新、已卸载或半截清单）、移除 loader、
 * 尽力撤销宿主授权、清理恢复备份与票据、写入 `lite_hidden=0` 并安排退出。
 */
class DaemonParasiteUnhide(
    private val shell: DaemonShell,
    private val hiddenState: LiteHiddenPort,
    private val revokeSuAuth: DaemonSuAuthRevoke,
    /** 停自己：true = 已安排在本次响应之后退出。 */
    private val selfStop: () -> Boolean,
    private val recoveryRoot: String = ParasitePaths.RECOVERY,
    private val logger: (String) -> Unit = {},
    /** 隔离目录的日期戳（`host-quarantine-<stamp>`）；注入以便主机测试断言固定的目录名。 */
    private val quarantineStamp: () -> String = { LocalDate.now().format(DateTimeFormatter.BASIC_ISO_DATE) },
    private val clearIdentityOnSuccess: Boolean = true,
) : LiteWebUnhidePort {

    override fun deactivate(): List<LiteWebRestoreStep> {
        val steps = ArrayList<LiteWebRestoreStep>(5)
        val found = inspectBackups()
        found.failure?.let {
            steps += fail(LiteWebUnhideSteps.RESTORE_HOST_SO, LiteWebUnhideCodes.RESTORE_HOST_SO_FAILED, it)
            return steps
        }
        val hosts: List<String?> = if (found.active.isEmpty()) listOf(null) else found.active
        val restored = hosts.map { host ->
            val outcome = restoreHost(host, found)
            if (!outcome.step.ok) {
                steps += outcome.step
                return steps
            }
            outcome
        }
        steps += ok(LiteWebUnhideSteps.RESTORE_HOST_SO, restored.joinToString(";") { it.step.detail })

        val removed = hosts.mapIndexed { index, host ->
            val step = removeLoader(host, restored[index].libraryDir, restored[index].loaderName)
            if (!step.ok) {
                steps += step
                return steps
            }
            step
        }
        steps += ok(LiteWebUnhideSteps.REMOVE_LOADER, removed.joinToString(";") { it.detail })

        val revoked = hosts.map { host ->
            val step = revoke(host)
            if (!step.ok) {
                steps += step
                return steps
            }
            step
        }
        steps += ok(LiteWebUnhideSteps.REVOKE_SU_AUTH, revoked.joinToString(";") { it.detail })

        val allToClean = (found.active + found.stale).distinct()
        if (allToClean.isNotEmpty()) {
            val archived = quarantineStale(allToClean)
            if (!archived.ok && found.active.isNotEmpty()) {
                steps += archived.copy(name = "archive_host_backup")
                return steps
            }
            steps += archived
        }

        steps += stopDaemon()
        return steps
    }

    /** Archive remaining host backups without destroying the originals after a failed move. */
    fun archiveRestoredBackups(): LiteWebRestoreStep {
        val name = "archive_host_backup"
        val found = inspectBackups()
        found.failure?.let { return fail(name, "RESTORED_BACKUP_ARCHIVE_FAILED", it) }
        val targets = (found.active + found.stale).distinct()
        if (targets.isEmpty()) return ok(name, "no_active_backup")
        val result = runScript(ParasiteScripts.quarantineHostBackups("restored-${quarantineStamp()}", targets))
        if (result.code != 0 || !result.output.contains("${ParasiteMarkers.QUARANTINED} n=${targets.size};")) {
            return fail(name, "RESTORED_BACKUP_ARCHIVE_FAILED", failureDetail(result))
        }
        return ok(name, "archived=${targets.size}")
    }

    // ------------------------------------------------------------------ 步骤 1

    private class RestoreOutcome(
        val step: LiteWebRestoreStep,
        val libraryDir: String = "",
        val loaderName: String = "",
    )

    private class BackupFact(
        val name: String,
        val marker: Boolean,
        val manifestBytes: Long,
        val manifestEntries: Int,
        val origFiles: Int,
    ) {
        val hasRecoverableContent: Boolean
            get() = origFiles > 0 || manifestBytes > 0 || marker
    }

    private data class BackupInventory(
        val active: List<String>,
        val stale: List<String>,
        val failure: String? = null,
    )

    private fun inspectBackups(): BackupInventory {
        val listing = runScript(ParasiteScripts.listHostBackupFacts())
        if (listing.code != 0) return BackupInventory(emptyList(), emptyList(), failureDetail(listing))
        val facts = parseFacts(listing.output)
        val active = facts.filter { it.hasRecoverableContent }.map { it.name }
        val stale = facts.filterNot { it.hasRecoverableContent }.map { it.name }
        return BackupInventory(active, stale)
    }

    private fun parseFacts(output: String): List<BackupFact> {
        val facts = LinkedHashMap<String, BackupFact>()
        output.lineSequence().forEach { line ->
            val text = line.trim()
            if (!text.startsWith(ParasiteMarkers.BACKUP_FACT)) return@forEach
            val parts = text.removePrefix(ParasiteMarkers.BACKUP_FACT).split('|')
            if (parts.size != 5) return@forEach
            val name = parts[0].trim()
            if (!PACKAGE.matches(name)) return@forEach
            val fact = BackupFact(
                name = name,
                marker = parts[1].trim() == "1",
                manifestBytes = parts[2].trim().toLongOrNull() ?: 0L,
                manifestEntries = parts[3].trim().toIntOrNull() ?: 0,
                origFiles = parts[4].trim().toIntOrNull() ?: 0,
            )
            facts[name] = fact
        }
        return facts.values.toList()
    }

    private fun restoreHost(hostPackage: String?, inventory: BackupInventory): RestoreOutcome {
        if (hostPackage == null) {
            val detail = if (inventory.stale.isEmpty()) "no_backup" else "no_active_backup;stale=${inventory.stale.size}"
            return RestoreOutcome(ok(LiteWebUnhideSteps.RESTORE_HOST_SO, detail))
        }
        val savedLibDir = runScript(ParasiteScripts.readLibDir(hostPackage)).output.trim()
        val manifestText = runScript(ParasiteScripts.readManifest(hostPackage)).output
        val manifest = HostManifestCodec.decode(manifestText)
        val manifestLibDir = manifest?.libraryDir ?: manifestText.lineSequence()
            .firstOrNull { it.trim().startsWith("libdir=") }
            ?.substringAfter('=')
            ?.trim()
            .orEmpty()
        val libDir = when {
            ParasitePolicy.isAbsolutePath(savedLibDir) -> savedLibDir
            ParasitePolicy.isAbsolutePath(manifestLibDir) -> manifestLibDir
            else -> ""
        }
        val manifestLoader = manifest?.loaderName ?: manifestText.lineSequence()
            .firstOrNull { it.trim().startsWith("loader=") }
            ?.substringAfter('=')
            ?.trim()
            .orEmpty()
        val loaderName = manifestLoader.takeIf { ParasitePolicy.isSafeLibName(it) }
            ?: runScript(ParasiteScripts.readLoaderName(hostPackage)).output.trim()
                .takeIf { ParasitePolicy.isSafeLibName(it) }
            .orEmpty()
        val label = runScript(ParasiteScripts.readLabel(hostPackage)).output.trim()
        val restore = runScript(ParasiteScripts.restore(hostPackage, libDir, label, emptyMap(), loaderName))
        if (restore.code != 0 || !restore.output.contains(ParasiteMarkers.RESTORE_OK)) {
            return RestoreOutcome(
                fail(
                    LiteWebUnhideSteps.RESTORE_HOST_SO,
                    LiteWebUnhideCodes.RESTORE_HOST_SO_FAILED,
                    failureDetail(restore),
                ),
            )
        }
        val count = restore.output.lineSequence().count {
            it.startsWith(ParasiteMarkers.RESTORED) || it.startsWith(ParasiteMarkers.RESTORE_SKIP)
        }
        return RestoreOutcome(
            ok(LiteWebUnhideSteps.RESTORE_HOST_SO, "restored=$count;host=$hostPackage"),
            libraryDir = libDir,
            loaderName = loaderName,
        )
    }

    // ------------------------------------------------------------------ 步骤 2

    private fun removeLoader(hostPackage: String?, libraryDir: String, loaderName: String = ""): LiteWebRestoreStep {
        if (hostPackage == null && libraryDir.isEmpty()) {
            return ok(LiteWebUnhideSteps.REMOVE_LOADER, "no_backup")
        }
        val result = runScript(ParasiteScripts.removeLoader(libraryDir, hostPackage.orEmpty(), loaderName))
        if (result.code != 0 || !result.output.contains(ParasiteMarkers.LOADER_GONE)) {
            return fail(LiteWebUnhideSteps.REMOVE_LOADER, LiteWebUnhideCodes.LOADER_DELETE_FAILED, failureDetail(result))
        }
        return ok(LiteWebUnhideSteps.REMOVE_LOADER, "loader=absent")
    }

    // ------------------------------------------------------------------ 步骤 3

    private fun revoke(hostPackage: String?): LiteWebRestoreStep {
        if (hostPackage == null) {
            return ok(LiteWebUnhideSteps.REVOKE_SU_AUTH, "no_backup")
        }
        val outcome = runCatching { revokeSuAuth.revoke(hostPackage) }
            .getOrElse { DaemonRevokeResult(false, LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED, it.javaClass.simpleName) }
        if (!outcome.ok) {
            val code = outcome.code.ifEmpty { LiteWebUnhideCodes.SU_AUTH_REVOKE_FAILED }
            return fail(LiteWebUnhideSteps.REVOKE_SU_AUTH, code, outcome.detail)
        }
        return ok(LiteWebUnhideSteps.REVOKE_SU_AUTH, outcome.detail)
    }

    // ------------------------------------------------------------------ 步骤 4（advisory）

    private fun quarantineStale(names: List<String>): LiteWebRestoreStep {
        val safe = names.filter { PACKAGE.matches(it) && !it.contains("..") }
        if (safe.isEmpty()) {
            return ok(LiteWebUnhideSteps.CLEANUP_STALE_BACKUPS, "skipped:no_safe_name")
        }
        val stamp = runCatching { quarantineStamp() }.getOrDefault("unknown")
        val result = runScript(ParasiteScripts.quarantineHostBackups(stamp, safe))
        val marker = result.output.lineSequence()
            .map { it.trim() }
            .firstOrNull { it.startsWith(ParasiteMarkers.QUARANTINED) }
        if (result.code != 0 || marker == null) {
            return fail(LiteWebUnhideSteps.CLEANUP_STALE_BACKUPS,
                "RESTORED_BACKUP_ARCHIVE_FAILED", failureDetail(result))
        }
        return ok(
            LiteWebUnhideSteps.CLEANUP_STALE_BACKUPS,
            marker.removePrefix(ParasiteMarkers.QUARANTINED).trim(),
        )
    }

    private fun cleanupResidualStateFiles(): DaemonShellResult =
        runScript(
            "rm -f '${ManagerRestoreHandover.PATH}' '${ManagerRestoreHandover.PATH}.tmp' " +
                "'${ParasitePaths.CLEANUP_CHECKPOINT}' '${ParasitePaths.CLEANUP_CHECKPOINT}.tmp'",
        )

    // ------------------------------------------------------------------ 步骤 5

    private fun stopDaemon(): LiteWebRestoreStep {
        val written = runCatching { hiddenState.setHidden(false, "unhide") }
            .getOrElse { LiteHiddenResult.Failed(LiteWebUnhideCodes.HIDDEN_STATE_OFF_FAILED, it.javaClass.simpleName) }
        val off = runCatching { hiddenState.currentHidden() }.getOrNull()
        if (written !is LiteHiddenResult.Ok || off != false) {
            val detail = when (written) {
                is LiteHiddenResult.Failed -> written.reason
                is LiteHiddenResult.Unavailable -> written.reason
                else -> "readback=${off?.toString() ?: "unknown"}"
            }
            return fail(LiteWebUnhideSteps.STOP_DAEMON,
                (written as? LiteHiddenResult.Failed)?.code ?: LiteWebUnhideCodes.HIDDEN_STATE_OFF_FAILED, detail)
        }
        if (clearIdentityOnSuccess) {
            val identity = runScript(RecoveryIdentityScripts.remove())
            if (identity.code != 0 || !identity.output.contains(ParasiteMarkers.IDENTITY_GONE)) {
                return fail(LiteWebUnhideSteps.STOP_DAEMON, "RECOVERY_IDENTITY_CLEANUP_FAILED", failureDetail(identity))
            }
        }
        val cleaned = cleanupResidualStateFiles()
        if (cleaned.code != 0) {
            return fail(LiteWebUnhideSteps.STOP_DAEMON, "RECOVERY_CLEANUP_FAILED", failureDetail(cleaned))
        }
        if (!runCatching { selfStop() }.getOrDefault(false)) {
            return fail(LiteWebUnhideSteps.STOP_DAEMON, LiteWebUnhideCodes.DAEMON_STOP_FAILED, "exit_not_scheduled")
        }
        logger("hidden.unhide daemon exit scheduled (state=off)")
        return ok(LiteWebUnhideSteps.STOP_DAEMON, "daemon=exit_after_response;state=off")
    }

    // ------------------------------------------------------------------ helpers

    private fun runScript(script: String): DaemonShellResult =
        runCatching { shell.run(script) }.getOrElse {
            if (it is kotlinx.coroutines.CancellationException) throw it
            if (it is InterruptedException) { Thread.currentThread().interrupt(); throw it }
            DaemonShellResult(-1, it.toString())
        }

    private fun fail(name: String, code: String, detail: String = ""): LiteWebRestoreStep =
        LiteWebRestoreStep(name, false, code, detail)

    private fun ok(name: String, detail: String = ""): LiteWebRestoreStep =
        LiteWebRestoreStep(name, true, detail = detail)

    private fun failureDetail(result: DaemonShellResult): String {
        val marker = result.output.lineSequence()
            .firstOrNull { it.contains(ParasiteMarkers.FAIL) }
            ?.trim()
            .orEmpty()
        return when {
            marker.isNotEmpty() -> marker
            result.code != 0 -> "exit=${result.code};${result.output.trim()}"
            else -> "missing_success_marker"
        }
    }

    private companion object {
        val PACKAGE = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")
    }
}

/** root 脚本执行结果（不依赖 recovery 包的命令模型，主机测试可直接构造）。 */
data class DaemonShellResult(val code: Int, val output: String)

/** daemon 内的 root 执行入口（生产 = `RuntimeRecoveryCommandRunner` 的等价实现）。 */
fun interface DaemonShell {
    fun run(script: String): DaemonShellResult
}

/** 撤销宿主 su 授权的结果（[code] 只在 [ok] = false 时有意义）。 */
data class DaemonRevokeResult(val ok: Boolean, val code: String = "", val detail: String = "")

fun interface DaemonSuAuthRevoke {
    fun revoke(hostPackage: String): DaemonRevokeResult
}

object DaemonUnavailableSuAuthRevoke : DaemonSuAuthRevoke {
    override fun revoke(hostPackage: String): DaemonRevokeResult = DaemonRevokeResult(
        ok = false,
        code = LiteWebUnhideCodes.SU_AUTH_BACKEND_UNAVAILABLE,
        detail = "no su_auth backend in this daemon",
    )
}

object DaemonSelfStop {
    const val DEFAULT_DELAY_MILLIS: Long = 1_500L

    fun schedule(
        delayMillis: Long = DEFAULT_DELAY_MILLIS,
        halt: (Int) -> Unit = { code -> Runtime.getRuntime().halt(code) },
    ): Boolean = runCatching {
        val cleanup = DaemonProcessLease.capturePublishedPidCleanup()
        val worker = Thread(
            {
                runCatching { Thread.sleep(delayMillis) }
                cleanup()
                runCatching { halt(0) }
            },
            "pool-stop",
        )
        worker.isDaemon = false
        worker.start()
        worker.isAlive
    }.getOrDefault(false)

    fun selfPid(): Int? = runCatching {
        File("/proc/self").canonicalPath.substringAfterLast('/').toIntOrNull()
    }.getOrNull()
}
