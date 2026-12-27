package dev.maplesu.manager.recovery

import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.maplesu.core.R
import com.maplesu.core.ui.component.OperationErrors
import com.maplesu.core.ui.screen.host.HiddenFlowDialog
import com.maplesu.core.ui.screen.host.HiddenFlowText
import com.maplesu.core.ui.security.HiddenStartupConfirm
import com.maplesu.core.ui.security.LiteHiddenController
import com.maplesu.core.ui.security.LiteHiddenRuntime
import dev.maplesu.manager.litehidden.LiteHiddenState
import dev.maplesu.manager.litehidden.HiddenRootRunner
import dev.maplesu.manager.litehidden.ParasitePaths
import dev.maplesu.manager.litehidden.ParasitePolicy
import dev.maplesu.manager.litehidden.ParasiteScripts
import dev.maplesu.manager.litehidden.SuAuthOutcome
import dev.maplesu.manager.litehidden.UltraEnvSuAuth
import dev.maplesu.manager.litehidden.UltraEnvRootRunner
import dev.maplesu.manager.runtime.ultra.UltraSdkCredentials
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.ui.LiteHiddenRuntimeProxy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Direct parasite cleanup & restore confirmation when Manager launches with leftover
 * `lite_hidden=1` or an uncleaned restore ticket.
 */
class ManagerRestoreConfirmation(private val activity: ComponentActivity) {
    private var job: Job? = null
    private var observationJob: Job? = null
    private var pending by mutableStateOf<Pending?>(null)
    private var confirming by mutableStateOf(false)
    private var restoreRevision by mutableLongStateOf(0L)

    private data class Pending(
        val hosts: List<String>,
        val isPartial: Boolean,
        val activation: Any? = ModeRuntime.activation,
    )

    /** Must be hosted inside KernelSUTheme so both skins use the same application dialog. */
    @Composable
    fun Content(onRestoreObserved: () -> Unit) {
        LaunchedEffect(restoreRevision) {
            if (restoreRevision > 0) onRestoreObserved()
        }
        val restored = pending ?: return
        HiddenFlowDialog(
            title = stringResource(
                if (restored.isPartial) R.string.manager_restore_partial_title
                else R.string.manager_restore_confirm_title,
            ),
            onDismiss = { if (!confirming) pending = null },
            confirmLabel = stringResource(
                if (confirming) R.string.manager_restore_confirm_progress
                else R.string.manager_restore_confirm_done,
            ),
            onConfirm = { confirm(restored) },
            dismissLabel = stringResource(R.string.manager_restore_confirm_later),
            confirmEnabled = !confirming,
            dismissEnabled = !confirming,
        ) {
            HiddenFlowText(
                stringResource(
                    if (restored.isPartial) R.string.manager_restore_partial_message
                    else R.string.manager_restore_confirm_message,
                ),
            )
        }
    }

    fun check(restart: Boolean = false) {
        if (restart && !confirming && pending == null) {
            observationJob?.cancel()
            observationJob = null
        }
        if (observationJob?.isActive == true || ModeRuntime.active == WorkMode.KSU) return
        observationJob = activity.lifecycleScope.launch {
            activity.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                if (pending != null || confirming) return@repeatOnLifecycle
                val restored = readRestoreOnceReady(attempts = 30, load = { load() })
                if (restored == null) {
                    if (LiteHiddenRuntime.currentState() == LiteHiddenState.OFF) {
                        restoreRevision++
                    }
                    return@repeatOnLifecycle
                }
                if (activity.isFinishing || activity.isDestroyed) return@repeatOnLifecycle
                pending = restored
            }
        }
    }

    private suspend fun observeRestore() {
        withContext(Dispatchers.IO) {
            synchronized(LiteHiddenController) {
                LiteHiddenRuntime.update(LiteHiddenState.OFF)
                HiddenStartupConfirm.setPending(activity, false)
            }
        }
        restoreRevision++
    }

    private fun runRoot(script: String): RecoveryCommandResult {
        return UltraEnvRootRunner(UltraSdkCredentials.client(activity)).run(script)
    }

    private fun checkedRoot(script: String, runner: HiddenRootRunner): RecoveryCommandResult {
        val result = runner.run(script)
        check(result.code == 0) {
            "RESTORE_COMMAND_FAILED code=${result.code};${result.detail};${result.output}"
        }
        return result
    }

    private fun load(): Result<Pending?> = runCatching {
        if (ModeRuntime.active == WorkMode.KSU) return@runCatching null
        val probe = runRoot(
            "[ \"\$(id -u)\" = 0 ] || exit 1\n" +
                "H=\$(cat '${RecoveryPaths.HIDDEN_STATE}' 2>/dev/null | tr -d '\\r\\n' || true)\n" +
                "T=\$(cat '${ManagerRestoreHandover.PATH}' 2>/dev/null | tr -d '\\r\\n' || true)\n" +
                "printf 'HIDDEN=%s\\nTICKET=%s\\n' \"\$H\" \"\$T\"\n" +
                "for d in '${ParasitePaths.HOST_BACKUP_ROOT}'/*; do\n" +
                "  [ -d \"\$d\" ] && printf 'HOST=%s\\n' \"\$(basename \"\$d\")\"\n" +
                "done\n" +
                "exit 0",
        )
        check(probe.code == 0) { "RESTORE_STATE_UNAVAILABLE" }
        var hiddenValue = ""
        var ticketValue = ""
        val hosts = mutableListOf<String>()
        probe.output.lineSequence().map { it.trim() }.forEach { line ->
            when {
                line.startsWith("HIDDEN=") -> hiddenValue = line.removePrefix("HIDDEN=").trim()
                line.startsWith("TICKET=") -> ticketValue = line.removePrefix("TICKET=").trim()
                line.startsWith("HOST=") -> {
                    val pkg = line.removePrefix("HOST=").trim()
                    if (PACKAGE_REGEX.matches(pkg)) hosts += pkg
                }
            }
        }
        LiteHiddenRuntimeProxy.activeHostPackage().trim().takeIf { PACKAGE_REGEX.matches(it) }?.let { hosts += it }
        val hiddenOn = hiddenValue == "1"
        val ticketPending = ticketValue.startsWith("pending:")
        if (!hiddenOn && !ticketPending) {
            if (ticketValue.isNotEmpty()) {
                runRoot("rm -f '${ManagerRestoreHandover.PATH}' '${ManagerRestoreHandover.PATH}.tmp' 2>/dev/null || true")
            }
            return@runCatching null
        }
        if (hiddenOn && !ticketPending && hosts.isEmpty()) {
            // No active parasite host directory exists while Manager is installed: heal orphan lite_hidden=1 directly.
            val runner = UltraEnvRootRunner(UltraSdkCredentials.client(activity))
            val stopped = checkedRoot(ParasiteScripts.daemonStop(), runner)
            check(stopped.output.contains(dev.maplesu.manager.litehidden.ParasiteMarkers.STOPPED)) { "DAEMON_STOP_FAILED;${stopped.output}" }
            val cleared = checkedRoot(
                "rm -f '${ParasitePaths.CLEANUP_CHECKPOINT}' '${ParasitePaths.CLEANUP_CHECKPOINT}.tmp' " +
                    "'${ParasitePaths.START_SCRIPT}' && " +
                    "mkdir -p '${RecoveryPaths.HIDDEN_STATE.substringBeforeLast('/')}' && " +
                    "printf '0' > '${RecoveryPaths.HIDDEN_STATE}' && chmod 600 '${RecoveryPaths.HIDDEN_STATE}' && " +
                    "echo MAPLESU_ORPHAN_CLEARED",
                runner,
            )
            if (cleared.code == 0 && cleared.output.contains("MAPLESU_ORPHAN_CLEARED")) {
                synchronized(LiteHiddenController) {
                    LiteHiddenRuntime.update(LiteHiddenState.OFF)
                    HiddenStartupConfirm.setPending(activity, false)
                }
                LiteHiddenRuntimeProxy.setActiveHostPackage("")
            }
            return@runCatching null
        }
        Pending(hosts = hosts.distinct(), isPartial = hiddenOn && !ticketPending)
    }

    private fun confirm(restored: Pending) {
        if (confirming || pending != restored || job?.isActive == true) return
        confirming = true
        val operationId = OperationErrors.beginOperation()
        job = activity.lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    runCatching {
                        executeUnifiedCleanup(restored) { isActive && ModeRuntime.activation === restored.activation }
                    }.onFailure {
                        if (it is CancellationException) throw it
                    }
                }
                result.exceptionOrNull()?.let {
                    OperationErrors.report("manager_restore_confirm", "${it.javaClass.simpleName}: ${it.message.orEmpty()}", operationId)
                    return@launch
                }
                if (ModeRuntime.activation !== restored.activation) return@launch
                LiteHiddenRuntimeProxy.setActiveHostPackage("")
                observeRestore()
                pending = null
                Toast.makeText(activity, R.string.manager_restore_confirm_success, Toast.LENGTH_LONG).show()
            } finally {
                confirming = false
            }
        }
    }

    private fun executeUnifiedCleanup(restored: Pending, current: () -> Boolean) {
        val runner = UltraEnvRootRunner(UltraSdkCredentials.client(activity, current))
        val hostScan = checkedRoot(
            "if [ -e '${ParasitePaths.HOST_BACKUP_ROOT}' ]; then ls '${ParasitePaths.HOST_BACKUP_ROOT}' >/dev/null || exit; fi\n" +
                "for d in '${ParasitePaths.HOST_BACKUP_ROOT}'/*; do " +
                "[ -d \"\$d\" ] || continue; basename \"\$d\" || exit; done\nexit 0",
            runner,
        )
        val liveHosts = hostScan.output.lineSequence()
            .map { it.trim() }
            .filter { PACKAGE_REGEX.matches(it) }
            .toList()
        val activePrefHost = LiteHiddenRuntimeProxy.activeHostPackage().trim()
            .takeIf { PACKAGE_REGEX.matches(it) }
        val allHosts = (restored.hosts + liveHosts + listOfNotNull(activePrefHost)).distinct()

        for (hostPkg in allHosts) {
            val savedLibDir = runner.run(ParasiteScripts.readLibDir(hostPkg)).output.trim()
            val manifestText = runner.run(ParasiteScripts.readManifest(hostPkg)).output
            val manifestLibDir = manifestText.lineSequence()
                .firstOrNull { it.trim().startsWith("libdir=") }
                ?.substringAfter('=')
                ?.trim()
                .orEmpty()
            val libDir = when {
                ParasitePolicy.isAbsolutePath(savedLibDir) -> savedLibDir
                ParasitePolicy.isAbsolutePath(manifestLibDir) -> manifestLibDir
                else -> ""
            }
            val label = runner.run(ParasiteScripts.readLabel(hostPkg)).output.trim()
            val restoredHost = checkedRoot(ParasiteScripts.restore(hostPkg, libDir, label), runner)
            check(restoredHost.output.contains(dev.maplesu.manager.litehidden.ParasiteMarkers.RESTORE_OK)) {
                "RESTORE_HOST_SO_FAILED;${restoredHost.output}"
            }
            val removed = checkedRoot(ParasiteScripts.removeLoader(libDir, hostPkg), runner)
            check(removed.output.contains(dev.maplesu.manager.litehidden.ParasiteMarkers.LOADER_GONE)) {
                "LOADER_DELETE_FAILED;${removed.output}"
            }
            val revoked = UltraEnvSuAuth(activity, current).revoke(hostPkg)
            check(revoked.ok) { "SU_AUTH_REVOKE_FAILED;${(revoked as? SuAuthOutcome.Failed)?.detail.orEmpty()}" }
        }

        val stopped = checkedRoot(ParasiteScripts.daemonStop(), runner)
        check(stopped.output.contains(dev.maplesu.manager.litehidden.ParasiteMarkers.STOPPED)) { "DAEMON_STOP_FAILED;${stopped.output}" }
        checkedRoot(
            "mkdir -p '${RecoveryPaths.HIDDEN_STATE.substringBeforeLast('/')}' && " +
                "printf '0' > '${RecoveryPaths.HIDDEN_STATE}' && chmod 600 '${RecoveryPaths.HIDDEN_STATE}' && " +
                "[ \"\$(cat '${RecoveryPaths.HIDDEN_STATE}')\" = 0 ] && " +
                "rm -rf '${ParasitePaths.HOST_BACKUP_ROOT}'/* && " +
                "rm -f " +
                "'${ParasitePaths.IDENTITY_FILE}' '${ParasitePaths.IDENTITY_TEMP}' " +
                "'${ParasitePaths.CLEANUP_CHECKPOINT}' '${ParasitePaths.CLEANUP_CHECKPOINT}.tmp' " +
                "'${ParasitePaths.START_SCRIPT}' '${ParasitePaths.PID_FILE}' && " +
                "rm -f '${ManagerRestoreHandover.PATH}' '${ManagerRestoreHandover.PATH}.tmp'",
            runner,
        )
    }

    private companion object {
        val PACKAGE_REGEX = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")
    }
}
