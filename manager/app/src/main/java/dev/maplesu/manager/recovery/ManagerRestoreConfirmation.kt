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
import com.maplesu.core.ui.screen.host.HiddenFlowDialog
import com.maplesu.core.ui.screen.host.HiddenFlowText
import com.maplesu.core.ui.screen.host.hiddenFlowColors
import com.maplesu.core.ui.security.HiddenStartupConfirm
import com.maplesu.core.ui.security.LiteHiddenController
import com.maplesu.core.ui.security.LiteHiddenRuntime
import dev.maplesu.manager.litehidden.LiteHiddenState
import dev.maplesu.manager.litehidden.UltraEnvRootRunner
import dev.maplesu.manager.litehidden.HiddenRootRunner
import dev.maplesu.manager.litehidden.RootRecoveryFs
import dev.maplesu.manager.litehidden.HostManifestCodec
import dev.maplesu.manager.litehidden.ParasitePaths
import dev.maplesu.manager.litehidden.ParasiteScripts
import dev.maplesu.manager.liteweb.daemon.DaemonLiteHiddenPort
import dev.maplesu.manager.liteweb.daemon.DaemonParasiteUnhide
import dev.maplesu.manager.liteweb.daemon.DaemonShell
import dev.maplesu.manager.liteweb.daemon.DaemonShellResult
import dev.maplesu.manager.liteweb.daemon.UltraSdkSuAuthRevoke
import dev.maplesu.manager.workmode.ui.LiteHiddenRuntimeProxy
import dev.maplesu.manager.liteweb.daemon.LiteWebDaemonConfig
import dev.maplesu.manager.runtime.ultra.UltraSdkCredentials
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URI

/** The daemon stays independent until a foreground manager and the user both acknowledge it. */
class ManagerRestoreConfirmation(private val activity: ComponentActivity) {
    private var job: Job? = null
    private var observationJob: Job? = null
    private var pending by mutableStateOf<Pending?>(null)
    private var confirming by mutableStateOf(false)
    private var failureCode by mutableStateOf<String?>(null)
    private var restoreRevision by mutableLongStateOf(0L)
    private data class Partial(val host: String, val boot: String, val activation: Any?)
    private data class Pending(val nonce: String?, val config: LiteWebDaemonConfig?, val partial: Partial? = null)
    private data class ConfirmationResult(val ok: Boolean, val code: String = "", val nextPending: Pending? = null)

    /** Must be hosted inside KernelSUTheme so both skins use the same application dialog. */
    @Composable
    fun Content(onRestoreObserved: () -> Unit) {
        LaunchedEffect(restoreRevision) {
            if (restoreRevision > 0) onRestoreObserved()
        }
        val restored = pending ?: return
        HiddenFlowDialog(
            title = stringResource(if (restored.partial != null) R.string.manager_restore_partial_title
                else R.string.manager_restore_confirm_title),
            onDismiss = { if (!confirming) pending = null },
            confirmLabel = stringResource(if (confirming) R.string.manager_restore_confirm_progress
                else R.string.manager_restore_confirm_done),
            onConfirm = { confirm(restored) },
            dismissLabel = stringResource(R.string.manager_restore_confirm_later),
            confirmEnabled = !confirming,
            dismissEnabled = !confirming,
        ) {
            HiddenFlowText(stringResource(if (restored.partial != null) R.string.manager_restore_partial_message
                else R.string.manager_restore_confirm_message))
            failureCode?.let { code ->
                HiddenFlowText(stringResource(if (restored.partial != null) R.string.manager_restore_partial_result
                    else R.string.manager_restore_confirm_retry_code, code),
                    color = hiddenFlowColors().error)
            }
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
                // Identity recovery runs asynchronously on startup. Missing keys are
                // retriable observations, and each foreground entry gets a fresh attempt.
                val restored = readRestoreOnceReady(attempts = 30, load = { load() })
                if (restored == null) {
                    if (LiteHiddenRuntime.currentState() == LiteHiddenState.OFF) {
                        restoreRevision++
                    }
                    return@repeatOnLifecycle
                }
                if (activity.isFinishing || activity.isDestroyed) return@repeatOnLifecycle
                if (restored.partial == null) observeRestore()
                failureCode = null
                pending = restored
            }
        }
    }

    private suspend fun observeRestore() {
        withContext(Dispatchers.IO) {
            // A late hidden-state read must finish before publishing the verified OFF state.
            synchronized(LiteHiddenController) {
                LiteHiddenRuntime.update(LiteHiddenState.OFF)
                HiddenStartupConfirm.setPending(activity, false)
            }
        }
        restoreRevision++
    }

    private fun root() = UltraEnvRootRunner(UltraSdkCredentials.client(activity))

    private fun boot() = dev.maplesu.manager.runtime.BootId.read().orEmpty()

    private fun partialCurrent(partial: Partial): Boolean = runCatching {
        ModeRuntime.activation === partial.activation && ModeRuntime.active == WorkMode.LITE &&
            boot() == partial.boot
    }.getOrDefault(false)

    private fun loadPartial(config: LiteWebDaemonConfig?): Pending? {
        if (config != null && config.workMode != "LITE") return null
        if (ModeRuntime.active != WorkMode.LITE || HiddenStartupConfirm.isPending(activity)) return null
        val activation = ModeRuntime.activation
        val currentBoot = boot()
        val runner = root()
        val fs = RootRecoveryFs(HiddenRootRunner(runner::run))
        val ticket = fs.read(ManagerRestoreHandover.PATH)?.toString(Charsets.UTF_8)?.trim()
        if (ticket != null) {
            val parsed = ManagerRestoreHandover.LINE.matchEntire(ticket)
            if (parsed?.groupValues?.get(1) == "pending" && config != null) {
                return Pending(parsed.groupValues[2], config)
            }
        }
        val discoveredHosts = runner.run(
            "for d in '${ParasitePaths.RECOVERY}/host'/*; do " +
                "[ -d \"\$d\" ] && [ -s \"\$d/host.manifest\" ] && basename \"\$d\"; done",
        ).takeIf { it.code == 0 }?.output?.lineSequence()
            ?.map { it.trim() }
            ?.filter { it.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")) }
            ?.toList()
            .orEmpty()
        val validHosts = discoveredHosts.filter { candidate ->
            val manifestBytes = fs.read(ParasitePaths.manifestPath(candidate)) ?: return@filter false
            HostManifestCodec.decode(manifestBytes.toString(Charsets.UTF_8))?.isComplete == true
        }
        if (validHosts.isEmpty()) {
            // No active parasite host exists while Manager APK is installed: heal orphan lite_hidden=1 directly.
            val cleared = runner.run(
                "${ParasiteScripts.daemonStop()}\n" +
                    "printf '0' > '${RecoveryPaths.HIDDEN_STATE}' && chmod 600 '${RecoveryPaths.HIDDEN_STATE}' && " +
                    "[ \"\$(cat '${RecoveryPaths.HIDDEN_STATE}' 2>/dev/null)\" = 0 ] && echo MAPLESU_ORPHAN_CLEARED",
            )
            if (cleared.code == 0 && cleared.output.contains("MAPLESU_ORPHAN_CLEARED")) {
                synchronized(LiteHiddenController) {
                    LiteHiddenRuntime.update(LiteHiddenState.OFF)
                    HiddenStartupConfirm.setPending(activity, false)
                }
                LiteHiddenRuntimeProxy.setActiveHostPackage("")
            }
            return null
        }
        val preferred = LiteHiddenRuntimeProxy.activeHostPackage()
        val host = if (preferred in validHosts) preferred else validHosts.first()
        return Pending(null, config, Partial(host, currentBoot, activation))
    }

    private suspend fun finishPartial(restored: Pending): ConfirmationResult {
        val partial = checkNotNull(restored.partial)
        if (!partialCurrent(partial)) return ConfirmationResult(false, "RESTORE_SESSION_CHANGED")
        val runner = root()
        val shell = DaemonShell { script -> runner.run(script).let { DaemonShellResult(it.code, it.output) } }
        val hiddenPort = DaemonLiteHiddenPort(RecoveryPaths.HIDDEN_STATE)
        val unhide = DaemonParasiteUnhide(
            shell = shell,
            hiddenState = hiddenPort,
            revokeSuAuth = UltraSdkSuAuthRevoke(shell),
            selfStop = {
                val stopped = runner.run(ParasiteScripts.daemonStop())
                stopped.code == 0
            },
            clearIdentityOnSuccess = true,
        )
        val steps = unhide.deactivate()
        val failed = steps.firstOrNull { !it.ok && it.name != "cleanup_stale_backups" }
        if (failed != null) {
            return ConfirmationResult(false, failed.error.ifEmpty { "RESTORE_PARTIAL_FAILED" })
        }
        unhide.archiveRestoredBackups()
        return ConfirmationResult(true)
    }

    private fun load(): Result<Pending?> = runCatching {
        if (ModeRuntime.active == WorkMode.KSU) return@runCatching null
        // The SDK root read itself proves readiness; a separate cached probe may be stale/busy.
        val result = root().run(
            "[ \"\$(id -u)\" = 0 ] && " +
                "if [ \"\$(cat '${RecoveryPaths.HIDDEN_STATE}' 2>/dev/null)\" = 1 ]; then " +
                "printf 'MAPLESU_RESTORE_PARTIAL\\n'; cat '${RecoveryPaths.WEBUI_CONFIG}' 2>/dev/null || true; " +
                "elif [ ! -e '${ManagerRestoreHandover.PATH}' ]; then printf 'MAPLESU_RESTORE_NONE\\n'; " +
                "else hidden=\$(cat '${RecoveryPaths.HIDDEN_STATE}' 2>/dev/null) || exit 1; " +
                "case \"\$hidden\" in 0) cat '${ManagerRestoreHandover.PATH}' && printf '\\n' && " +
                "cat '${RecoveryPaths.WEBUI_CONFIG}';; *) exit 1;; esac; fi",
        )
        check(result.code == 0) { "RESTORE_STATE_UNAVAILABLE" }
        val lines = result.output.lineSequence().filter(String::isNotBlank).toList()
        if (lines.firstOrNull() == "MAPLESU_RESTORE_NONE") return@runCatching null
        if (lines.firstOrNull() == "MAPLESU_RESTORE_PARTIAL") {
            val config = LiteWebDaemonConfig.parse(lines.drop(1).joinToString("\n"))
            return@runCatching loadPartial(config)
        }
        val ticket = checkNotNull(ManagerRestoreHandover.LINE.matchEntire(lines.firstOrNull().orEmpty())) {
            "RESTORE_TICKET_INVALID"
        }
        if (ticket.groupValues[1] != "pending") return@runCatching null
        val config = checkNotNull(LiteWebDaemonConfig.parse(lines.drop(1).joinToString("\n"))) { "RESTORE_CONFIG_INVALID" }
        if (config.workMode != "LITE") return@runCatching null
        Pending(ticket.groupValues[2], config)
    }

    private fun confirm(restored: Pending) {
        if (confirming || pending != restored || job?.isActive == true) return
        confirming = true
        failureCode = null
        job = activity.lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    if (restored.partial != null) return@withContext runCatching { finishPartial(restored) }.getOrElse {
                        if (it is CancellationException) throw it
                        ConfirmationResult(false, "RESTORE_PARTIAL_VERIFY_FAILED")
                    }
                    val response = runCatching {
                        val current = readRestoreOnceReady(load = { load() })
                        if (current == null || current.nonce != restored.nonce) {
                            ConfirmationResult(false, "RESTORE_SESSION_CHANGED", nextPending = current)
                        } else {
                            postConfirmation(current)
                        }
                    }.getOrElse {
                        if (it is CancellationException) throw it
                        ConfirmationResult(false, "RESTORE_REQUEST_FAILED")
                    }
                    // The confirmation may have committed just before its HTTP reply was lost.
                    if (!response.ok && confirmed(restored)) ConfirmationResult(true) else response
                }
                if (restored.partial != null && !partialCurrent(restored.partial)) return@launch
                if (result.ok) {
                    if (restored.partial != null) LiteHiddenRuntimeProxy.setActiveHostPackage("")
                    observeRestore()
                    pending = null
                    Toast.makeText(activity, R.string.manager_restore_confirm_success, Toast.LENGTH_LONG).show()
                } else {
                    // Keep the same themed dialog open; neither dismissal nor failure closes the web service.
                    result.nextPending?.let { pending = it }
                    failureCode = result.code
                }
            } finally {
                confirming = false
            }
        }
    }

    private fun postConfirmation(restored: Pending): ConfirmationResult {
        val config = restored.config ?: return ConfirmationResult(false, "RESTORE_CONFIG_INVALID")
        val url = "http://127.0.0.1:${config.port}/x7k9f/${config.token}/api/manager/confirm"
        val connection = URI(url).toURL().openConnection() as HttpURLConnection
        return try {
            connection.requestMethod = "POST"
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 3_000
            connection.readTimeout = 60_000
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.outputStream.use {
                it.write(JSONObject().put("nonce", restored.nonce).toString().toByteArray(Charsets.UTF_8))
            }
            val status = connection.responseCode
            val body = (if (status in 200..299) connection.inputStream else connection.errorStream)
                ?.bufferedReader()?.use { it.readText() }.orEmpty()
            val json = JSONObject(body)
            val ok = status == 200 && json.optBoolean("ok", false)
            val code = json.optString("code").takeIf { it.matches(Regex("^[A-Z][A-Z0-9_]{0,79}$")) }
            ConfirmationResult(ok, if (ok) "" else code ?: "RESTORE_CONFIRM_FAILED")
        } finally {
            connection.disconnect()
        }
    }

    private fun confirmed(restored: Pending): Boolean = runCatching {
        val saved = root().run(
            "[ \"\$(id -u)\" = 0 ] && [ \"\$(cat '${RecoveryPaths.HIDDEN_STATE}')\" = 0 ] && " +
                "cat '${ManagerRestoreHandover.PATH}'",
        )
        saved.code == 0 && saved.output.trim() == "confirmed:${restored.nonce}"
    }.getOrDefault(false)
}

