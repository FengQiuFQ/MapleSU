package dev.maplesu.manager.recovery

import android.widget.Toast
import android.content.Context
import android.content.pm.PackageManager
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
import dev.maplesu.manager.litehidden.RecoveryIdentity
import dev.maplesu.manager.litehidden.HostManifestCodec
import dev.maplesu.manager.litehidden.ParasitePaths
import dev.maplesu.manager.litehidden.ProductionHiddenEnv
import dev.maplesu.manager.liteweb.daemon.DaemonManagerUninstall
import dev.maplesu.manager.runtime.authorization.AndroidApplicationIdentities
import dev.maplesu.manager.runtime.authorization.ApplicationIdentity
import dev.maplesu.manager.workmode.Hashes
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
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import org.json.JSONObject
import org.json.JSONArray
import java.io.File
import java.security.MessageDigest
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
    private data class Partial(val manager: ApplicationIdentity, val target: ApplicationIdentity,
        val generation: String, val sourceGeneration: String, val host: String, val boot: String, val activation: Any?)
    private data class Pending(val nonce: String?, val config: LiteWebDaemonConfig, val partial: Partial? = null)
    private data class ConfirmationResult(val ok: Boolean, val code: String = "", val nextPending: Pending? = null)
    private val partialRecords by lazy { activity.getSharedPreferences("manager_restore_operations", Context.MODE_PRIVATE) }
    private var partialDispatched by mutableStateOf(false)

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
            confirmEnabled = !confirming && !(restored.partial != null && partialDispatched),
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
                    ?: return@repeatOnLifecycle
                if (activity.isFinishing || activity.isDestroyed) return@repeatOnLifecycle
                if (restored.partial == null) observeRestore()
                partialDispatched = restored.partial?.let { partialRecords.contains(it.sourceGeneration) } == true
                failureCode = if (partialDispatched) "RESTORE_PARTIAL_ALREADY_SUBMITTED" else null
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

    private fun boot() = File("/proc/sys/kernel/random/boot_id").readText().trim()

    private fun partialCurrent(partial: Partial): Boolean = runCatching {
        val identities = AndroidApplicationIdentities(activity)
        ModeRuntime.activation === partial.activation && ModeRuntime.active == WorkMode.LITE &&
            boot() == partial.boot && identities.read(partial.manager.uid) == partial.manager &&
            identities.read(partial.target.uid) == partial.target
    }.getOrDefault(false)

    private fun loadPartial(config: LiteWebDaemonConfig): Pending? {
        if (config.workMode != "LITE") return null
        check(ModeRuntime.active == WorkMode.LITE) { "RESTORE_MODE_CHANGED" }
        val activation = ModeRuntime.activation
        val currentBoot = boot()
        val identities = AndroidApplicationIdentities(activity)
        val manager = checkNotNull(identities.read(android.os.Process.myUid()))
        val installed = checkNotNull(manager.members[activity.packageName])
        val sdk = UltraSdkCredentials.client(activity, UltraSdkCredentials.captureOwnerMarker(activity))
        val runner = UltraEnvRootRunner(sdk)
        val fs = RootRecoveryFs(HiddenRootRunner(runner::run))
        val ticket = fs.read(ManagerRestoreHandover.PATH)?.toString(Charsets.UTF_8)?.trim()
        if (ticket != null) {
            val parsed = checkNotNull(ManagerRestoreHandover.LINE.matchEntire(ticket))
            if (parsed.groupValues[1] == "pending") return null
        }
        val identity = checkNotNull(RecoveryIdentity.parse(fs.read(ParasitePaths.IDENTITY_FILE)?.toString(Charsets.UTF_8)))
        check(identity.uid == manager.uid && identity.packageName == activity.packageName) { "RESTORE_IDENTITY_CHANGED" }
        val receipt = fs.read(DaemonManagerUninstall.RECEIPT_PATH)?.toString(Charsets.UTF_8)?.trim()
        check(receipt == "${DaemonManagerUninstall.MARKER} ABSENT uid=${manager.uid} data=retained") {
            "RESTORE_REMOVAL_RECEIPT_CHANGED"
        }
        val verification = RecoveryBundle(fs).verify()
        val manifest = checkNotNull(verification.manifest?.takeIf { verification.ok }) { "RESTORE_BUNDLE_CHANGED" }
        check(manifest.packageName == activity.packageName) { "RESTORE_PACKAGE_CHANGED" }
        // The protected APK may precede the current signed update; compare its real signer.
        val archive = File.createTempFile("maplesu-recovery-", ".apk", activity.cacheDir)
        try {
            val copied = runner.run("cp '${RecoveryPaths.APK}' '${archive.absolutePath}' && " +
                "chown ${manager.uid}:${manager.uid} '${archive.absolutePath}' && chmod 600 '${archive.absolutePath}'")
            check(copied.code == 0 && Hashes.sha256(archive) == manifest.apkSha256) { "RESTORE_APK_CHANGED" }
            val info = checkNotNull(activity.packageManager.getPackageArchiveInfo(archive.absolutePath,
                PackageManager.GET_SIGNING_CERTIFICATES))
            val signers = checkNotNull(info.signingInfo?.apkContentsSigners).map {
                MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).joinToString("") { value -> "%02x".format(value.toInt() and 255) }
            }.toSet()
            check(info.packageName == activity.packageName && signers.isNotEmpty() && signers == installed.signers) {
                "RESTORE_SIGNER_CHANGED"
            }
        } finally { archive.delete() }
        val host = LiteHiddenRuntimeProxy.activeHostPackage()
        check(host.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+"))) { "RESTORE_HOST_MISSING" }
        val hostBytes = checkNotNull(fs.read(ParasitePaths.manifestPath(host)))
        val hostManifest = checkNotNull(HostManifestCodec.decode(hostBytes.toString(Charsets.UTF_8)))
        val hostInfo = activity.packageManager.getApplicationInfo(host, 0)
        check(hostManifest.isComplete && hostManifest.packageName == host &&
            hostManifest.libraryDir == hostInfo.nativeLibraryDir) { "RESTORE_HOST_CHANGED" }
        val target = checkNotNull(identities.read(hostInfo.uid))
        val status = restoreStatus(config)
        val steps = status.optJSONArray("steps") ?: return null
        val completed = (0 until steps.length()).map { steps.optString(it) }
        if (status.optBoolean("ok", true) || status.optString("code") != RestoreCodes.DATA_VERIFY_FAILED ||
            status.optBoolean("awaitingConfirmation", true) || status.optBoolean("completed", true) ||
            status.optBoolean("restoring", true) || !completed.containsAll(listOf("verify:ok", "apk_sha:ok",
                "apk_stage:ok", "pm_install:ok", "pm_path:ok", "launcher:ok")) ||
            completed.none { it.startsWith("data:failed(") }) return null
        val generation = Hashes.sha256((manifest.integritySha256 + "\n" + manifest.createdAt + "\n" +
            manager.uid + "\n" + installed.firstInstallTime + "\n" + installed.lastUpdateTime + "\n" + installed.apkPath +
            "\n" + installed.signers.sorted().joinToString(",") + "\n" + target.uid + "\n" +
            target.members.toSortedMap().entries.joinToString("\n") { (name, member) ->
                "$name:${member.firstInstallTime}:${member.lastUpdateTime}:${member.apkPath}:${member.signers.sorted()}"
            } + "\n" + Hashes.sha256(hostBytes))
            .toByteArray(Charsets.UTF_8))
        val sourceGeneration = Hashes.sha256((manifest.integritySha256 + "\n" + manifest.createdAt + "\n" +
            Hashes.sha256(hostBytes)).toByteArray(Charsets.UTF_8))
        val partial = Partial(manager, target, generation, sourceGeneration, host, currentBoot, activation)
        check(partialCurrent(partial)) { "RESTORE_SESSION_CHANGED" }
        return Pending(null, config, partial)
    }

    private fun restoreStatus(config: LiteWebDaemonConfig): JSONObject {
        val connection = URI("http://127.0.0.1:${config.port}/x7k9f/${config.token}/api/restore/status")
            .toURL().openConnection() as HttpURLConnection
        return try {
            connection.requestMethod = "GET"
            connection.instanceFollowRedirects = false
            connection.connectTimeout = 3_000
            connection.readTimeout = 3_000
            check(connection.responseCode == 200) { "RESTORE_STATUS_UNAVAILABLE" }
            JSONObject(connection.inputStream.bufferedReader().use { it.readText() })
        } finally { connection.disconnect() }
    }

    private suspend fun finishPartial(restored: Pending): ConfirmationResult {
        val partial = checkNotNull(restored.partial)
        if (partialRecords.contains(partial.sourceGeneration)) return ConfirmationResult(false, "RESTORE_PARTIAL_ALREADY_SUBMITTED")
        val current = load().getOrThrow()
        if (current != restored || !partialCurrent(partial)) return ConfirmationResult(false, "RESTORE_SESSION_CHANGED")
        val operation = currentCoroutineContext()
        val backend = ProductionHiddenEnv.create(activity) { operation.isActive && partialCurrent(partial) }
            ?: return ConfirmationResult(false, "RESTORE_BACKEND_UNAVAILABLE")
        currentCoroutineContext().ensureActive()
        val record = JSONObject().put("phase", "submitted").put("installation", partial.generation)
            .put("host", partial.host).put("managerUid", partial.manager.uid)
            .put("managerFirstInstallTime", partial.manager.firstInstallTime)
            .put("managerLastUpdateTime", partial.manager.lastUpdateTime).put("managerApkPath", partial.manager.apkPath)
            .put("managerSigners", JSONArray(partial.manager.signers.sorted())).put("hostUid", partial.target.uid)
            .put("hostFirstInstallTime", partial.target.firstInstallTime)
            .put("hostLastUpdateTime", partial.target.lastUpdateTime).put("hostApkPath", partial.target.apkPath)
            .put("hostSigners", JSONArray(partial.target.signers.sorted()))
        if (!partialRecords.edit().putString(partial.sourceGeneration, record.toString()).commit()) {
            return ConfirmationResult(false, "RESTORE_PARTIAL_RECORD_FAILED")
        }
        partialDispatched = true
        val result = try { backend.deactivate(partial.host) } catch (error: Exception) {
            runCatching {
                partialRecords.edit().putString(partial.sourceGeneration, record.put("phase", "unknown")
                    .put("exception", error.javaClass.name).put("detail", error.message).toString()).commit()
            }
            if (error is CancellationException) throw error
            return ConfirmationResult(false, "RESTORE_PARTIAL_RESULT_UNKNOWN")
        }
        val saved = record.put("phase", "returned").put("ok", result.success).put("code", result.code)
            .put("hostSoRestored", result.hostSoRestored).put("suAuthRevoked", result.suAuthRevoked)
            .put("daemonStopped", result.daemonStopped).put("failedStep", result.failedStep)
            .put("steps", JSONArray(result.steps.map { step ->
                JSONObject().put("step", step.step).put("ok", step.ok).put("code", step.code).put("detail", step.detail)
                    .put("commands", JSONArray(step.rootReceipts.map { command ->
                        JSONObject().put("code", command.code).put("output", command.output).put("detail", command.detail)
                            .put("notSubmitted", command.notSubmitted).put("nativeReceipt", command.nativeReceipt)
                    }))
            }))
        runCatching { partialRecords.edit().putString(partial.sourceGeneration, saved.toString()).commit() }
        return ConfirmationResult(result.success, result.code.ifEmpty { "RESTORE_PARTIAL_FAILED" })
    }

    private fun load(): Result<Pending?> = runCatching {
        if (ModeRuntime.active == WorkMode.KSU) return@runCatching null
        // The SDK root read itself proves readiness; a separate cached probe may be stale/busy.
        val result = root().run(
            "[ \"\$(id -u)\" = 0 ] && " +
                "if [ \"\$(cat '${RecoveryPaths.HIDDEN_STATE}' 2>/dev/null)\" = 1 ]; then " +
                "printf 'MAPLESU_RESTORE_PARTIAL\\n'; cat '${RecoveryPaths.WEBUI_CONFIG}'; " +
                "elif [ ! -e '${ManagerRestoreHandover.PATH}' ]; then printf 'MAPLESU_RESTORE_NONE\\n'; " +
                "else hidden=\$(cat '${RecoveryPaths.HIDDEN_STATE}' 2>/dev/null) || exit 1; " +
                "case \"\$hidden\" in 0) cat '${ManagerRestoreHandover.PATH}' && printf '\\n' && " +
                "cat '${RecoveryPaths.WEBUI_CONFIG}';; *) exit 1;; esac; fi",
        )
        check(result.code == 0) { "RESTORE_STATE_UNAVAILABLE" }
        val lines = result.output.lineSequence().filter(String::isNotBlank).toList()
        if (lines.firstOrNull() == "MAPLESU_RESTORE_NONE") return@runCatching null
        if (lines.firstOrNull() == "MAPLESU_RESTORE_PARTIAL") {
            val config = checkNotNull(LiteWebDaemonConfig.parse(lines.drop(1).joinToString("\n")))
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
        val config = restored.config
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

