package dev.maplesu.manager.runtime.ultra

import dev.maplesu.manager.compat.ultraPreferences

import android.content.Context
import android.os.Looper
import android.util.Log
import dev.maplesu.manager.modules.UltraRootKeyStore
import dev.maplesu.manager.runtime.withPageDeadline
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.service.ModeSwitchProgress
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.superuser.LiteImplantCodes
import dev.maplesu.manager.workmode.superuser.LiteImplantQuiesceGate
import dev.maplesu.manager.workmode.ui.WorkModeSwitchSession
import java.io.File

/**
 * Startup re-identifies the current signed installation before entering this setup.
 * The SDK performs installation after the existing durable submission guard.
 * Only a confirmed pre-submission failure permits retry in the same boot.
 * The current SDK Running reply is reused; other observations do not gate the SDK call.
 */
object UltraEnvironmentAutoSetup {

    private const val TAG = "MapleSUUltraAutoSetup"
    private const val PREFS = "ultra-auto-setup"
    private const val KEY_LAST_BOOT = "lastBootId"
    private const val KEY_SUBMITTED_BOOT = "submittedBootId"
    private const val KEY_COMPLETED_BOOT = "completedBootId"

    @Volatile
    private var processBootId: String? = null

    init {
        dev.maplesu.manager.runtime.BootId.registerFallback(::hostBootIdFallback)
    }

    private val unsubmittedGuard = UltraKnownUnsubmittedGuard("INSTALL_GUARD_CLEAR_FAILED")

    data class Result(val attempted: Boolean, val installed: Boolean, val reason: String,
                      val sdkReceipts: List<NativeReceipt> = emptyList(),
                      val authorizationImport: dev.maplesu.manager.runtime.authorization.SuperuserControl.Result? = null,
                      val authorizationReconciled: Boolean? = null) {
        override fun toString() = "Result(attempted=$attempted, installed=$installed, reason=$reason)"
        val installationFailed: Boolean get() = UltraEnvironmentUpgrade.isPreparationFailure(reason)

        internal fun guardCleanupScopeReason(): String? {
            val recovery = reason.substringAfter(";recovery=", "").substringBefore(';')
            if (!reason.contains(";cleanup=INSTALL_GUARD_CLEAR_FAILED:") &&
                !reason.contains(";cleanup=IDLE_GUARD_CLEAR_FAILED:") &&
                !recovery.startsWith("INSTALL_GUARD_CLEAR_FAILED:") &&
                !recovery.startsWith("IDLE_GUARD_CLEAR_FAILED:") &&
                recovery != "INSTALL_GUARD_CLEAR_FAILED_GUARD_CHANGED" &&
                recovery != "IDLE_GUARD_CLEAR_FAILED_GUARD_CHANGED") return null
            val scope = ";scope=SDK_IDENTITY_SCOPE_CHANGED"
            return if (reason.endsWith(scope)) reason else "$reason$scope"
        }
    }

    /** Result of resolving the authorization scope immediately after a HotLoad pass. */
    internal data class AuthorizationScopeResolution(
        val scopeCaptured: Boolean,
        val installed: Boolean,
        val reason: String,
    )

    /**
     * A scope-capture failure right after HotLoad must not mask a genuinely Running
     * environment: re-capture once with fresh markers, and if the environment is
     * verified Running report it installed with the explicit authorization-scope
     * reason while import/reconcile stay honestly pending. Not-ready environments
     * keep the original identity-scope refusal.
     */
    internal fun authorizationScopeResolution(environmentReady: Boolean, reCaptured: Boolean,
                                              failure: String?): AuthorizationScopeResolution = when {
        reCaptured -> AuthorizationScopeResolution(true, environmentReady, "")
        environmentReady -> AuthorizationScopeResolution(false, true,
            "AUTHORIZATION_SCOPE_UNAVAILABLE:${failure ?: "UNKNOWN"}")
        else -> AuthorizationScopeResolution(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
    }

    /**
     * A stored preparation failure is honored for the whole boot except when the
     * temporary-jailbreak Hook channel is now armed and the failure was a pre-submit
     * module-tools transport failure: that failure is retried through the Hook
     * transport in this same boot (the preparation script never submitted work).
     */
    internal fun preparationFailureToHonor(hook: Boolean, stored: String?): String? =
        stored?.takeUnless { hook && UltraEnvironmentUpgrade.isRetryableTransportPreparationFailure(it) }

    /**
     * Terminal reason for the Hook route when the boot-SDK session is not bound yet.
     * This branch must never fall through to the native SDK installer: its
     * preparation would be issued through the native transport and only record
     * ERR_MODULE_NO_BOOT. The next pass binds the session and runs HotLoad instead.
     */
    internal fun hookWithoutSessionReason(): String = "HOTLOAD_SESSION_PENDING"

    /** Startup and foreground requests reconcile the current environment; idempotent. */
    fun ensure(context: Context): Result = ensure(context) { true }

    internal fun ensure(context: Context, current: () -> Boolean): Result {
        if (!current()) return Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
        val bootId = currentBootId()
        val result = ensureForBoot(context, bootId, current)
        // App-owned evidence survives loss of both the SDK and the standard SU channel.
        if (current()) runCatching {
            context.ultraPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString("lastObservedBoot", bootId)
                .putLong("lastObservedAt", System.currentTimeMillis())
                .putString("lastResult", "attempted=${result.attempted} installed=${result.installed} reason=${result.reason}")
                .apply()
        }
        return if (current()) result else result.copy(
            installed = false,
            reason = result.guardCleanupScopeReason()
                ?: if (result.installationFailed) "${result.reason};scope=SDK_IDENTITY_SCOPE_CHANGED"
                else if (result.reason == "AUTHORIZATION_SYNC_PENDING") result.reason
                else "SDK_IDENTITY_SCOPE_CHANGED",
        )
    }

    /** Read back an existing automatic submission; this path never submits installation work. */
    @Synchronized
    internal fun reconcileStartupSubmission(context: Context, current: () -> Boolean): Result? {
        check(Looper.myLooper() != Looper.getMainLooper()) {
            "ULTRA_AUTO_SETUP_BACKGROUND_THREAD_REQUIRED"
        }
        val appContext = context.applicationContext
        val bootId = currentBootId() ?: return null
        val prefs = appContext.ultraPreferences(PREFS, Context.MODE_PRIVATE)
        if (!submissionHeld(prefs.all[KEY_SUBMITTED_BOOT]) &&
            !submissionHeld(UltraIdleEnvironmentRecovery.submittedBoot(appContext))) return null
        val marker = UltraSdkCredentials.captureOwnerMarker(appContext)
        val deadline = dev.maplesu.manager.runtime.PageReadDeadline.currentNanos()
        fun scopeCurrent() = current() && marker() && currentBootId() == bootId &&
            (deadline == null || deadline - System.nanoTime() > 0) && blockedReason(appContext) == null
        val client = UltraSdkCredentials.client(appContext, ::scopeCurrent)
        val reconciled = reconcileSubmitted(appContext, bootId, client, ::scopeCurrent)
        val result = Result(false, reconciled,
            if (reconciled) "INSTALL_RECONCILED" else "INSTALL_RECONCILIATION_REQUIRED")
        // Failed readback retains the original submission and its last recorded failure.
        if (reconciled && scopeCurrent()) runCatching {
            prefs.edit().putString("lastObservedBoot", bootId)
                .putLong("lastObservedAt", System.currentTimeMillis())
                .putString("lastResult", "attempted=false installed=true reason=${result.reason}").apply()
        }
        return if (scopeCurrent()) result else result.copy(installed = false, reason = "SDK_IDENTITY_SCOPE_CHANGED")
    }

    internal fun diagnostics(context: Context): String {
        val prefs = context.ultraPreferences(PREFS, Context.MODE_PRIVATE)
        return "attemptedBoot=${prefs.getString(KEY_LAST_BOOT, null)}\n" +
            "observedBoot=${prefs.getString("lastObservedBoot", null)}\n" +
            "observedAtMs=${prefs.getLong("lastObservedAt", 0L)}\n" +
            "result=${prefs.getString("lastResult", "NOT_OBSERVED")}\n"
    }

    internal fun ensureForBoot(context: Context, bootId: String?): Result =
        ensureForBoot(context, bootId) { true }

    @Synchronized
    internal fun ensureForBoot(context: Context, bootId: String?, current: () -> Boolean): Result {
        check(Looper.myLooper() != Looper.getMainLooper()) {
            "ULTRA_AUTO_SETUP_BACKGROUND_THREAD_REQUIRED"
        }
        val appContext = context.applicationContext
        if (!current()) return Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
        unsubmittedGuard.retryPendingCleanup()?.let { return Result(false, false, it) }
        val hook = dev.maplesu.manager.runtime.HookRootExecutor.production(appContext).available()
        if (!current()) return Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
        blockedReason(appContext, bootSession = hook || UltraSdkSession.current(appContext) != null)
            ?.let { return Result(false, false, it) }
        if (hook) {
            if (bootId.isNullOrBlank()) return Result(false, false, "BOOT_ID_UNAVAILABLE")
            val bootstrap = UltraSdkSession.bootstrap(appContext, bootId, current)
            if (!current()) return Result(bootstrap.submitted, false, "SDK_IDENTITY_SCOPE_CHANGED")
            if (!bootstrap.bound) return Result(bootstrap.submitted, false, bootstrap.reason)
        }
        if (!current()) return Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
        // A pre-submit module-tools transport failure recorded before the Hook root
        // channel was armed (e.g. a startup pass that had no Host and got
        // ERR_MODULE_NO_BOOT) is retried through the Hook transport in this same
        // boot. Verification/committed preparation failures keep waiting for an
        // explicit action.
        val storedPreparationFailure = UltraEnvironmentUpgrade.failedPreparationThisBoot(appContext)
        val preparationFailure = preparationFailureToHonor(hook, storedPreparationFailure)
        resumedInstallResult(UltraEnvironmentUpgrade.resumeFullInstall(appContext),
            UltraEnvironmentUpgrade.fullInstallPendingThisBoot(appContext),
            preparationFailure)?.let { return it }
        val session = UltraSdkSession.current(appContext)
        if (session != null) {
            val result = UltraSdkSession.ensure(appContext, session, current)
            fun observed(reason: String, imported: dev.maplesu.manager.runtime.authorization.SuperuserControl.Result? = null,
                         reconciled: Boolean? = null, installed: Boolean = false) =
                Result(result.submitted, installed, reason, result.receipts, imported, reconciled)
            if (!current()) return observed("SDK_IDENTITY_SCOPE_CHANGED")
            var scope = UltraAuthorization.captureScope(appContext, session, current)
            if (scope == null) {
                val failure = UltraAuthorization.captureScopeFailure(appContext, session, current)
                UltraSdkLogging.logSafely(Log.WARN,
                    "auto-setup authorization scope unavailable: $failure")
                // One bounded re-capture against a fresh marker snapshot: the HotLoad
                // pass may have raced the first capture. The install itself is never
                // retried here. A genuinely Running environment is not masked by an
                // authorization-scope failure; import/reconcile stay honestly pending.
                if (!Thread.currentThread().isInterrupted &&
                    UltraEnvironmentAutoSetup.currentBootId() == session.bootId) {
                    scope = UltraAuthorization.captureScope(appContext, session, current)
                }
                val resolution = authorizationScopeResolution(result.ready, scope != null, failure)
                if (scope == null || resolution.installed) {
                    return observed(resolution.reason, installed = resolution.installed)
                }
            }
            // The block above returns whenever the scope is still unavailable.
            val capturedScope = requireNotNull(scope) { "SDK_IDENTITY_SCOPE_CHANGED" }
            val imported = dev.maplesu.manager.runtime.authorization.SuperuserControl.migrate(appContext, capturedScope)
            if (!capturedScope.current()) return observed(
                if (imported.ok && imported.pendingApply) "AUTHORIZATION_SYNC_PENDING" else "SDK_IDENTITY_SCOPE_CHANGED",
                imported)
            val reconciled = dev.maplesu.manager.runtime.authorization.SuperuserControl
                .reconcilePending(appContext, capturedScope, force = true)
            if (!capturedScope.current()) return observed("SDK_IDENTITY_SCOPE_CHANGED", imported, reconciled)
            val reason = when {
                !result.ready -> result.reason
                !imported.ok -> "AUTHORIZATION_IMPORT_PENDING"
                !reconciled -> "AUTHORIZATION_SYNC_PENDING"
                else -> result.reason
            }
            return observed(reason, imported, reconciled, result.ready && imported.ok && reconciled)
        }
        if (hook) {
            // The temporary-jailbreak/Hook route owns environment setup through the
            // boot-SDK session (UltraSdkSession.ensure → HotLoad). It must never fall
            // through to the native SDK installer, whose preparation would issue the
            // module-tools script through the native transport and only record
            // ERR_MODULE_NO_BOOT. Wait for the session to be bound instead.
            return Result(false, false, hookWithoutSessionReason())
        }
        if (!current()) return Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
        if (bootId.isNullOrBlank()) return Result(false, false, "BOOT_ID_UNAVAILABLE")
        val prefs = appContext.ultraPreferences(PREFS, Context.MODE_PRIVATE)
        val marker = UltraSdkCredentials.captureOwnerMarker(appContext)
        fun scopeCurrent() = current() && marker()
        val client = UltraSdkCredentials.client(appContext, ::scopeCurrent)
        var installSkipped = false
        val reservation = unsubmittedGuard.attempt(prefs, KEY_SUBMITTED_BOOT, bootId)
        val port = object : UltraAutoSetupAttempt.Port {
            override fun blockedReason(): String? = when {
                !scopeCurrent() -> "SDK_IDENTITY_SCOPE_CHANGED"
                currentBootId() != bootId -> "BOOT_CHANGED"
                else -> UltraEnvironmentAutoSetup.blockedReason(appContext)
            }
            override fun state(): UltraEnvironmentProbe.State {
                val receipt = client.environmentState()
                return when (receipt.takeIf { it.succeeded }?.string("state")) {
                    "Running" -> UltraEnvironmentProbe.State.Running
                    "NotInstalled" -> UltraEnvironmentProbe.State.NotInstalled
                    "Fault" -> UltraEnvironmentProbe.State.Fault
                    else -> UltraEnvironmentProbe.State.Unknown
                }
            }
            override fun kernelRootVerified(): Boolean =
                scopeCurrent() && (UltraEnvironmentProbe.isKernelRootVerified(appContext) ||
                    UltraIdentityRecovery.uid(client) == 0) && scopeCurrent()
            override fun recordAttempt() {
                if (current()) prefs.edit().putString(KEY_LAST_BOOT, bootId).apply()
            }
            override fun alreadySubmitted() = submitted(appContext, bootId) ||
                UltraIdleEnvironmentRecovery.submitted(appContext, bootId)
            override fun completeSubmitted() = scopeCurrent() &&
                completeSubmitted(appContext, bootId, bootId) && scopeCurrent()
            override fun reconcileSubmitted() =
                UltraEnvironmentAutoSetup.reconcileSubmitted(appContext, bootId, client) { blockedReason() == null }
            override fun markSubmitted() = scopeCurrent() && reservation.markSubmitted()
            override fun clearUnsubmitted() = reservation.clearUnsubmitted()
            override fun install(): UltraEnvironmentInstaller.Outcome {
                if (!scopeCurrent()) {
                    installSkipped = true
                    return UltraEnvironmentInstaller.Outcome(false, "SDK_IDENTITY_SCOPE_CHANGED")
                }
                val liveKernel = UltraEnvironmentProbe.isKernelRootVerified(appContext) ||
                    UltraIdentityRecovery.uid(client) == 0
                val intent = if (liveKernel) UltraEnvironmentInstaller.Intent.BootstrapLiveKernel
                else UltraEnvironmentInstaller.Intent.InstallToBundledBuild
                return UltraEnvironmentInstaller.install(appContext, client, intent)
                    .also {
                        if (scopeCurrent() && !it.ok && it.sdkError == "POLICY_BACKEND_PREPARATION_FAILED")
                            UltraEnvironmentUpgrade.recordPreparationFailure(appContext, it)
                        Log.i(TAG, "环境自动安装 ${it.summary}")
                    }
            }
            override fun refresh() { if (scopeCurrent()) UltraEnvironmentProbe.refresh(appContext) }
        }
        val result = try {
            UltraAutoSetupAttempt.run(port, recoverIdle = { UltraIdleEnvironmentRecovery.ensure(appContext, bootId, ::scopeCurrent) })
        } catch (error: Throwable) {
            unsubmittedGuard.rememberFailure("EXCEPTION:${error.javaClass.simpleName}")
            throw error
        }
        unsubmittedGuard.rememberFailure(result.reason)
        return if (scopeCurrent()) result else result.copy(
            attempted = result.attempted && !installSkipped,
            reason = result.guardCleanupScopeReason()
                ?: if (result.installationFailed) "${result.reason};scope=SDK_IDENTITY_SCOPE_CHANGED"
                else "SDK_IDENTITY_SCOPE_CHANGED",
        )
    }

    internal fun submissionHeld(value: Any?): Boolean = value is String && value.isNotBlank()

    internal fun submitted(context: Context, bootId: String): Boolean {
        val saved = context.ultraPreferences(PREFS, Context.MODE_PRIVATE).all
        return submissionHeld(saved[KEY_SUBMITTED_BOOT]) || saved[KEY_COMPLETED_BOOT] == bootId
    }

    private fun reconcileSubmitted(context: Context, bootId: String, client: UltraRuntimeClient,
                                   current: () -> Boolean): Boolean =
        environmentUpgradeTransactionLock.withPageDeadline(onUnavailable = { code ->
            if (Thread.currentThread().isInterrupted) throw java.util.concurrent.CancellationException(code)
            false
        }) {
            val prefs = context.ultraPreferences(PREFS, Context.MODE_PRIVATE)
            val pending = prefs.all[KEY_SUBMITTED_BOOT] as? String
            val idle = UltraIdleEnvironmentRecovery.submittedBoot(context)
            if (!submissionHeld(pending) && !submissionHeld(idle)) return@withPageDeadline false
            // Automatic installation uses Boot: its retired runtime belongs to this
            // original boot until the submitted reboot has actually happened.
            if (pending == bootId) return@withPageDeadline false
            fun originalCurrent() = current() && currentBootId() == bootId &&
                prefs.all[KEY_SUBMITTED_BOOT] == pending && UltraIdleEnvironmentRecovery.submittedBoot(context) == idle
            if (!originalCurrent()) return@withPageDeadline false
            val observation = UltraInstalledIdentityProbe.readAndVerify(context, client)
            if (!originalCurrent() || !observation.verification.verified ||
                observation.identity.source != Source.Readback || observation.identity.bootId != bootId) return@withPageDeadline false
            if (submissionHeld(pending)) {
                val helper = observation.identity.helperPath ?: return@withPageDeadline false
                val bootstrap = UltraEnvironmentUpgrade.runInstalledHelper(context, client, helper, ::originalCurrent)
                    ?: return@withPageDeadline false
                if (!bootstrap.succeeded || !originalCurrent()) return@withPageDeadline false
            }
            val state = client.environmentState()
            if (!originalCurrent() || !state.succeeded || state.string("state") != "Running") return@withPageDeadline false
            if (submissionHeld(pending)) {
                val scope = UltraAuthorization.Scope(client, ::originalCurrent, ::originalCurrent)
                val initialized = dev.maplesu.manager.runtime.authorization.SuperuserControl
                    .initializeForInstallationIfAbsent(context, scope)
                if (!initialized.succeeded || !originalCurrent()) return@withPageDeadline false
                val migrated = dev.maplesu.manager.runtime.authorization.SuperuserControl.migrate(context, scope)
                if (!migrated.succeeded || !originalCurrent()) return@withPageDeadline false
                val whitelist = UltraSelfWhitelist.onEnvironmentInstalled(context, client, ::originalCurrent)
                if ((!whitelist.succeeded && !whitelist.policyPreserved) ||
                    !originalCurrent()) return@withPageDeadline false
                val modules = client.moduleList()
                if (!modules.succeeded || modules.array("modules") == null || !originalCurrent()) return@withPageDeadline false
                if ((!whitelist.policyPreserved && !UltraManagerRoot.isManagerRoot(context)) || !originalCurrent()) return@withPageDeadline false
            }
            if (!originalCurrent() ||
                !UltraInstalledIdentityProbe.persist(context, observation.identity) || !originalCurrent()) return@withPageDeadline false
            val automaticComplete = !submissionHeld(pending) ||
                originalCurrent() && completeSubmitted(context, pending!!, bootId)
            val idleComplete = !submissionHeld(idle) ||
                current() && UltraIdleEnvironmentRecovery.completeSubmitted(context, idle!!, bootId)
            automaticComplete && idleComplete && current()
        }

    private fun completeSubmitted(context: Context, expected: String, bootId: String): Boolean {
        val prefs = context.ultraPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.all[KEY_SUBMITTED_BOOT] != expected) return false
        return prefs.edit().putString(KEY_COMPLETED_BOOT, bootId).remove(KEY_SUBMITTED_BOOT).commit()
    }

    internal fun onFullInstallVerified(context: Context) {
        runCatching {
            val bootId = currentBootId() ?: return
            val prefs = context.ultraPreferences(PREFS, Context.MODE_PRIVATE)
            val last = prefs.getString("lastResult", null).orEmpty()
            if (last.endsWith("reason=SDK_UPGRADE_FAILED") || last.endsWith("reason=SDK_UPGRADE_PENDING")) {
                prefs.edit()
                    .putString("lastObservedBoot", bootId)
                    .putLong("lastObservedAt", System.currentTimeMillis())
                    .putString("lastResult", "attempted=false installed=true reason=SDK_UPGRADE_SUBMITTED")
                    .apply()
            }
        }
    }

    internal fun resumedInstallResult(resumed: UltraEnvironmentUpgrade.Result?, pendingThisBoot: Boolean,
                                     preparationFailure: String? = null): Result? = when {
        pendingThisBoot -> Result(false, false, "SDK_UPGRADE_PENDING")
        resumed == UltraEnvironmentUpgrade.Result.SUBMITTED -> Result(true, true, "SDK_UPGRADE_SUBMITTED")
        preparationFailure != null -> Result(resumed != null, false, preparationFailure)
        // Preserve the original submission; a completed failed read is not an in-flight operation.
        resumed == UltraEnvironmentUpgrade.Result.FAILED -> Result(false, false, "SDK_UPGRADE_FAILED")
        resumed != null -> Result(false, false, "SDK_UPGRADE_PENDING")
        else -> null
    }

    internal fun blockedReason(
        context: Context,
        bootSession: Boolean = UltraSdkSession.current(context) != null,
    ): String? = when {
        LiteImplantQuiesceGate.isBlocked() -> LiteImplantCodes.QUIESCING
        !bootSession && UltraRootKeyStore.isSuspended(context) -> "SUSPENDED"
        WorkModeSwitchSession.executing -> "SWITCH_PENDING"
        ModeRuntime.active == WorkMode.KSU -> "MODE_KSU"
        else -> null
    }

    internal fun hasPostBootUltraSwitchRecovery(context: Context): Boolean = runCatching {
        if (WorkModeSwitchSession.executing) return@runCatching false
        val currentBoot = currentBootId() ?: return@runCatching false
        val identity = UltraInstallTransactions.fingerprint(context) ?: return@runCatching false
        val id = ModeSwitchProgress.postBootUltraRecovery(File(context.filesDir, "workmode/switch-work"),
            currentBoot, identity) ?: return@runCatching false
        UltraStartupWarmup.matchesPostBootSwitch(id, WorkModeSwitchSession.executing,
            WorkModeSwitchSession.pending, WorkModeSwitchSession.switchId)
    }.getOrDefault(false)

    internal fun hostBootIdFallback(): String? = runCatching {
        val raw = UltraRuntimeClient()
            .takeIf { it.bridgeLoaded }
            ?.queryManagerOwnerIdentity()
            ?.identity
            ?.hostInstance
            ?.replace("-", "")
            ?.lowercase()
            ?: return@runCatching null
        if (raw.length != 32 || !raw.all { it in '0'..'9' || it in 'a'..'f' }) return@runCatching null
        "${raw.substring(0, 8)}-${raw.substring(8, 12)}-${raw.substring(12, 16)}-" +
            "${raw.substring(16, 20)}-${raw.substring(20, 32)}"
    }.getOrNull()

    internal fun currentBootId(): String? = processBootId
        ?: (dev.maplesu.manager.runtime.BootId.readProc() ?: hostBootIdFallback())?.also { processBootId = it }
}
