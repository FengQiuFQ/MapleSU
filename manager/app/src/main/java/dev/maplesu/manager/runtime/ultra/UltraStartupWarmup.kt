package dev.maplesu.manager.runtime.ultra

import dev.maplesu.manager.workmode.WorkMode

/** Startup recovery invokes SDK work from actual install intent or recovered native identity. */
internal object UltraStartupWarmup {
    data class Input(
        val activeMode: WorkMode?,
        val detectionSettled: Boolean,
        val ksuResponded: Boolean?,
        val pendingInstall: Boolean,
        val suspended: Boolean,
        val quiescing: Boolean,
        val switchPending: Boolean,
        val conflictingRoot: Boolean,
        val postBootUltraSwitchRecovery: Boolean = false,
        val liveEnvironmentReady: Boolean = false,
    )

    data class Result(val ran: Boolean, val paired: Boolean, val reason: String)

    fun identityRecovered(result: String): Boolean =
        result == "RECOVERY_OWNER_VERIFIED" ||
            result == "RECOVERY_LOCAL_KEY_VERIFIED" || result == "RECOVERY_LEGACY_RECOVERED" ||
            result == "BOOT_SDK_CURRENT" || result == "BOOT_SDK_RESTORED"

    fun matchesPostBootSwitch(recoveryId: String?, executing: Boolean, pending: Boolean, observedId: String?): Boolean =
        recoveryId != null && !executing && (!pending || observedId == recoveryId)

    fun run(
        input: Input,
        setupEnvironment: () -> Unit,
        pairEnvironment: () -> Boolean,
        retryDetection: () -> Unit,
        recoverIdentity: () -> Boolean = { false },
        bootSessionReady: () -> Boolean? = { null },
        reconcileInstallation: () -> Unit = {},
    ): Result {
        if (input.activeMode == WorkMode.KSU || input.ksuResponded == true) return Result(false, false, "MODE_KSU")
        if (input.conflictingRoot) return Result(false, false, "CONFLICTING_ROOT")
        if (input.suspended) return Result(false, false, "SUSPENDED")
        if (input.quiescing) return Result(false, false, "QUIESCING")
        if (input.switchPending && !input.postBootUltraSwitchRecovery) return Result(false, false, "SWITCH_PENDING")
        if (input.liveEnvironmentReady) {
            reconcileInstallation()
            val paired = pairEnvironment()
            if (paired && input.activeMode == null) retryDetection()
            return Result(true, paired, if (paired) "RUNNING" else "MANAGER_SU_UNVERIFIED")
        }
        // Historical install evidence can belong to another kernel. Recover
        // the live identity before setup, including an already selected Ultra mode.
        val recovered = recoverIdentity()
        if (input.activeMode == null && !input.pendingInstall && !input.postBootUltraSwitchRecovery && !recovered) {
            return Result(false, false, "NO_PENDING_INSTALL")
        }
        setupEnvironment()
        val paired = bootSessionReady() ?: pairEnvironment()
        if (paired && input.activeMode == null) retryDetection()
        return Result(true, paired, if (paired) "RUNNING" else "NOT_RUNNING")
    }
}
