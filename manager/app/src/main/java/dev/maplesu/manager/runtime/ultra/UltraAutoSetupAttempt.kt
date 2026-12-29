package dev.maplesu.manager.runtime.ultra

import java.util.concurrent.CancellationException

/** A durable automatic submission owns its result across boots until real reconciliation. */
internal object UltraAutoSetupAttempt {
    interface Port {
        fun blockedReason(): String?
        /** The current installation client's actual SDK reply. */
        fun state(): UltraEnvironmentProbe.State
        fun kernelRootVerified(): Boolean = false
        fun recordAttempt()
        fun alreadySubmitted(): Boolean
        fun reconcileSubmitted(): Boolean = false
        fun completeSubmitted(): Boolean = true
        fun markSubmitted(): Boolean
        fun clearUnsubmitted()
        fun install(): UltraEnvironmentInstaller.Outcome
        fun refresh()
    }

    fun run(port: Port, recoverIdle: () -> UltraEnvironmentAutoSetup.Result? = { null }): UltraEnvironmentAutoSetup.Result {
        fun skipped(reason: String) = UltraEnvironmentAutoSetup.Result(false, false, reason)
        port.blockedReason()?.let { return skipped(it) }
        val state = runCatchingCancellable { port.state() }.getOrNull()
        val submitted = port.alreadySubmitted()
        if (submitted && runCatchingCancellable { port.reconcileSubmitted() }.getOrDefault(false))
            return UltraEnvironmentAutoSetup.Result(false, true, "INSTALL_RECONCILED")
        if (state == UltraEnvironmentProbe.State.Running) {
            port.blockedReason()?.let { return skipped(it) }
            return skipped("ALREADY_RUNNING")
        }
        if (submitted) return skipped("INSTALL_RECONCILIATION_REQUIRED")
        when (state) {
            UltraEnvironmentProbe.State.NotInstalled -> {
                if (!runCatchingCancellable { port.kernelRootVerified() }.getOrDefault(false)) {
                    return skipped("SDK_NOT_INSTALLED")
                }
            }
            UltraEnvironmentProbe.State.Unknown -> {
                val recovered = recoverIdle()
                if (recovered != null && recovered.reason != "IDLE_HELPER_UNVERIFIED") return recovered
                return skipped("SDK_STATE_UNKNOWN")
            }
            UltraEnvironmentProbe.State.Fault -> return skipped("SDK_STATE_FAULT")
            else -> Unit
        }
        // Probe may block across an installation change, reboot, pause, or mode switch.
        port.blockedReason()?.let { return skipped(it) }
        runCatchingCancellable { port.recordAttempt() }
        port.blockedReason()?.let { return skipped(it) }
        var unsubmittedResult: UltraEnvironmentAutoSetup.Result? = null
        var submissionEntered = false
        var submissionFailure: Throwable? = null
        try {
            if (!port.markSubmitted()) return skipped("INSTALL_GUARD_STORE_FAILED")
                .also { unsubmittedResult = it }
            val blockedReason = port.blockedReason()
            if (blockedReason != null) return skipped(blockedReason)
                .also { unsubmittedResult = it }
            val outcome = try {
                submissionEntered = true
                port.install()
            } catch (cancelled: UltraInstallPreparationCancelled) {
                try { port.clearUnsubmitted() }
                catch (cleanup: Exception) { cancelled.cancellation.addSuppressed(cleanup) }
                throw cancelled.cancellation
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                if (error is InterruptedException) Thread.currentThread().interrupt()
                return UltraEnvironmentAutoSetup.Result(true, false, "EXCEPTION:${error.javaClass.simpleName}")
            }
            var cleanupFailure: Exception? = null
            if (!outcome.ok && !outcome.submissionUnknown) {
                try { port.clearUnsubmitted() }
                catch (cleanup: Exception) {
                    if (cleanup is CancellationException) throw cleanup
                    if (cleanup is InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw cleanup
                    }
                    cleanupFailure = cleanup
                }
            }
            val installed = outcome.ok && outcome.verified && !outcome.submissionUnknown && !outcome.awaitingReboot
            val completed = !installed || runCatchingCancellable { port.completeSubmitted() }.getOrDefault(false)
            if (installed) runCatchingCancellable { port.refresh() }
            val result = UltraEnvironmentAutoSetup.Result(true, installed, when {
                outcome.submissionUnknown -> "INSTALL_RECONCILIATION_REQUIRED"
                !outcome.ok && outcome.sdkError == "POLICY_BACKEND_PREPARATION_FAILED" ->
                    UltraEnvironmentUpgrade.diagnosticReasonOf(outcome)
                !outcome.ok -> "SDK_ERROR_${outcome.sdkError}"
                outcome.awaitingReboot -> "INSTALL_AWAITING_REBOOT"
                !outcome.verified -> "INSTALL_UNVERIFIED"
                else -> "INSTALLED"
            })
            if (!completed) return result.copy(reason = "${result.reason};cleanup=INSTALL_GUARD_COMPLETE_FAILED")
            return if (cleanupFailure == null) result else result.copy(
                reason = "${result.reason};cleanup=INSTALL_GUARD_CLEAR_FAILED:${cleanupFailure.javaClass.simpleName}")
        } catch (error: Throwable) {
            submissionFailure = error
            throw error
        } finally {
            if (!submissionEntered) {
                try {
                    port.clearUnsubmitted()
                } catch (cleanup: Exception) {
                    if (submissionFailure != null) submissionFailure.addSuppressed(cleanup)
                    else {
                        if (cleanup is CancellationException) throw cleanup
                        if (cleanup is InterruptedException) {
                            Thread.currentThread().interrupt()
                            throw cleanup
                        }
                        val result = checkNotNull(unsubmittedResult)
                        return result.copy(reason =
                            "${result.reason};cleanup=INSTALL_GUARD_CLEAR_FAILED:${cleanup.javaClass.simpleName}")
                    }
                }
            }
        }
    }

    private inline fun <T> runCatchingCancellable(block: () -> T): kotlin.Result<T> =
        runCatching(block).onFailure { error ->
            if (error is CancellationException) throw error
            if (error is InterruptedException) {
                Thread.currentThread().interrupt()
                throw error
            }
        }
}
