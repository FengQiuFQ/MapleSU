package dev.maplesu.manager.runtime.ultra

import java.util.concurrent.CancellationException

/** A never-started installation is distinct from a failed or initializing Unknown boot. */
internal object UltraIdleRecoveryAttempt {
    enum class SubmitOutcome { SUCCEEDED, REJECTED_UNSUBMITTED, FAILED_OR_UNKNOWN }

    interface Port {
        fun blockedReason(): String?
        fun alreadySubmitted(): Boolean
        fun idleVerified(): Boolean
        fun helperVerified(): Boolean
        fun channelVerified(): Boolean
        fun markSubmitted(): Boolean
        fun clearUnsubmitted()
        fun prepare(): String?
        fun submit(): Boolean
        fun submitDetailed(): SubmitOutcome =
            if (submit()) SubmitOutcome.SUCCEEDED else SubmitOutcome.FAILED_OR_UNKNOWN
        fun running(): Boolean
        fun functionalityVerified(): Boolean
        fun completeSubmitted(): Boolean = true
    }

    fun run(port: Port): UltraEnvironmentAutoSetup.Result? {
        var submitted = false
        var guardCleanupFailure: Exception? = null
        fun result(reason: String, ready: Boolean = false) =
            UltraEnvironmentAutoSetup.Result(submitted, ready, reason +
                (guardCleanupFailure?.let { ";cleanup=IDLE_GUARD_CLEAR_FAILED:${it.javaClass.simpleName}" } ?: ""))
        fun blocked() = port.blockedReason() != null
        try {
            if (blocked()) return null
            if (port.alreadySubmitted()) return result("IDLE_RECOVERY_ALREADY_SUBMITTED")
            if (!port.idleVerified() || blocked()) return null
            if (!port.helperVerified() || blocked()) return result("IDLE_HELPER_UNVERIFIED")
            if (!port.channelVerified() || blocked()) return result("IDLE_CHANNEL_UNVERIFIED")
            // Hashing and channel probes may outlive the initial filesystem observation.
            if (!port.idleVerified() || blocked()) return null
            port.prepare()?.let { return result("IDLE_PREPARATION_FAILED:$it") }
            if (blocked() || !port.idleVerified() || blocked()) return result("IDLE_SCOPE_CHANGED")
            var unsubmittedResult: UltraEnvironmentAutoSetup.Result? = null
            var submissionEntered = false
            var submissionFailure: Throwable? = null
            try {
                if (!port.markSubmitted()) return result("IDLE_GUARD_STORE_FAILED")
                    .also { unsubmittedResult = it }
                if (blocked()) return result("IDLE_SCOPE_CHANGED")
                    .also { unsubmittedResult = it }
                // Keep the durable guard on failure/timeout/process death. Never replay it.
                submissionEntered = true
                when (port.submitDetailed()) {
                    SubmitOutcome.SUCCEEDED -> submitted = true
                    SubmitOutcome.REJECTED_UNSUBMITTED -> {
                        submissionEntered = false
                        return result("IDLE_START_FAILED")
                            .also { unsubmittedResult = it }
                    }
                    SubmitOutcome.FAILED_OR_UNKNOWN -> {
                        submitted = true
                        return result("IDLE_START_FAILED")
                    }
                }
                if (blocked() || !port.running()) return result("IDLE_START_UNCONFIRMED")
                if (blocked() || !port.functionalityVerified() || blocked())
                    return result("IDLE_FUNCTIONALITY_UNCONFIRMED")
                if (!port.completeSubmitted()) return result("IDLE_RECOVERED;cleanup=IDLE_GUARD_COMPLETE_FAILED", ready = true)
                return result("IDLE_RECOVERED", ready = true)
            } catch (error: Throwable) {
                submissionFailure = error
                throw error
            } finally {
                if (!submissionEntered) {
                    try {
                        port.clearUnsubmitted()
                    } catch (cleanup: Exception) {
                        if (submissionFailure != null) {
                            guardCleanupFailure = cleanup
                            submissionFailure.addSuppressed(cleanup)
                        } else {
                            if (cleanup is CancellationException || cleanup is InterruptedException) throw cleanup
                            guardCleanupFailure = cleanup
                            return result(checkNotNull(unsubmittedResult).reason)
                        }
                    }
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            if (error is InterruptedException) Thread.currentThread().interrupt()
            return result("IDLE_EXCEPTION:${error.javaClass.simpleName}")
        }
    }

    /** The backend emits a numeric mode or JSON null; coercing optInt accepts null/string. */
    fun effectivePolicyVerified(value: Any?): Boolean =
        value is Number && value.toDouble() in setOf(0.0, 1.0, 3.0)
}
