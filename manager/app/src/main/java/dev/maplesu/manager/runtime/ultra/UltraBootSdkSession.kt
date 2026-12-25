package dev.maplesu.manager.runtime.ultra

import org.json.JSONObject
import java.util.concurrent.CancellationException

/** A non-secret installation observation scoped to one kernel boot. */
internal data class UltraBootSdkSession private constructor(
    val bootId: String,
    val installSubmitted: Boolean,
) {
    fun current(currentBootId: String?): Boolean = currentBootId == bootId
    fun submitted(): UltraBootSdkSession = copy(installSubmitted = true)
    fun encode(): String = JSONObject().put("v", 2).put("bootId", bootId)
        .put("installSubmitted", installSubmitted).toString()

    companion object {
        private val BOOT_ID = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        fun create(bootId: String?, installSubmitted: Boolean = false): UltraBootSdkSession? =
            bootId?.takeIf(BOOT_ID::matches)?.let { UltraBootSdkSession(it, installSubmitted) }
        fun parse(text: String?): UltraBootSdkSession? = runCatching {
            if (text.isNullOrEmpty() || text.length > 1024) return null
            val record = JSONObject(text)
            if (record.getInt("v") != 2) return null
            create(record.getString("bootId"), record.getBoolean("installSubmitted"))
        }.getOrNull()
    }
}

/** HotLoad has one durable submission. A lost reply is reconciled through observations only. */
internal object UltraBootSdkInstall {
    interface Port {
        fun current(): Boolean
        fun environmentState(): String?
        fun prepare(): Boolean
        fun markSubmitted(): Boolean
        fun clearUnsubmitted(): String? = null
        fun receipts(): List<NativeReceipt> = emptyList()
        fun submit(): NativeReceipt
        fun rootVerified(): Boolean
        fun whitelistVerified(): Boolean
        fun managerSuVerified(): Boolean
        fun moduleListVerified(): Boolean
    }

    /** Fixed receipt fields only; raw SDK details can contain deployment paths. */
    data class Submission(val succeeded: Boolean, val operation: String, val sdkError: String, val sdkErrorCode: Int)

    data class Result(val ready: Boolean, val submitted: Boolean, val reason: String,
                      val submission: Submission? = null, val receipts: List<NativeReceipt> = emptyList()) {
        override fun toString() = "Result(ready=$ready, submitted=$submitted, reason=$reason, submission=$submission)"
    }

    fun ensure(alreadySubmitted: Boolean, port: Port): Result {
        var submitted = false
        var guardAttempted = false
        var submission: Submission? = null
        fun failed(reason: String) = Result(false, submitted, reason, submission)
        fun execute(): Result = try {
            if (!port.current()) return failed("SESSION_CHANGED")
            if (!alreadySubmitted) {
                if (!port.prepare()) return failed("HOTLOAD_PREPARATION_FAILED")
                if (!port.current()) return failed("SESSION_CHANGED")
                guardAttempted = true
                if (!port.markSubmitted()) return failed("HOTLOAD_GUARD_STORE_FAILED")
                if (!port.current()) return failed("SESSION_CHANGED")
                submitted = true
                // A throwable may follow a successful submission. It grants no retry.
                try {
                    val receipt = port.submit()
                    submission = Submission(receipt.succeeded, receipt.operation, receipt.sdkError, receipt.sdkErrorCode)
                } catch (error: Exception) {
                    if (error is CancellationException) throw error
                    if (error is InterruptedException) Thread.currentThread().interrupt()
                }
                if (!port.current()) return failed("SESSION_CHANGED")
            }
            val environment = port.environmentState()
            if (!port.current()) return failed("SESSION_CHANGED")
            if (environment != "Running") {
                val detail = submission?.takeUnless { it.succeeded }?.let {
                    ":${it.operation}:${it.sdkError}:${it.sdkErrorCode}"
                }.orEmpty()
                return failed("HOTLOAD_RECONCILIATION_REQUIRED$detail")
            }
            if (!port.current()) return failed("SESSION_CHANGED")
            val root = port.rootVerified()
            if (!port.current()) return failed("SESSION_CHANGED")
            val whitelist = port.whitelistVerified()
            if (!port.current()) return failed("SESSION_CHANGED")
            val managerSu = port.managerSuVerified()
            if (!port.current()) return failed("SESSION_CHANGED")
            val modules = port.moduleListVerified()
            if (!port.current()) return failed("SESSION_CHANGED")
            when {
                !root -> failed("SDK_ROOT_UNVERIFIED")
                !whitelist -> failed("SELF_WHITELIST_UNVERIFIED")
                !managerSu -> failed("MANAGER_SU_UNVERIFIED")
                !modules -> failed("MODULE_LIST_UNVERIFIED")
                else -> Result(true, submitted, "RUNNING_VERIFIED", submission)
            }
        } catch (error: Exception) {
            if (error is CancellationException) throw error
            if (error is InterruptedException) Thread.currentThread().interrupt()
            failed("SDK_OBSERVATION_FAILED")
        }
        var cleanup: String? = null
        val result = try { execute() } finally {
            if (guardAttempted && !submitted) cleanup = port.clearUnsubmitted()
        }
        return result.copy(reason = cleanup?.let { "${result.reason};cleanup=$it" } ?: result.reason,
            receipts = port.receipts())
    }
}

/** Owned only until this process proves that the SDK submit entry was never entered. */
internal class UltraBootSdkReservations {
    interface Store {
        fun read(): String?
        fun write(value: String): Boolean
    }
    internal class Cleanup(val store: Store, val original: String, val reserved: String) {
        var failure: String? = null
    }
    private var pending: Cleanup? = null

    fun hasPendingCleanup(): Boolean = pending != null

    fun retryPendingCleanup(): String? = pending?.let { cleanup ->
        clear(cleanup)?.let { "${cleanup.failure ?: "HOTLOAD_UNSUBMITTED"};recovery=$it" }
    }

    fun reserve(store: Store, original: String): Reservation {
        check(pending == null) { "HOTLOAD_GUARD_CLEAR_PENDING" }
        val reserved = JSONObject(original).put("installSubmitted", true)
            .put("reservation", java.util.UUID.randomUUID().toString()).toString()
        return Reservation(Cleanup(store, original, reserved))
    }

    inner class Reservation internal constructor(private val cleanup: Cleanup) {
        private var owned = false
        fun markSubmitted(): Boolean {
            check(!owned && pending == null) { "HOTLOAD_GUARD_CLEAR_PENDING" }
            if (cleanup.store.read() != cleanup.original) return false
            // commit(false) may already change memory. Establish ownership first.
            owned = true
            return cleanup.store.write(cleanup.reserved)
        }
        fun clearUnsubmitted(): String? {
            if (!owned) return null
            owned = false
            check(pending == null) { "HOTLOAD_GUARD_CLEAR_PENDING" }
            pending = cleanup
            return clear(cleanup).also { cleanup.failure = it }
        }
    }

    private fun clear(cleanup: Cleanup): String? = try {
        val value = cleanup.store.read()
        if (value != cleanup.reserved && value != cleanup.original) {
            pending = null
            "HOTLOAD_GUARD_CLEAR_CHANGED"
        }
        else if (!cleanup.store.write(cleanup.original)) "HOTLOAD_GUARD_CLEAR_FAILED"
        else { pending = null; null }
    } catch (error: Exception) {
        if (error is InterruptedException) Thread.currentThread().interrupt()
        "HOTLOAD_GUARD_CLEAR_FAILED:${error.javaClass.simpleName}"
    }
}
