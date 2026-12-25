package dev.maplesu.manager.runtime.authorization

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.delay

/** Same-revision apply/readback only. A lost or rejected decision is never resubmitted. */
internal object SuperuserEnabledOperation {
    suspend fun await(
        submit: () -> SuperuserControl.Result,
        reconcile: (Long) -> SuperuserControl.Result,
        read: () -> SuperuserControl.SnapshotReadResult,
        enabled: Boolean,
        current: () -> Boolean,
        onReceipt: (SuperuserControl.Result) -> Unit,
        deadlineNanos: Long,
        nowNanos: () -> Long = System::nanoTime,
    ): SuperuserControl.Result {
        currentCoroutineContext().ensureActive()
        if (!current()) return SuperuserControl.Result(false, code = "SU_AUTH_SCOPE_CHANGED", submissionPrevented = true)
        if (nowNanos() >= deadlineNanos) return SuperuserControl.Result(false,
            code = "SU_AUTH_LOCK_DEADLINE_EXCEEDED", submissionPrevented = true)
        val initial = submit()
        onReceipt(initial)
        if (!initial.ok || initial.rev <= 0) return initial
        var receipt = initial
        val trace = StringBuilder("submit=[$initial]")
        fun unresolved(code: String, detail: String = ""): SuperuserControl.Result = receipt.copy(
            pendingApply = true, code = code, detail = "$trace; readback=[$detail]")
        while (true) {
            currentCoroutineContext().ensureActive()
            if (!current()) return unresolved("SU_AUTH_SCOPE_CHANGED")
            if (nowNanos() >= deadlineNanos) return unresolved(receipt.code ?: "SU_AUTH_APPLY_PENDING")
            if (receipt.pendingApply || receipt.sessionDrainPending) {
                val next = reconcile(initial.rev)
                trace.append("; reconcile=[$next]")
                if (!current()) return unresolved("SU_AUTH_SCOPE_CHANGED")
                if (!next.ok || next.rev != initial.rev) return unresolved(
                    next.code ?: "SU_AUTH_REVISION_CHANGED", next.detail)
                receipt = next
                onReceipt(receipt)
            }
            val observed = read()
            if (!current()) return unresolved("SU_AUTH_SCOPE_CHANGED")
            val snapshot = observed.snapshot ?: return unresolved(observed.code ?: SuCodes.SU_STORE_READ_FAILED, observed.detail)
            if (snapshot.corrupt || snapshot.rev != initial.rev || snapshot.enabled != enabled)
                return unresolved("SU_AUTH_REVISION_CHANGED", "rev=${snapshot.rev}; enabled=${snapshot.enabled}; corrupt=${snapshot.corrupt}")
            if (receipt.succeeded) return receipt.copy(detail = "$trace; readbackRev=${snapshot.rev}")
            delay(100)
        }
    }
}
