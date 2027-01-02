package dev.maplesu.manager.runtime.authorization

/**
 * Delivery semantics of one committed decision (design §3.4).
 *
 * <p>The Manager authority decides; the selected mirror copies that decision into a backend
 * (KSU allowlist for Normal, the SDK's `su_auth` for Ultra). Everything here is about the
 * second step only - the decision itself has already been written by the transaction.
 *
 * <p>**Why a deferred mirror is not a failed decision on the hook route.** The hook route's
 * `su` decision ([dev.maplesu.manager.runtime.HookSuEndpoint]) reads the Manager authority
 * directly; the SDK `su_auth` table is only a copy for other consumers (standard `su` through
 * an installed environment). When that environment has never been installed on this boot,
 * its durable storage does not exist and the SDK answers `ERR_MODULE_STORAGE_NOT_FOUND`
 * (-19964). Once the boot-scoped kernel allowlist is also current, the grant/revoke
 * is delivered there. The mirror keeps its real receipt and its pending watermark and is
 * retried by the existing boot reconcile once the environment is Running. This is never a
 * success claim for the mirror.
 *
 * <p>Every other route keeps the mirror's verdict: on an installed Owner environment,
 * Direct/root tool or KSU the mirror *is* the enforcement path for standard consumers, so a
 * deferred mirror there stays pending exactly like a failure.
 */
internal object SuperuserAppliedDelivery {
    /** Neither a global nor a per-UID receipt can cover a failed kernel publication. */
    fun withHookPublication(mirror: MirrorOutcome, failure: String?): MirrorOutcome {
        if (failure == null) return mirror
        return MirrorOutcome.failure(listOf(failure, mirror.detail).filter { it.isNotEmpty() }.joinToString("; "))
    }

    /** True only when the committed decision is effective on the route that enforces it. */
    fun decisionApplied(
        completed: MirrorOutcome,
        recordedCurrent: Boolean,
        decisionRevMatches: Boolean,
        hookRoute: Boolean,
    ): Boolean = recordedCurrent && decisionRevMatches && when {
        completed.ok -> true
        completed.deferred -> hookRoute
        else -> false
    }

    /**
     * Machine-readable pending detail for the result and the durable applied record. The
     * real SDK receipt/code stays in [MirrorOutcome.detail]; this only names the state.
     */
    fun detail(completed: MirrorOutcome, applied: Boolean): String = when {
        completed.deferred && applied -> "hookRouteApplied=true mirrorPending=DEFERRED"
        completed.deferred -> "mirrorPending=DEFERRED"
        else -> ""
    }
}
