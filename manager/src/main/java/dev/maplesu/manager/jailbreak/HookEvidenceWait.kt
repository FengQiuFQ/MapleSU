package dev.maplesu.manager.jailbreak

/**
 * How long the App may re-read the hook evidence before it calls the handover
 * refused, and the carrier-specific reason the budget differs.
 *
 * <p>**The three carriers do not hand the App the same evidence timing.**
 *
 *  - `GhostLock` and `MapleSu_93260` run the shared helper synchronously from their
 *    own root context (`bs --handover --phase pre`): `handover_main()` calls
 *    `umh_main()` in-process, which writes the parent's `maplesu-hook.json` *and*
 *    the unload child's `maplesu-hook-unload.json` before returning, and only then
 *    writes `maplesu-handover.json`. The executor waits for that handover receipt
 *    first (`GhostlockHandover.awaitReceipt` / `MapleSu93260Attempt.awaitHandover`),
 *    so by the time `finishHook()` reads the evidence both records are already on
 *    disk. The 2 s rule-4 re-read is a defensive bound only.
 *  - `DirtyFrag` is the asynchronous one: the staged `<CE>/bs --umh` is dispatched by
 *    the kernel module (`call_usermodehelper`) and runs as a free-standing helper
 *    while the executor is only waiting for the first-stage process to exit. The
 *    helper's parent writes its record after the bounded unload wait, and the forked
 *    unload child can legitimately finish up to its whole retry window later:
 *
 *       - `MAPLESU_UNLOAD_WAIT_MS` = 1500 ms (parent's wait, `hook_wait_child`)
 *       - `MAPLESU_DELETE_WINDOW_MS` = 4000 ms (child's retry window, R12)
 *
 *    so a *good* restore can need up to 5.5 s before the last evidence byte exists.
 *    The old fixed 2 s re-read therefore published `MAPLESU_HOOK_RESTORE_UNVERIFIED`
 *    for a verified restore, and the merge rule that treated the parent's pre-write
 *    readback as the final value turned the still-`PENDING` record into `FAILED` -
 *    exactly the previous-version DirtyFrag Ultra failure the user reported.
 *
 * <p>The two delays are copied here as constants because the manager cannot read
 * `bootstrap.c` at runtime; `jailbreak-providers/dirtyfrag/tests` pins the provider
 * side of the same numbers, and [HookEvidenceWaitTest] pins this side.
 */
internal object HookEvidenceWait {
    /** Scheduler-friendly poll; the old rule-4 loop was 8 x 250 ms. */
    const val POLL_MILLIS = 250L

    /**
     * GhostLock / MapleSu_93260: evidence is complete before the handover receipt the
     * executor already waited for. 2 s is the documented rule-4 bound.
     */
    const val SETTLED_BUDGET_MILLIS = 2_000L

    /** `MAPLESU_UNLOAD_WAIT_MS`: the helper parent's bounded wait on the unload child. */
    const val PROVIDER_PARENT_WAIT_MILLIS = 1_500L

    /** `MAPLESU_DELETE_WINDOW_MS`: the unload child's bounded `delete_module` retries. */
    const val PROVIDER_CHILD_RETRY_WINDOW_MILLIS = 4_000L

    /** Helper startup / L3 load / ARM / daemon fork slack on top of the provider bounds. */
    const val DIRTYFRAG_MARGIN_MILLIS = 2_500L

    /**
     * DirtyFrag's budget: both provider bounds plus startup slack. It must stay well
     * inside the hook prepare wall clock (90 s) and only cost this much when the
     * evidence is genuinely late - a settled record ends the wait on the first check.
     */
    const val ASYNC_BUDGET_MILLIS: Long =
        PROVIDER_PARENT_WAIT_MILLIS + PROVIDER_CHILD_RETRY_WINDOW_MILLIS + DIRTYFRAG_MARGIN_MILLIS

    /** Which budget this carrier's hook evidence is allowed. */
    fun budgetMillis(method: String?): Long = when (method) {
        JailbreakMethod.DIRTYFRAG.wireName -> ASYNC_BUDGET_MILLIS
        else -> SETTLED_BUDGET_MILLIS
    }

    /** Whether this reading can still change for the better (rule 4's re-read). */
    fun needsMore(reading: HookEvidence.Reading): Boolean {
        val merged = reading.merged ?: return true
        return merged.unloadState == HookEvidence.UNLOAD_PENDING
    }

    /** Upper bound on polls, so a zero/inverted budget cannot loop. */
    fun pollLimit(budgetMillis: Long, intervalMillis: Long = POLL_MILLIS): Int {
        if (intervalMillis <= 0) return 0
        val polls = (budgetMillis + intervalMillis - 1) / intervalMillis
        return polls.coerceIn(0L, Int.MAX_VALUE.toLong()).toInt()
    }

    /**
     * Bounded rule-4 re-read, pure so the host tests can drive a whole evidence
     * timeline without a device, a file system or a real clock.
     *
     * <p>[read] returns the next reading; [now] is a monotonic nanosecond clock and
     * [sleepMillis] advances it in the tests. The returned reading is always the last
     * one actually read - a caller must still apply [HookEvidence.refusalToken] and
     * fail closed when the evidence never settled.
     */
    fun settle(
        initial: HookEvidence.Reading,
        budgetMillis: Long,
        read: () -> HookEvidence.Reading,
        now: () -> Long = { System.nanoTime() },
        sleepMillis: (Long) -> Unit = { Thread.sleep(it) },
    ): HookEvidence.Reading {
        var reading = initial
        if (!needsMore(reading) || budgetMillis <= 0L) return reading
        val deadline = now() + budgetMillis * 1_000_000L
        var polls = 0
        val limit = pollLimit(budgetMillis)
        while (polls < limit && now() < deadline && needsMore(reading)) {
            sleepMillis(POLL_MILLIS)
            reading = read()
            polls++
        }
        return reading
    }
}
