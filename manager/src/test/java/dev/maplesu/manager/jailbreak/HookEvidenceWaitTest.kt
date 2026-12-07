package dev.maplesu.manager.jailbreak

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The carrier-aware hook-evidence re-read budget ([HookEvidenceWait]).
 *
 * <p>Why the budget differs by carrier is a timing fact, not a heuristic:
 *
 *  - `GhostLock` / `MapleSu_93260` run `bs --handover` synchronously from their own
 *    root context, so `umh_main()` has already written the parent record and the
 *    unload child's record before `maplesu-handover.json`, and the executor waits for
 *    that handover first. 2 s (the documented rule-4 bound) is only defensive there.
 *  - `DirtyFrag`'s helper is dispatched by the kernel module and runs while the
 *    executor only waits for the first stage to exit. Its own bounds are 1500 ms
 *    (`MAPLESU_UNLOAD_WAIT_MS`, parent) + 4000 ms (`MAPLESU_DELETE_WINDOW_MS`, child),
 *    so a verified restore can publish its last evidence byte after the old 2 s
 *    window and be refused as `MAPLESU_HOOK_RESTORE_UNVERIFIED`.
 *
 * <p>The provider-side constants are pinned by
 * `jailbreak-providers/dirtyfrag/tests/hook_contract.py` (S9) - these tests pin the
 * manager's half of the same contract, and the pure [HookEvidenceWait.settle] lets a
 * whole evidence timeline be driven with a fake clock (no device, no sleeps).
 */
class HookEvidenceWaitTest {

    private fun merged(unloadState: String) = HookEvidence.Merged(
        verdict = if (unloadState == HookEvidence.UNLOAD_PENDING)
            HookEvidence.VERDICT_DEGRADED else HookEvidence.VERDICT_OK,
        restoreState = if (unloadState == HookEvidence.UNLOAD_PENDING)
            "RESTORED_UNCONFIRMED" else "RESTORED_BASELINE",
        origin = "BASELINE", enforcing = 1, failures = 0, unloadState = unloadState,
        unloadErrno = null, token = null, stage2 = "LOADED", daemon = "STARTED",
        daemonPid = 18001, entryArgv = "0", helper = "/bs", bootId = "boot",
        attempt = "attempt",
    )

    private fun reading(merged: HookEvidence.Merged?) = HookEvidence.Reading(merged, null)
    private val missing = reading(null)
    private val pending = reading(merged(HookEvidence.UNLOAD_PENDING))
    private val done = reading(merged(HookEvidence.UNLOAD_DONE))

    @Test
    fun `dirtyfrag budget covers the provider's parent wait plus child retry window`() {
        val budget = HookEvidenceWait.budgetMillis(JailbreakMethod.DIRTYFRAG.wireName)
        assertEquals(HookEvidenceWait.ASYNC_BUDGET_MILLIS, budget)
        assertTrue("budget must cover the documented helper envelope",
            budget >= HookEvidenceWait.PROVIDER_PARENT_WAIT_MILLIS +
                HookEvidenceWait.PROVIDER_CHILD_RETRY_WINDOW_MILLIS)
        // It must stay far inside the hook prepare wall clock so a genuinely missing
        // record still fails with the named token rather than blocking the caller.
        assertTrue("budget=$budget must stay bounded", budget <= 60_000L)
    }

    @Test
    fun `ghostlock and maplesu93260 keep the settled rule-4 bound`() {
        for (method in listOf(JailbreakMethod.GHOSTLOCK.wireName,
            JailbreakMethod.MAPLESU_93260.wireName)) {
            assertEquals(HookEvidenceWait.SETTLED_BUDGET_MILLIS,
                HookEvidenceWait.budgetMillis(method))
        }
        // Unknown/null callers keep the historical (smaller) bound: they must not pay
        // DirtyFrag's waiting cost without its asynchronous evidence timing.
        assertEquals(HookEvidenceWait.SETTLED_BUDGET_MILLIS,
            HookEvidenceWait.budgetMillis(null))
        assertEquals(HookEvidenceWait.SETTLED_BUDGET_MILLIS,
            HookEvidenceWait.budgetMillis("unknown_carrier"))
    }

    @Test
    fun `a settled reading is terminal - no re-read and no sleep`() {
        var reads = 0
        var sleeps = 0
        val result = HookEvidenceWait.settle(done, 5_000L, read = { reads++; missing },
            now = { 0L }, sleepMillis = { sleeps++ })
        assertEquals(done, result)
        assertEquals(0, reads)
        assertEquals(0, sleeps)
    }

    @Test
    fun `a dirtyfrag timeline missing to pending to settled is waited through`() {
        val timeline = ArrayDeque(listOf(missing, pending, done))
        var clock = 0L
        var reads = 0
        val result = HookEvidenceWait.settle(missing, HookEvidenceWait.ASYNC_BUDGET_MILLIS,
            read = { reads++; timeline.removeFirst() },
            now = { clock }, sleepMillis = { clock += it })
        assertEquals(HookEvidenceWait.POLL_MILLIS * 3, clock)
        assertEquals(3, reads)
        assertEquals(HookEvidence.UNLOAD_DONE, result.merged!!.unloadState)
        assertFalse(HookEvidenceWait.needsMore(result))
    }

    @Test
    fun `the settled budget stops after the rule-4 bound`() {
        var clock = 0L
        var reads = 0
        val result = HookEvidenceWait.settle(missing,
            HookEvidenceWait.SETTLED_BUDGET_MILLIS,
            read = { reads++; missing }, now = { clock }, sleepMillis = { clock += it })
        assertEquals(HookEvidenceWait.SETTLED_BUDGET_MILLIS, clock)
        assertEquals(HookEvidenceWait.pollLimit(HookEvidenceWait.SETTLED_BUDGET_MILLIS), reads)
        assertEquals(missing, result)
    }

    @Test
    fun `the dirtyfrag budget outlasts the old fixed two-second window`() {
        // Evidence that only settles at 4 s: the old 8 x 250 ms loop returned `missing`
        // and finishHook published MAPLESU_HOOK_EVIDENCE_MISSING / RESTORE_UNVERIFIED.
        val timeline = ArrayDeque(List(15) { missing } + listOf(pending, done))
        var clock = 0L
        val result = HookEvidenceWait.settle(missing, HookEvidenceWait.ASYNC_BUDGET_MILLIS,
            read = { timeline.removeFirst() }, now = { clock }, sleepMillis = { clock += it })
        assertEquals(HookEvidence.UNLOAD_DONE, result.merged!!.unloadState)
        assertTrue("settling at ~4 s needs more than the old 2 s", clock > 2_000L)
    }

    @Test
    fun `evidence that never settles stays missing and fail-closed for every carrier`() {
        for (method in listOf(JailbreakMethod.DIRTYFRAG.wireName,
            JailbreakMethod.GHOSTLOCK.wireName, JailbreakMethod.MAPLESU_93260.wireName)) {
            var clock = 0L
            val result = HookEvidenceWait.settle(missing, HookEvidenceWait.budgetMillis(method),
                read = { missing }, now = { clock }, sleepMillis = { clock += it })
            assertEquals(missing, result)
            assertTrue(HookEvidenceWait.needsMore(result))
        }
    }

    @Test
    fun `a zero or negative budget never sleeps or reads`() {
        var reads = 0
        for (budget in listOf(0L, -1L)) {
            val result = HookEvidenceWait.settle(pending, budget, read = { reads++; done },
                now = { 0L }, sleepMillis = { error("must not sleep") })
            assertEquals(pending, result)
        }
        assertEquals(0, reads)
        assertEquals(0, HookEvidenceWait.pollLimit(0L))
    }

    @Test
    fun `poll accounting is bounded and cannot overflow`() {
        assertEquals(8, HookEvidenceWait.pollLimit(2_000L))
        assertEquals(32, HookEvidenceWait.pollLimit(HookEvidenceWait.ASYNC_BUDGET_MILLIS))
        assertEquals(0, HookEvidenceWait.pollLimit(1_000L, 0L))
    }
}
