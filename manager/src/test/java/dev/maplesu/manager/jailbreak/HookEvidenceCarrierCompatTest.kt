package dev.maplesu.manager.jailbreak

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Carrier-shaped hook evidence (DirtyFrag / GhostLock / MapleSu_93260).
 *
 * <p>The previous-version DirtyFrag Ultra failure the user reported was
 * `verdict=FAILED restore=FAILED unload=PENDING daemon=STARTED` ending in
 * `MAPLESU_HOOK_RESTORE_UNVERIFIED`. A `PENDING` unload is *incomplete* evidence: the
 * forked unload child is still inside its 4 s retry window, so the helper's own record
 * says `failures=0`; the App turned the parent's pre-write readback into a `FAILED`
 * comparison and then published the generic refusal token. These tests drive the
 * helper's real documents (numeric `open`/`wrote`, the per-carrier
 * `entry.origin` values, `unload.state`) and pin both directions:
 *
 *  - a good DirtyFrag handover (parent PENDING + the child's settled record) must merge
 *    `OK` and publish **no** refusal token;
 *  - evidence that never settles stays refused and fail-closed, but is reported as
 *    unconfirmed instead of "failed";
 *  - a settled wrong value, a named helper failure, or a positive failure count stays
 *    `FAILED` - no safety check is weakened.
 */
class HookEvidenceCarrierCompatTest {

    private val attempt = "e6708277-cbba-4f83-bfe1-04469d83991a"
    private val boot = "2206df4b-3208-40db-843e-29357c98ee7e"

    /**
     * The parent document exactly as `hook_write_main_json()` emits it for this
     * carrier. `origin` is the helper's `entry.origin`:
     * `kernel-saved` (DirtyFrag), `ghostlock`, `maplesu_93260`.
     */
    private fun mainJson(
        origin: String,
        unloadState: String,
        verdict: String,
        readbackPre: Int = 0,
        failures: Int = 0,
        windowOpen: Int = 1,
        attemptJson: String = "\"$attempt\"",
        stage2: String = "LOADED",
        token: String = "null",
    ): String =
        """{"schema":"maplesu.hook.v1","mode":"umh",""" +
            """"helper":"/data/user/0/dev.maplesu.manager/bs","helperPid":4242,"uid":0,""" +
            """"domain":"u:r:kernel:s0","bootId":"$boot","attempt":$attemptJson,""" +
            """"entry":{"argv":"0","origin":"$origin"},""" +
            """"window":{"enforceBefore":0,"open":$windowOpen},""" +
            """"stage2":{"state":"$stage2","path":"/data/user_de/0/dev.maplesu.manager/maplesu_stage2.ko",""" +
            """"rc":0,"errno":0,"name":"maplesu_l3"},""" +
            """"daemon":{"state":"STARTED","path":"/data/user/0/dev.maplesu.manager/bs","pid":18001},""" +
            """"restore":{"wantFinal":"1","target":"1","wrote":0,""" +
            """"readbackPreUnload":$readbackPre,"origin":"BASELINE",""" +
            """"source":"baseline","failures":$failures},""" +
            """"unload":{"name":"maplesu_root","state":"$unloadState"},""" +
            """"klog":{"preRestore":"hook-pre-restore","postUnload":"hook-post-unload"},""" +
            """"verdict":"$verdict","token":$token,"suGate":"ARMED","ts":1761734512}"""

    /** The unload child's record; it is the only writer of the final value. */
    private fun childJson(
        readbackPostUnload: Int = 0,
        readbackFinal: Int = 1,
        origin: String = "BASELINE",
        wrote: String = "1",
        failures: Int = 0,
        rc: Int = 0,
    ): String =
        """{"schema":"maplesu.hook.unload.v1","rc":$rc,"errno":0,"attempts":1,""" +
            """"skipped":0,"readbackPostUnload":$readbackPostUnload,""" +
            """"readbackFinal":$readbackFinal,"origin":"$origin","wrote":$wrote,""" +
            """"failures":$failures}"""

    private fun merge(main: String, child: String?) =
        HookEvidence.merge(HookEvidence.parseMain(main)!!,
            child?.let { HookEvidence.parseUnload(it) })!!

    // -- the good handover, per carrier ---------------------------------------- //

    @Test
    fun `dirtyfrag good handover - parent PENDING settles through the child record`() {
        // The parent's bounded wait (1500 ms) expired, so it wrote PENDING; the child
        // then finished inside its 4000 ms window and wrote the verified value.
        // bootstrap.c's parent record carries failures=0 and readbackPreUnload=0 for
        // this shape; the child record is the R12 evidence that settles it.
        val merged = merge(
            mainJson("kernel-saved", "PENDING", "DEGRADED"),
            childJson(readbackPostUnload = 0, readbackFinal = 1, wrote = "1"),
        )
        assertEquals(HookEvidence.UNLOAD_DONE, merged.unloadState)
        assertEquals(HookEvidence.VERDICT_OK, merged.verdict)
        assertEquals(1, merged.enforcing)
        assertEquals(0, merged.failures)
        assertEquals("RESTORED_BASELINE", merged.restoreState)
        // The exact branch finishHook applies: null is STAGE_ROOT_WORKER_OBSERVED.
        assertNull(HookEvidence.refusalToken(merged))
        assertNull(HookEvidence.bindingRefusal(merged, boot, attempt))
    }

    @Test
    fun `ghostlock good handover stays OK - synchronous helper, both records present`() {
        val merged = merge(
            mainJson("ghostlock", "DONE", "OK"),
            childJson(readbackPostUnload = 1, readbackFinal = 1, wrote = "0"),
        )
        assertEquals(HookEvidence.VERDICT_OK, merged.verdict)
        assertEquals("RESTORED_BASELINE", merged.restoreState)
        assertEquals(1, merged.enforcing)
        assertNull(HookEvidence.refusalToken(merged))
    }

    @Test
    fun `maplesu_93260 good handover stays OK - synchronous helper, both records present`() {
        val merged = merge(
            mainJson("maplesu_93260", "DONE", "OK"),
            childJson(readbackPostUnload = 1, readbackFinal = 1, wrote = "0"),
        )
        assertEquals(HookEvidence.VERDICT_OK, merged.verdict)
        assertEquals("RESTORED_BASELINE", merged.restoreState)
        assertNull(HookEvidence.refusalToken(merged))
    }

    @Test
    fun `the good handover shapes are exactly the restore states the READY claim accepts`() {
        // HookSuDaemonReady's claim only publishes DAEMON_READY from these two states;
        // both carriers' verified restores must map into that set or a good handover
        // would be refused one step later by the attestation claim.
        val accepted = setOf("RESTORED_BASELINE", "RESTORED_KERNEL")
        val dirtyfrag = merge(mainJson("kernel-saved", "PENDING", "DEGRADED"),
            childJson(readbackPostUnload = 0, readbackFinal = 1))
        val ghostlock = merge(mainJson("ghostlock", "DONE", "OK"),
            childJson(readbackPostUnload = 1, readbackFinal = 1))
        val maple93260 = merge(mainJson("maplesu_93260", "DONE", "OK"),
            childJson(readbackPostUnload = 1, readbackFinal = 1))
        for (merged in listOf(dirtyfrag, ghostlock, maple93260)) {
            assertTrue("restoreState=" + merged.restoreState + " verdict=" + merged.verdict,
                merged.ok && merged.restoreState in accepted)
        }
    }

    // -- the previous-version failure shape: PENDING must not become FAILED ----- //

    @Test
    fun `dirtyfrag PENDING without child record is unconfirmed, not a failed restore`() {
        // This is the exact helper document the current bootstrap writes when the
        // unload child has not settled: verdict=DEGRADED, failures=0, PENDING,
        // readbackPreUnload=0 (pure observation, pre-write).
        val merged = merge(mainJson("kernel-saved", "PENDING", "DEGRADED"), child = null)
        assertEquals(HookEvidence.VERDICT_DEGRADED, merged.verdict)
        assertEquals("RESTORED_UNCONFIRMED", merged.restoreState)
        assertEquals(0, merged.failures)
        // Incomplete evidence is still refused - fail-closed, never a false success.
        assertEquals(HookEvidence.TOKEN_RESTORE_UNVERIFIED,
            HookEvidence.refusalToken(merged))
    }

    @Test
    fun `a previous-version failure count is still FAILED - fail closed is unchanged`() {
        // A record that counted a failure (the old helper did for PENDING) must keep
        // failing: the fix removes the unjustified FAILED comparison, not the count.
        val merged = merge(
            mainJson("kernel-saved", "PENDING", "FAILED", failures = 1,
                token = "\"MA_HOOK_RESTORE_FAILED\""),
            child = null,
        )
        assertEquals(HookEvidence.VERDICT_FAILED, merged.verdict)
        assertEquals("FAILED", merged.restoreState)
        assertEquals("MA_HOOK_RESTORE_FAILED", HookEvidence.refusalToken(merged))
        // Even a contradictory record (helper verdict FAILED, no counted failure) keeps
        // the helper's own FAILED verdict: the parent is never upgraded.
        assertEquals(HookEvidence.VERDICT_FAILED,
            merge(mainJson("kernel-saved", "PENDING", "FAILED"), child = null).verdict)
    }

    @Test
    fun `a settled child that read a wrong value is still FAILED`() {
        val merged = merge(
            mainJson("kernel-saved", "PENDING", "DEGRADED"),
            childJson(readbackPostUnload = 0, readbackFinal = 0),
        )
        assertEquals(HookEvidence.VERDICT_FAILED, merged.verdict)
        assertEquals("FAILED", merged.restoreState)
        assertNotNull(HookEvidence.refusalToken(merged))
    }

    @Test
    fun `a settled child that reported a failure is still FAILED`() {
        val merged = merge(
            mainJson("ghostlock", "FAILED", "FAILED", token = "\"MA_HOOK_RESTORE_FAILED\""),
            childJson(readbackPostUnload = 0, readbackFinal = 0, failures = 1, rc = -1),
        )
        assertEquals(HookEvidence.VERDICT_FAILED, merged.verdict)
        assertEquals("MA_HOOK_RESTORE_FAILED", HookEvidence.refusalToken(merged))
    }

    @Test
    fun `a pending parent with a failed child record is FAILED`() {
        val merged = merge(
            mainJson("kernel-saved", "PENDING", "DEGRADED"),
            childJson(readbackPostUnload = 0, readbackFinal = 1, failures = 1, rc = -1),
        )
        assertFalse(merged.ok)
        assertEquals(HookEvidence.VERDICT_FAILED, merged.verdict)
    }

    @Test
    fun `a closed window is degraded even when the settled value is right`() {
        val merged = merge(
            mainJson("ghostlock", "DONE", "OK", windowOpen = 0),
            childJson(readbackPostUnload = 1, readbackFinal = 1),
        )
        assertEquals(HookEvidence.VERDICT_DEGRADED, merged.verdict)
        assertEquals(HookEvidence.TOKEN_RESTORE_UNVERIFIED,
            HookEvidence.refusalToken(merged))
    }

    // -- carrier-specific fields that must not change the verdict --------------- //

    @Test
    fun `the optional L3 stage-2 slot cannot fail a verified restore (B1)`() {
        for (origin in listOf("kernel-saved", "ghostlock", "maplesu_93260")) {
            val merged = merge(
                mainJson(origin, "PENDING", "DEGRADED", stage2 = "LOAD_FAILED"),
                childJson(readbackPostUnload = 0, readbackFinal = 1),
            )
            assertEquals("LOAD_FAILED", merged.stage2)
            assertEquals(HookEvidence.VERDICT_OK, merged.verdict)
            assertNull(HookEvidence.refusalToken(merged))
        }
    }

    @Test
    fun `carrier entry origins parse but never substitute for the restore evidence`() {
        // The helper records where the *entry* came from; the restore verdict must be
        // decided by the unload child's value alone. A missing child value stays
        // unconfirmed for every carrier origin.
        for (origin in listOf("kernel-saved", "ghostlock", "maplesu_93260")) {
            val parsed = HookEvidence.parseMain(mainJson(origin, "PENDING", "DEGRADED"))!!
            assertEquals(origin, parsed.entry!!.origin)
            val merged = merge(mainJson(origin, "PENDING", "DEGRADED"), child = null)
            assertEquals("RESTORED_UNCONFIRMED", merged.restoreState)
            assertFalse(merged.ok)
        }
    }

    @Test
    fun `attempt binding applies to every carrier's record`() {
        val merged = merge(mainJson("ghostlock", "DONE", "OK"),
            childJson(readbackPostUnload = 1, readbackFinal = 1))
        assertEquals(HookEvidence.TOKEN_FOREIGN_BOOT,
            HookEvidence.bindingRefusal(merged, "another-boot", attempt))
        assertEquals(HookEvidence.TOKEN_FOREIGN_ATTEMPT,
            HookEvidence.bindingRefusal(merged, boot, "00000000-0000-0000-0000-000000000000"))
        // A record without an attempt cannot prove this attempt.
        val anonymous = merge(mainJson("maplesu_93260", "DONE", "OK", attemptJson = "null"),
            childJson(readbackPostUnload = 1, readbackFinal = 1))
        assertEquals(HookEvidence.TOKEN_FOREIGN_ATTEMPT,
            HookEvidence.bindingRefusal(anonymous, boot, attempt))
    }

    @Test
    fun `numeric helper fields parse for every carrier shape`() {
        // C writes `"open":%d`, `"wrote":%d`; the previous parser read the number 1 as
        // false. Both the open window and the child's wrote flag must survive parsing.
        val main = HookEvidence.parseMain(mainJson("kernel-saved", "PENDING", "DEGRADED"))!!
        assertTrue(main.window!!.open)
        assertEquals(0, main.window!!.enforceBefore)
        assertFalse(main.restore!!.wrote)
        val child = HookEvidence.parseUnload(childJson(wrote = "1"))!!
        assertEquals(1, child.wrote)
    }
}
