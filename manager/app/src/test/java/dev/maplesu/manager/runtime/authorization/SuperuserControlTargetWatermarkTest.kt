package dev.maplesu.manager.runtime.authorization

import java.util.TreeSet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SuperuserControlTargetWatermarkTest {
    private val backend = "ultra-sdk"

    private fun identity(uid: Int, pkg: String) = ApplicationIdentity(
        uid,
        pkg,
        listOf(pkg),
        TreeSet(setOf("a".repeat(64))),
        1_000L,
        2_000L,
        "/data/app/$pkg/base.apk",
    )

    @Test
    fun multiRevisionGrantAdvancesGlobalWatermarkWhenOnlyTargetUidChanged() {
        val snapshot = AuthorizationSnapshot(
            enabled = true,
            rev = 5L,
            pendingApplyRev = 5L,
            grants = mapOf(
                10100 to identity(10100, "com.other.app"),
                10200 to identity(10200, "com.target.app"),
            ),
            uidRev = mapOf(10100 to 2L, 10200 to 5L),
            profileRev = mapOf(10200 to 4L),
            tombs = emptyList(),
            applied = listOf(SuperuserApplied(backend = backend, rev = 2L, at = 100L, ok = true, detail = "ok")),
        )

        val result = SuperuserControl.targetMirrorWatermark(
            snapshot = snapshot,
            backend = backend,
            targetUid = 10200,
            decisionRev = 5L,
            outcome = MirrorOutcome(ok = true, detail = "target-applied", globalApplied = true),
        )

        assertTrue(result.ok)
        assertTrue(result.globalApplied)
        assertEquals("target-applied", result.detail)
    }

    @Test
    fun prunedStaleUidForSamePackageAllowsGlobalWatermarkAdvance() {
        val snapshot = AuthorizationSnapshot(
            enabled = true,
            rev = 6L,
            pendingApplyRev = 6L,
            grants = mapOf(10201 to identity(10201, "com.target.app")),
            uidRev = mapOf(10201 to 6L),
            tombs = listOf(
                SuperuserTomb(
                    uid = 10200,
                    packageName = "com.target.app",
                    rev = 5L,
                    at = 200L,
                )
            ),
            applied = listOf(SuperuserApplied(backend = backend, rev = 3L, at = 100L, ok = true, detail = "ok")),
        )

        val result = SuperuserControl.targetMirrorWatermark(
            snapshot = snapshot,
            backend = backend,
            targetUid = 10201,
            decisionRev = 6L,
            outcome = MirrorOutcome(ok = true, detail = "target-applied", globalApplied = true),
        )

        assertTrue(result.ok)
        assertTrue(result.globalApplied)
    }

    @Test
    fun unrelatedUidMutationAfterPreviousReceiptRefusesGlobalWatermarkAdvance() {
        val snapshot = AuthorizationSnapshot(
            enabled = true,
            rev = 6L,
            pendingApplyRev = 6L,
            grants = mapOf(
                10100 to identity(10100, "com.other.app"),
                10200 to identity(10200, "com.target.app"),
            ),
            uidRev = mapOf(10100 to 4L, 10200 to 6L),
            applied = listOf(SuperuserApplied(backend = backend, rev = 2L, at = 100L, ok = true, detail = "ok")),
        )

        val result = SuperuserControl.targetMirrorWatermark(
            snapshot = snapshot,
            backend = backend,
            targetUid = 10200,
            decisionRev = 6L,
            outcome = MirrorOutcome(ok = true, detail = "target-applied", globalApplied = true),
        )

        assertTrue(result.ok)
        assertFalse(result.globalApplied)
        assertTrue(result.detail.contains("SDK_UID_TARGET_APPLIED_GLOBAL_PENDING:10200"))
    }
}
