package dev.maplesu.manager.runtime.authorization

import dev.maplesu.manager.runtime.HookSuCompat
import dev.maplesu.manager.runtime.HookSuCompatCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class HookAuthorizationTest {
    @get:Rule val temporary = TemporaryFolder()
    private val uid = 10_042
    private fun member(name: String) = ApplicationIdentity.Installation(
        name, setOf("a".repeat(64)), 100, 100, "/data/app/$name/base.apk")
    private val app = ApplicationIdentity(uid, listOf(member("example.app")))
    private val granted = AuthorizationSnapshot(true, mapOf(uid to app), rev = 1, uidRev = mapOf(uid to 1L))

    @Test fun deploymentReadsCurrentAuthorityAndClearsDisabledOrTombstonedGrants() {
        val lock = temporary.newFile()
        val revoked = granted.copy(rev = 2, tombs = listOf(SuperuserTomb(uid, app.packageName, 2, 10)))
        var authority = granted
        val published = mutableListOf<List<Int>>()
        fun publish(revision: Long? = null) = HookSuCompat.publishCurrent(lock, revision, { authority }) { _, uids ->
            published += uids
            null
        }
        assertNull(publish())
        authority = revoked
        assertNull(publish(2))
        assertNull(publish()) // queued deployment
        assertEquals("HOOK_SU_COMPAT_REVISION_CHANGED", publish(1))
        authority = granted.copy(enabled = false)
        assertNull(publish())
        authority = granted.copy(switchPending = true)
        assertNull(publish())
        authority = AuthorizationSnapshot.unreadable()
        assertEquals(HookSuCompat.REASON_AUTH_UNREADABLE, publish())
        assertEquals(listOf(listOf(uid), emptyList(), emptyList(), emptyList(), emptyList()), published)
    }

    @Test fun failedKernelCommitKeepsTheRevokePendingUntilRetry() {
        val dir = temporary.newFolder()
        val file = File(dir, "authorizations.bin").toPath()
        val journal = File(dir, SuperuserJournalStore.FILE)
        val tx = SuperuserTransaction(dir, FileSuperuserStorePort(file), journal)
        assertTrue(tx.setEnabled(true).ok)
        assertTrue(tx.grant(app).ok)
        val revoke = tx.revoke(uid, app.packageName)
        assertTrue(revoke.ok)
        val backend = "ULTRA_ALLOWLIST"
        val sent = mutableListOf<Int>()
        fun apply(commitResult: Int): SuperuserTransaction.Outcome {
            val failure = HookSuCompat.replaceKernelList(emptyList()) { bytes ->
                val action = HookSuCompatCodec.decode(bytes).action
                sent += action
                if (action == HookSuCompatCodec.ACTION_COMMIT) commitResult else 0
            }
            val outcome = SuperuserAppliedDelivery.withHookPublication(MirrorOutcome.success(), failure)
            return tx.markApplied(backend, revoke.rev, outcome, uid, revoke.rev, outcome.ok)
        }
        assertTrue(apply(-5).pendingApply)
        val pending = AuthorizationsSnapshot.load(file, journal)
        assertTrue(pending.revoked(uid))
        assertTrue(pending.pendingApply())
        assertEquals(revoke.rev, pending.pendingApplyRev)
        val receipt = requireNotNull(pending.appliedOf(backend))
        assertFalse(receipt.ok)
        assertFalse(receipt.targetApplied)
        assertTrue(receipt.detail.contains("HOOK_SU_COMPAT_SYNC_FAILED:-5"))
        assertFalse(apply(0).pendingApply)
        assertFalse(AuthorizationsSnapshot.load(file, journal).pendingApply())
        assertEquals(listOf(HookSuCompatCodec.ACTION_RESET, HookSuCompatCodec.ACTION_COMMIT).let { it + it }, sent)
    }

    @Test fun deferredSdkMirrorCannotMaskKernelFailure() {
        val deferred = MirrorOutcome.deferred("SDK_UID_APPLY_DEFERRED")
        for (mirror in listOf(deferred, MirrorOutcome.success(), MirrorOutcome(true, globalApplied = false))) {
            val failed = SuperuserAppliedDelivery.withHookPublication(mirror, HookSuCompat.REASON_TOKEN_UNAVAILABLE)
            assertFalse(failed.ok)
            assertFalse(failed.globalApplied)
            assertFalse(SuperuserAppliedDelivery.decisionApplied(failed, true, true, true))
            assertTrue(SuperuserAppliedDelivery.decisionApplied(
                SuperuserAppliedDelivery.withHookPublication(mirror, null), true, true, true))
        }
        assertFalse(SuperuserAppliedDelivery.decisionApplied(deferred, true, true, false))
    }

    @Test fun partialDeliveryFailureKeepsFailedGrantPendingWithoutBlockingUnrelatedRevokes() {
        val uidB = uid + 1
        val uidC = uid + 2
        val appB = ApplicationIdentity(uidB, listOf(member("example.b")))
        val appC = ApplicationIdentity(uidC, listOf(member("example.c")))
        val deliveryReason = "HOOK_SU_COMPAT_DELIVER_FAILED:$uidB:copy-failed"
        val partial = HookSuCompat.Publication(
            error = null,
            failedDeliveries = mapOf(uidB to deliveryReason),
            publishedCount = 1,
        )
        val deferred = MirrorOutcome.deferred("SDK_UID_APPLY_DEFERRED")

        val grantedB = AuthorizationSnapshot(
            enabled = true,
            grants = mapOf(uid to app, uidB to appB),
            rev = 2,
            uidRev = mapOf(uid to 1L, uidB to 2L),
        )
        val grantBUids = SuperuserControl.grantUidsForDecision(grantedB, targetUid = uidB)
        assertEquals(setOf(uidB), grantBUids)
        assertEquals(setOf(uidB), SuperuserControl.grantUidsForDecision(grantedB))
        val grantBFailure = partial.failureForGrant(grantBUids)
        assertEquals(deliveryReason, grantBFailure)
        for (mirror in listOf(deferred, MirrorOutcome.success())) {
            val outcome = SuperuserAppliedDelivery.withHookPublication(mirror, grantBFailure)
            assertFalse(SuperuserAppliedDelivery.decisionApplied(outcome, true, true, true))
        }

        // Granting an unrelated working app is not blocked by B's delivery failure.
        val grantAUids = SuperuserControl.grantUidsForDecision(grantedB, targetUid = uid)
        assertNull(partial.failureForGrant(grantAUids))

        // Revoking C succeeds even when B failed delivery and nothing else was published.
        val revokedC = grantedB.copy(
            rev = 3,
            tombs = listOf(SuperuserTomb(uidC, appC.packageName, 3, 10)),
        )
        val revokeCUids = SuperuserControl.grantUidsForDecision(revokedC, targetUid = uidC)
        assertEquals(emptySet<Int>(), revokeCUids)
        assertEquals(emptySet<Int>(), SuperuserControl.grantUidsForDecision(revokedC))
        val emptyPublished = partial.copy(publishedCount = 0)
        assertNull(emptyPublished.failureForGrant(revokeCUids))
        assertTrue(SuperuserAppliedDelivery.decisionApplied(
            SuperuserAppliedDelivery.withHookPublication(deferred, emptyPublished.failureForGrant(revokeCUids)),
            true, true, true,
        ))

        // Reconciling a saved allow=false profile ignores another UID's active grant revision.
        assertEquals(emptySet<Int>(), SuperuserControl.grantUidsForDecision(grantedB, targetUid = uidC))
        // Disabled / switchPending snapshots require no deliveries.
        assertEquals(emptySet<Int>(), SuperuserControl.grantUidsForDecision(grantedB.copy(enabled = false)))
        assertEquals(emptySet<Int>(), SuperuserControl.grantUidsForDecision(grantedB.copy(switchPending = true)))

        // A list-replacement error still blocks revokes.
        val listFailure = HookSuCompat.Publication(error = HookSuCompat.REASON_TOKEN_UNAVAILABLE)
        assertEquals(HookSuCompat.REASON_TOKEN_UNAVAILABLE, listFailure.failureForGrant(emptySet()))
        assertFalse(SuperuserAppliedDelivery.decisionApplied(
            SuperuserAppliedDelivery.withHookPublication(MirrorOutcome.success(), listFailure.failureForGrant(emptySet())),
            true, true, true,
        ))
    }

    @Test fun hookAndLeaseRejectSharedUidChangesEvenAfterANewGrant() {
        var current = app
        val policy = AuthorizationPolicy(temporary.root.toPath().resolve("authorizations.bin")) { current }
        policy.grant(uid)
        policy.setEnabled(true)
        val prepared = policy.authorize(uid)
        assertTrue(ManagerSuperuserPolicy.recheckPrepared(granted, uid, prepared) { current }.allowed)
        assertFalse(ManagerSuperuserPolicy.recheckPrepared(granted, uid, prepared) { null }.allowed)
        assertFalse(ManagerSuperuserPolicy.recheckPrepared(granted.copy(enabled = false), uid, prepared) { current }.allowed)
        current = ApplicationIdentity(uid, listOf(member("example.app"), member("example.shared")))
        policy.grant(uid)
        val replaced = granted.copy(grants = mapOf(uid to current), rev = 2)
        val decision = ManagerSuperuserPolicy.recheckPrepared(replaced, uid, prepared) { current }
        assertEquals(SuCodes.AUTH_IDENTITY_CHANGED, decision.reason)
        assertFalse(policy.commitIfAuthorized(uid, prepared) { error("stale child released") })
        assertTrue(policy.commitIfAuthorized(uid, current) {})
    }
}
