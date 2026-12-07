package dev.maplesu.manager.runtime.authorization

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Delivery truth table for a committed authorization decision (task-18 · `-19964`).
 *
 * <p>On the hook route the Manager authority is what `HookSuEndpoint` enforces, so a mirror
 * that cannot run because the environment's durable storage is absent is pending for the
 * mirror only: the grant/revoke is delivered on the hook route. Every other transport keeps
 * the mirror verdict, and no decision is ever delivered from a stale or failed watermark.
 */
class SuperuserHookRouteApplySemanticsTest {
    private val deferred = MirrorOutcome.deferred("SDK_UID_APPLY_DEFERRED:10580 sdk=ERR_MODULE_STORAGE_NOT_FOUND code=-19964")
    private val failure = MirrorOutcome.failure("SDK_UID_APPLY_FAILED:10580 sdk=ERR_READ_CHILD_ERRCODE code=-19914")
    private val success = MirrorOutcome.success()

    @Test fun deferredMirrorIsDeliveredByTheHookRouteOnly() {
        assertTrue(SuperuserAppliedDelivery.decisionApplied(deferred, recordedCurrent = true,
            decisionRevMatches = true, hookRoute = true))
        assertFalse("Installed/Direct transports keep the mirror's pending state",
            SuperuserAppliedDelivery.decisionApplied(deferred, recordedCurrent = true,
                decisionRevMatches = true, hookRoute = false))
    }

    @Test fun aDeferredMirrorNeverAppliesWithoutTheRecordedWatermark() {
        assertFalse(SuperuserAppliedDelivery.decisionApplied(deferred, recordedCurrent = false,
            decisionRevMatches = true, hookRoute = true))
    }

    @Test fun aRealMirrorFailureIsNeverDeliveredByTheHookRoute() {
        assertFalse(SuperuserAppliedDelivery.decisionApplied(failure, recordedCurrent = true,
            decisionRevMatches = true, hookRoute = true))
        assertFalse(SuperuserAppliedDelivery.decisionApplied(failure, recordedCurrent = true,
            decisionRevMatches = true, hookRoute = false))
    }

    @Test fun anAppliedMirrorStillRequiresTheSameDecisionRevision() {
        assertTrue(SuperuserAppliedDelivery.decisionApplied(success, recordedCurrent = true,
            decisionRevMatches = true, hookRoute = true))
        assertFalse("A stale watermark cannot deliver a newer decision",
            SuperuserAppliedDelivery.decisionApplied(success, recordedCurrent = true,
                decisionRevMatches = false, hookRoute = true))
        assertFalse(SuperuserAppliedDelivery.decisionApplied(success, recordedCurrent = false,
            decisionRevMatches = true, hookRoute = false))
        assertFalse("A deferred mirror also requires the same decision revision",
            SuperuserAppliedDelivery.decisionApplied(deferred, recordedCurrent = true,
                decisionRevMatches = false, hookRoute = true))
    }

    @Test fun theDetailNamesPendingMirrorWithoutInventingSuccess() {
        assertEquals("hookRouteApplied=true mirrorPending=DEFERRED",
            SuperuserAppliedDelivery.detail(deferred, applied = true))
        assertEquals("mirrorPending=DEFERRED",
            SuperuserAppliedDelivery.detail(deferred, applied = false))
        assertEquals("", SuperuserAppliedDelivery.detail(failure, applied = false))
        assertEquals("", SuperuserAppliedDelivery.detail(success, applied = true))
    }
}
