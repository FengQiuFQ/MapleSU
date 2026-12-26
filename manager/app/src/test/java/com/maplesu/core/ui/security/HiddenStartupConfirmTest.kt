package com.maplesu.core.ui.security

import dev.maplesu.manager.litehidden.LiteHiddenState
import dev.maplesu.manager.workmode.WorkMode
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HiddenStartupConfirmTest {

    @Test
    fun freshInstallWithoutHiddenSeedNeverEntersConfirmingOrMasking() {
        assertFalse(
            HiddenStartupConfirm.confirming(
                transitionPending = false,
                hiddenObserved = false,
                hiddenSeedOn = false,
                realObservation = false,
            ),
        )
        assertFalse(
            HiddenStartupConfirm.masks(
                state = LiteHiddenState.OFF,
                lastKnownOn = false,
                active = WorkMode.LITE,
            ),
        )
        assertFalse(
            HiddenStartupConfirm.masks(
                state = LiteHiddenState.UNKNOWN,
                lastKnownOn = false,
                active = WorkMode.LITE,
            ),
        )
    }

    @Test
    fun activeHiddenSeedStaysConfirmingUntilRealObservationCompletes() {
        assertTrue(
            HiddenStartupConfirm.confirming(
                transitionPending = false,
                hiddenObserved = true,
                hiddenSeedOn = true,
                realObservation = false,
            ),
        )
        assertFalse(
            HiddenStartupConfirm.confirming(
                transitionPending = false,
                hiddenObserved = true,
                hiddenSeedOn = true,
                realObservation = true,
            ),
        )
        assertTrue(
            HiddenStartupConfirm.masks(
                state = LiteHiddenState.ON,
                lastKnownOn = false,
                active = WorkMode.LITE,
            ),
        )
        assertTrue(
            HiddenStartupConfirm.masks(
                state = LiteHiddenState.UNKNOWN,
                lastKnownOn = true,
                active = WorkMode.LITE,
            ),
        )
    }

    @Test
    fun pendingTransitionAlwaysEntersConfirming() {
        assertTrue(
            HiddenStartupConfirm.confirming(
                transitionPending = true,
                hiddenObserved = true,
                hiddenSeedOn = false,
                realObservation = true,
            ),
        )
    }

    @Test
    fun realReadRetryIsNeverPermanentlyLockedOutByEarlyBootFailures() {
        repeat(6) {
            LiteHiddenRuntime.markRealReadAttempted()
            LiteHiddenRuntime.update(LiteHiddenState.UNKNOWN)
        }
        if (!LiteHiddenRuntime.hasRealObservation()) {
            assertTrue(LiteHiddenRuntime.needsRealRead())
        }
    }
}
