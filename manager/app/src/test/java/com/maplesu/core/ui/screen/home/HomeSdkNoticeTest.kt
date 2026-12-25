package com.maplesu.core.ui.screen.home

import dev.maplesu.manager.runtime.ultra.UltraEnvUpgrade
import dev.maplesu.manager.runtime.ultra.UltraSdkUpgradeRequirement
import dev.maplesu.manager.workmode.ModeActivation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class HomeSdkNoticeTest {
    @Test
    fun newerSdkVersionKeepsTheActualVersionPair() {
        val available = UltraEnvUpgrade.Available("5.2.1", "5.3.0")
        assertEquals(available, homeSdkVersionUpdate(available))
    }

    @Test
    fun sameVersionBuildUpdateKeepsTheExistingPolicyDecision() {
        val available = UltraEnvUpgrade.Available("5.2.1", "5.2.1")
        assertEquals(available, homeSdkVersionUpdate(available))
    }

    @Test
    fun olderBundledSdkDoesNotPromptADowngrade() {
        assertNull(homeSdkVersionUpdate(UltraEnvUpgrade.Available("5.3.0", "5.2.1")))
    }

    @Test
    fun unknownAndSubmittedStatesDoNotBecomeUpdatePrompts() {
        listOf(
            UltraEnvUpgrade.None,
            UltraEnvUpgrade.Unverified("IDENTITY_UNKNOWN", "5.3.0"),
            UltraEnvUpgrade.Rebooting("5.3.0"),
        ).forEach { assertNull(homeSdkVersionUpdate(it)) }
    }

    @Test
    fun unreadableVersionDoesNotBecomeAnUpdatePrompt() {
        assertNull(homeSdkVersionUpdate(UltraEnvUpgrade.Available("", "5.3.0")))
        assertNull(homeSdkVersionUpdate(UltraEnvUpgrade.Available("5.2.1", "unknown")))
    }

    @Test
    fun confirmedLegacyRequirementSurvivesAnUnknownOrEmptyPanelDecision() {
        val required = UltraSdkUpgradeRequirement.Requirement("4.9.0", "5.3.0", ModeActivation.Unresolved)
        for (decision in listOf(UltraEnvUpgrade.None, UltraEnvUpgrade.Unverified("IDENTITY_UNKNOWN", null))) {
            assertEquals(UltraEnvUpgrade.Available("4.9.0", "5.3.0"), homeSdkVersionUpdate(decision, required))
        }
    }

    @Test
    fun anAlreadySubmittedUpgradeNeverBecomesAnotherUpgradeRequest() {
        val required = UltraSdkUpgradeRequirement.Requirement("4.9.0", "5.3.0", ModeActivation.Unresolved)
        assertNull(homeSdkVersionUpdate(UltraEnvUpgrade.Rebooting("5.3.0"), required))
    }
}
