package dev.maplesu.manager.workmode.ui

import com.maplesu.core.ui.screen.home.HomeHiddenSignal
import com.maplesu.core.ui.screen.home.HomeInstallSignal
import com.maplesu.core.ui.screen.home.HomeWorkModeSwitchBlock
import com.maplesu.core.ui.screen.home.HomeWorkModeSwitchFacts
import com.maplesu.core.ui.screen.home.homeWorkModeSwitchState
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.detect.ModeState
import dev.maplesu.manager.workmode.gating.ModeComponentIds
import dev.maplesu.manager.workmode.recovery.RecoveryAction
import dev.maplesu.manager.workmode.recovery.RecoveryControl
import dev.maplesu.manager.workmode.service.ClientResult
import dev.maplesu.manager.workmode.service.ClientStatus
import dev.maplesu.manager.workmode.service.ModeSwitchClient
import dev.maplesu.manager.workmode.service.ServiceResumeModeSwitchClient
import dev.maplesu.manager.workmode.switch.HiddenRecoveryFacts
import dev.maplesu.manager.workmode.switch.HiddenState
import dev.maplesu.manager.workmode.switch.HiddenSwitchAction
import dev.maplesu.manager.workmode.switch.HiddenSwitchDecision
import dev.maplesu.manager.workmode.switch.HiddenSwitchInput
import dev.maplesu.manager.workmode.switch.HiddenSwitchPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class WorkModeSwitchFallbackTest {

    @Test
    fun homeSwitchEntryRemainsVisibleAndEnabledWhenModeUndeterminedOrUninstalled() {
        val state = homeWorkModeSwitchState(
            HomeWorkModeSwitchFacts(
                active = null,
                installed = HomeInstallSignal.NOT_INSTALLED,
                liteHidden = HomeHiddenSignal.UNKNOWN,
                ksuStealth = HomeHiddenSignal.UNKNOWN,
                preferredMode = WorkMode.LITE,
            ),
        )
        assertTrue(state.visible)
        assertTrue(state.enabled)
        assertEquals(WorkMode.LITE, state.current)
        assertEquals(HomeWorkModeSwitchBlock.NONE, state.blocked)
    }

    @Test
    fun homeSwitchEntryMasksOnlyOnExplicitHiddenOrStealthOn() {
        val liteMasked = homeWorkModeSwitchState(
            HomeWorkModeSwitchFacts(
                active = WorkMode.LITE,
                installed = HomeInstallSignal.INSTALLED,
                liteHidden = HomeHiddenSignal.ON,
            ),
        )
        assertFalse(liteMasked.visible)
        assertNull(liteMasked.current)
        assertEquals(HomeWorkModeSwitchBlock.HIDDEN_ACTIVE, liteMasked.blocked)

        val ksuMasked = homeWorkModeSwitchState(
            HomeWorkModeSwitchFacts(
                active = WorkMode.KSU,
                installed = HomeInstallSignal.INSTALLED,
                ksuStealth = HomeHiddenSignal.ON,
            ),
        )
        assertFalse(ksuMasked.visible)
        assertNull(ksuMasked.current)
        assertEquals(HomeWorkModeSwitchBlock.STEALTH_MASKED, ksuMasked.blocked)
    }

    @Test
    fun workModeEntryPolicyAllowsAllWhenNotStealthyEvenOnIndeterminateOrNotInstalled() {
        assertEquals(
            WorkModeEntryPolicy.ALL,
            decideWorkModeEntry(ModeState.INDETERMINATE, stealthLooksStealthy = false, pendingSwitch = false),
        )
        assertEquals(
            WorkModeEntryPolicy.ALL,
            decideWorkModeEntry(ModeState.NOT_INSTALLED, stealthLooksStealthy = false, pendingSwitch = false),
        )
        assertEquals(
            WorkModeEntryPolicy.NONE,
            decideWorkModeEntry(ModeState.MODE_A_ACTIVE, stealthLooksStealthy = true, pendingSwitch = true),
        )
    }

    @Test
    fun hiddenSwitchPolicyNeverBlocksOnUnknownStateOrMissingRecoveryChannel() {
        val unknownSource = HiddenSwitchPolicy.evaluate(
            HiddenSwitchInput(
                fromMode = WorkMode.LITE,
                toMode = WorkMode.KSU,
                fromHidden = HiddenState.UNKNOWN,
                targetSavedHidden = HiddenState.ON,
                recovery = HiddenRecoveryFacts(),
                pendingSwitch = true,
                pendingInstall = true,
            ),
        )
        assertTrue(unknownSource is HiddenSwitchDecision.Allowed)
        unknownSource as HiddenSwitchDecision.Allowed
        assertFalse(unknownSource.requiresConfirmation)
        assertEquals(
            listOf(HiddenSwitchAction.RESET_TARGET_HIDDEN_AFTER_VERIFY),
            unknownSource.actions,
        )

        val activeSourceNoChannel = HiddenSwitchPolicy.evaluate(
            HiddenSwitchInput(
                fromMode = WorkMode.KSU,
                toMode = WorkMode.LITE,
                fromHidden = HiddenState.ON,
                targetSavedHidden = HiddenState.OFF,
                recovery = HiddenRecoveryFacts(),
            ),
        )
        assertTrue(activeSourceNoChannel is HiddenSwitchDecision.Allowed)
        activeSourceNoChannel as HiddenSwitchDecision.Allowed
        assertTrue(activeSourceNoChannel.requiresConfirmation)
        assertEquals(
            listOf(
                HiddenSwitchAction.UNHIDE_SOURCE_BEFORE_COMMIT,
                HiddenSwitchAction.RESET_TARGET_HIDDEN_AFTER_VERIFY,
            ),
            activeSourceNoChannel.actions,
        )
    }

    @Test
    fun liteRestoredComponentsMatchKsuDisabledCoreRuntimeMinusUserControlledMagica() {
        val expected = setOf(
            ModeComponentIds.COMPONENT_LITE_MODULE_BOOT_RECEIVER,
            ModeComponentIds.COMPONENT_LITE_MODULE_BOOT_SERVICE,
            ModeComponentIds.COMPONENT_NATIVE_SU_DIRECTORY_PROVIDER,
            ModeComponentIds.COMPONENT_NATIVE_SU_BROKER_SERVICE,
            ModeComponentIds.COMPONENT_HOOK_SU_KEEPER_SERVICE,
        )
        assertEquals(expected, ModeComponentIds.LITE_RESTORED_COMPONENTS.toSet())
        assertTrue(ModeComponentIds.KSU_DISABLED_COMPONENTS.containsAll(ModeComponentIds.LITE_RESTORED_COMPONENTS))
        assertFalse(ModeComponentIds.COMPONENT_MAGICA_SERVICE in ModeComponentIds.LITE_RESTORED_COMPONENTS)
        assertFalse(ModeComponentIds.COMPONENT_MAGICA_BOOT_RECEIVER in ModeComponentIds.LITE_RESTORED_COMPONENTS)
    }

    @Test
    fun terminalCancelledAndRolledBackStatesProjectToFailedNotRunningOrForbidden() {
        for (terminalState in listOf("CANCELLED", "FAILED_PRE_WRITE", "ROLLED_BACK")) {
            val status = sampleStatus(switchId = "sw-terminal", state = terminalState)
            assertFalse("$terminalState must not be pending", status.pending)
            val projected = projectModeSwitchStatus(ModeSwitchUiState(), status, "sw-terminal")
            assertEquals(ModeSwitchPhase.FAILED, projected.phase)
            assertFalse(projected.blocksBack)

            val recovery = RecoveryUiState(switchId = "sw-terminal", loading = false, status = projected)
            assertFalse("$terminalState must be recognized in RecoveryUiState", recovery.diagnosticOnly)
            assertEquals(RecoveryAction.NONE, recovery.action)
            assertFalse(recovery.allows(RecoveryControl.ROLLBACK))
        }
    }

    @Test
    fun serviceResumeClientDoesNotHangWhenSecondaryServiceThrowsOnDeadSwitch() {
        val terminalPrimary = sampleStatus(switchId = "sw-1", state = "VERIFIED")
        val primary = fakeClient(terminalPrimary)
        val brokenSecondary = object : ModeSwitchClient by primary {
            override fun statusExact(switchId: String): ClientStatus? {
                throw IllegalStateException("SERVICE_BIND_TIMEOUT")
            }
        }
        val resume = ServiceResumeModeSwitchClient(primary, brokenSecondary, hasServiceHistory = { true })
        assertEquals(terminalPrimary, resume.statusExact("sw-1"))
        assertEquals(terminalPrimary, resume.statusExact(""))
    }

    private fun sampleStatus(switchId: String, state: String) = ClientStatus(
        switchId = switchId,
        state = state,
        stage = "S1",
        step = "1a",
        fromMode = "LITE",
        toMode = "KSU",
        error = "",
        errorDetail = "",
        planSha256 = "0".repeat(64),
        rebootRequired = false,
        bootObserved = false,
        canRollback = false,
        canResumeReboot = false,
        verifyFailures = 0,
        partitions = emptyList(),
    )

    private fun fakeClient(status: ClientStatus?) = object : ModeSwitchClient {
        override suspend fun preflight(switchId: String, planFields: Map<String, String>) = ClientResult(true)
        override suspend fun begin(switchId: String, planFields: Map<String, String>, superuserJson: File, settingsMirrorJson: File) = ClientResult(true)
        override suspend fun snapshot(switchId: String) = ClientResult(true)
        override suspend fun exportImage(switchId: String, kind: String, partition: String, destination: File) = true
        override suspend fun submitCandidate(switchId: String, partition: String, candidate: File, candidateSha256: String) = ClientResult(true)
        override suspend fun commit(switchId: String) = ClientResult(true)
        override suspend fun rollback(switchId: String) = ClientResult(true)
        override suspend fun abort(switchId: String) = ClientResult(true)
        override fun status(switchId: String): ClientStatus? = status
        override suspend fun verify(switchId: String) = ClientResult(true)
        override suspend fun markRebootRequested(switchId: String) = true
        override suspend fun exportLog(switchId: String, destination: File): File? = destination
    }
}
