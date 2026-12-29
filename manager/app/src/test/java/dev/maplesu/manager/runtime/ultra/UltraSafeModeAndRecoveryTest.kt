package dev.maplesu.manager.runtime.ultra

import com.maplesu.core.KernelVersion
import com.maplesu.core.ui.screen.home.HomeHiddenFacts
import com.maplesu.core.ui.screen.home.HomeUiState
import com.maplesu.core.ui.screen.home.SystemInfo
import com.maplesu.core.ui.screen.home.afterUltraEnvironmentHealth
import com.maplesu.core.ui.screen.home.withHiddenFacts
import com.maplesu.core.ui.screen.home.withUltraSafety
import com.maplesu.core.ui.screen.settings.environmentStateFromReceipt
import com.maplesu.core.ui.util.module.LatestVersionInfo
import dev.maplesu.manager.workmode.ModeActivation
import dev.maplesu.manager.workmode.WorkMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UltraSafeModeAndRecoveryTest {

    @Test
    fun settingsNeverFabricatesFaultFromCompletedErrorReceipts() {
        val channelFailed = checkNotNull(NativeReceipt.parse(
            """{"schemaVersion":1,"bridgeVersion":1,"backend":"ultra","operation":"get_maplesu_environment_state","ok":false,"operationCompleted":true,"sdkError":"ERR_MODULE_TEST_CHANNEL","sdkErrorCode":-19999}""",
        ))
        assertNull(environmentStateFromReceipt(channelFailed, installationKnown = false))
        assertNull(environmentStateFromReceipt(channelFailed, installationKnown = true))

        val noBoot = checkNotNull(NativeReceipt.parse(
            """{"schemaVersion":1,"bridgeVersion":1,"backend":"ultra","operation":"get_maplesu_environment_state","ok":false,"operationCompleted":true,"sdkError":"ERR_MODULE_NO_BOOT","sdkErrorCode":-19998}""",
        ))
        assertEquals(UltraEnvironmentProbe.State.NotInstalled, environmentStateFromReceipt(noBoot, installationKnown = false))
        assertNull(environmentStateFromReceipt(noBoot, installationKnown = true))

        val realFault = checkNotNull(NativeReceipt.parse(
            """{"schemaVersion":1,"bridgeVersion":1,"backend":"ultra","operation":"get_maplesu_environment_state","ok":true,"operationCompleted":true,"sdkError":"OK","sdkErrorCode":0,"data":{"state":"Fault"}}""",
        ))
        assertEquals(UltraEnvironmentProbe.State.Fault, environmentStateFromReceipt(realFault, installationKnown = true))

        val running = checkNotNull(NativeReceipt.parse(
            """{"schemaVersion":1,"bridgeVersion":1,"backend":"ultra","operation":"get_maplesu_environment_state","ok":true,"operationCompleted":true,"sdkError":"OK","sdkErrorCode":0,"data":{"state":"Running"}}""",
        ))
        assertEquals(UltraEnvironmentProbe.State.Running, environmentStateFromReceipt(running, installationKnown = true))
    }

    @Test
    fun homeClearsPreviousSafeModeImmediatelyWhenFreshUltraObservationIsRunning() {
        val activation = ModeActivation.Unresolved
        val owner = UltraRuntimeClient.ManagerOwnerIdentity(10245, 1L, "4a9f57be-281f-41bf-a64f-aa1cf9d49495")
        val previouslySafe = HomeUiState(
            kernelVersion = KernelVersion(6, 12, 38),
            ksuVersion = null,
            managerUAPIVersion = 1,
            kernelUAPIVersion = null,
            lkmMode = null,
            isLkmBundled = false,
            isManager = true,
            isManagerPrBuild = false,
            isKernelPrBuild = false,
            requiresNewKernel = false,
            requiresNewManager = false,
            isRootAvailable = false,
            isSafeMode = true,
            isLateLoadMode = false,
            checkUpdateEnabled = false,
            latestVersionInfo = LatestVersionInfo(),
            currentManagerVersionCode = 101003,
            systemInfo = SystemInfo("6.12.38", "1.0", "PLR110", "fixture", "Enforcing", 2),
            environmentMode = WorkMode.LITE,
            hiddenConfirming = false,
        ).withHiddenFacts(HomeHiddenFacts(masking = false, confirming = false))

        val runningSnapshot = UltraEnvironmentProbe.Snapshot(
            state = UltraEnvironmentProbe.State.Running,
            observedAtElapsedMs = 100L,
            observedAtWallClockMs = 1_000L,
            detail = "operation=get_maplesu_environment_state;sdkError=OK;sdkErrorCode=0",
            kernelRootVerified = true,
            managerOwnerIdentity = owner,
            modeActivation = activation,
            sdkChannelAvailable = true,
        )

        val recovered = previouslySafe
            .afterUltraEnvironmentHealth(runningSnapshot, expectedOwner = owner, scopeCurrent = true)
            .withUltraSafety(safeMode = false, mode = WorkMode.LITE)

        assertFalse(recovered.isSafeMode)
        assertFalse(recovered.showSafeModeBanner)
        assertTrue(recovered.environmentRuntimeReady)
        assertTrue(recovered.sdkRootAvailable)
        assertTrue(recovered.showEnvironmentReady)
    }

    @Test
    fun idleRecoveryClearsUnsubmittedGuardOnPreAdmissionRejectionAndSupportsHostInstanceBootId() {
        var marked = false
        var cleared = false
        val result = UltraIdleRecoveryAttempt.run(object : UltraIdleRecoveryAttempt.Port {
            override fun blockedReason(): String? = null
            override fun alreadySubmitted(): Boolean = false
            override fun idleVerified(): Boolean = true
            override fun helperVerified(): Boolean = true
            override fun channelVerified(): Boolean = true
            override fun markSubmitted(): Boolean {
                marked = true
                return true
            }
            override fun clearUnsubmitted() {
                cleared = true
            }
            override fun prepare(): String? = null
            override fun submit(): Boolean = false
            override fun submitDetailed(): UltraIdleRecoveryAttempt.SubmitOutcome =
                UltraIdleRecoveryAttempt.SubmitOutcome.REJECTED_UNSUBMITTED
            override fun running(): Boolean = false
            override fun functionalityVerified(): Boolean = false
        })

        assertTrue(marked)
        assertTrue(cleared)
        assertEquals(false, result?.attempted)
        assertEquals("IDLE_START_FAILED", result?.reason)

        val bootId = "4a9f57be-281f-41bf-a64f-aa1cf9d49495"
        val hostFallbackScript = UltraIdleEnvironmentRecovery.evidenceScript(
            helper = "/data/AbCdEfGh12345678/init",
            bootId = bootId,
            verifyProcBootId = false,
        )
        assertFalse(hostFallbackScript.contains("-ge 120"))
        assertFalse(hostFallbackScript.contains("random/boot_id)\" = '$bootId'"))
        assertTrue(hostFallbackScript.contains("boot_before=${'$'}(head -c 65 /proc/sys/kernel/random/boot_id)"))
        assertTrue(hostFallbackScript.contains("echo 'MAPLESU_IDLE_BOOT:$bootId'"))
    }

    @Test
    fun safeModeFaultObservationRetainsRootAndNeverEmitsFalseSdkOkFailureDialog() {
        val activation = ModeActivation.Unresolved
        val owner = UltraRuntimeClient.ManagerOwnerIdentity(10245, 1L, "4a9f57be-281f-41bf-a64f-aa1cf9d49495")
        val initial = HomeUiState(
            kernelVersion = KernelVersion(6, 1, 75),
            ksuVersion = null,
            managerUAPIVersion = 7,
            kernelUAPIVersion = null,
            lkmMode = null,
            isLkmBundled = false,
            isManager = true,
            isManagerPrBuild = false,
            isKernelPrBuild = false,
            requiresNewKernel = false,
            requiresNewManager = false,
            isRootAvailable = false,
            isSafeMode = false,
            isLateLoadMode = false,
            checkUpdateEnabled = false,
            latestVersionInfo = LatestVersionInfo(),
            currentManagerVersionCode = 101003,
            systemInfo = SystemInfo("6.1.75", "1.0", "TB322FC", "fixture", "Enforcing", 2),
            environmentMode = WorkMode.LITE,
            hiddenConfirming = false,
        ).withHiddenFacts(HomeHiddenFacts(masking = false, confirming = false))

        val faultSnapshot = UltraEnvironmentProbe.Snapshot(
            state = UltraEnvironmentProbe.State.Fault,
            observedAtElapsedMs = 120L,
            observedAtWallClockMs = 2_000L,
            detail = "operation=get_maplesu_environment_state;sdkError=OK;sdkErrorCode=0",
            kernelRootVerified = true,
            managerOwnerIdentity = owner,
            modeActivation = activation,
            sdkChannelAvailable = true,
        )

        assertTrue(faultSnapshot.rootAvailable)
        val safeState = initial.afterUltraEnvironmentHealth(faultSnapshot, expectedOwner = owner, scopeCurrent = true)
        assertTrue(safeState.isSafeMode)
        assertTrue(safeState.showSafeModeBanner)
        assertNull(safeState.ultraObservationFailure)
        assertNull(safeState.ultraObservationDetail)
        assertTrue(safeState.sdkRootAvailable)
        assertTrue(safeState.environmentRuntimeReady)
    }

    @Test
    fun freshOfflinePatchedKernelAutoBootstrapsUserspaceWhenNotInstalledAndKernelRootVerified() {
        var installCalled = 0
        val withoutKernel = UltraAutoSetupAttempt.run(object : UltraAutoSetupAttempt.Port {
            override fun blockedReason(): String? = null
            override fun state(): UltraEnvironmentProbe.State = UltraEnvironmentProbe.State.NotInstalled
            override fun kernelRootVerified(): Boolean = false
            override fun recordAttempt() {}
            override fun alreadySubmitted(): Boolean = false
            override fun markSubmitted(): Boolean = true
            override fun clearUnsubmitted() {}
            override fun install(): UltraEnvironmentInstaller.Outcome {
                installCalled++
                return UltraEnvironmentInstaller.Outcome(true, "OK", verified = true)
            }
            override fun refresh() {}
        })
        assertFalse(withoutKernel.attempted)
        assertEquals("SDK_NOT_INSTALLED", withoutKernel.reason)
        assertEquals(0, installCalled)

        var refreshed = false
        val withLiveKernel = UltraAutoSetupAttempt.run(object : UltraAutoSetupAttempt.Port {
            override fun blockedReason(): String? = null
            override fun state(): UltraEnvironmentProbe.State = UltraEnvironmentProbe.State.NotInstalled
            override fun kernelRootVerified(): Boolean = true
            override fun recordAttempt() {}
            override fun alreadySubmitted(): Boolean = false
            override fun markSubmitted(): Boolean = true
            override fun clearUnsubmitted() {}
            override fun install(): UltraEnvironmentInstaller.Outcome {
                installCalled++
                return UltraEnvironmentInstaller.Outcome(true, "OK", verified = true)
            }
            override fun refresh() { refreshed = true }
        })
        assertTrue(withLiveKernel.attempted)
        assertTrue(withLiveKernel.installed)
        assertEquals("INSTALLED", withLiveKernel.reason)
        assertEquals(1, installCalled)
        assertTrue(refreshed)
    }
}
