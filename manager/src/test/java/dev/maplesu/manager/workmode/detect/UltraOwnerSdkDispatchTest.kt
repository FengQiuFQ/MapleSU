package dev.maplesu.manager.workmode.detect

import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.detect.probes.UltraEnvironmentAdapter
import dev.maplesu.manager.runtime.ultra.UltraEnvironmentProbe
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class UltraOwnerSdkDispatchTest {
    @Test fun currentOwnerSelectsSdkBeforeOptionalRootAndUserspaceHealth() = runBlocking {
        for (state in listOf(UltraState.UNKNOWN, UltraState.NOT_INSTALLED)) {
            for (compatibilityFd in listOf(false, true)) {
                var roots = 0
                var handshakes = 0
                val detector = DefaultModeDetector(
                    ksuProbe = KsuKernelProbe {
                        if (compatibilityFd) KsuFacts(responded = true, version = 1, uapi = 0) else KsuFacts()
                    },
                    ultraPort = object : UltraEnvironmentPort {
                        override fun state() = error("Use the current observation")
                        override fun observe(allowRefresh: Boolean, allowOwnerQuery: Boolean): UltraEnvironmentObservation {
                            assertTrue(allowOwnerQuery)
                            return UltraEnvironmentObservation(state, managerOwnerBound = true)
                        }
                    },
                    liteHandshakeProbe = LiteHandshakeProbe { handshakes++; error("No Root preflight") },
                    rootEvidenceReader = object : RootEvidenceReader {
                        override fun open(channel: RootChannelKind): RootEvidenceSession? {
                            roots++
                            error("Current Owner already selects the SDK")
                        }
                    },
                    bootIdSource = BootIdSource { "current-boot" },
                )
                val result = detector.detect(DetectionRequest(DetectionOrigin.STARTUP, true, true))
                assertEquals("Owner with $state and compat=$compatibilityFd was gated", WorkMode.LITE,
                    result.state.activeMode)
                assertEquals(DetectionRules.Rule.R6_A_ULTRA_OWNER_ONLY, result.rule)
                assertNull(result.rootChannel)
                assertEquals(0, roots)
                assertEquals(0, handshakes)
                assertEquals(RecoveryReadiness.NONE, result.recovery)
            }
        }
    }

    @Test fun ownerDoesNotTurnASelectedNormalKernelIntoUltra() {
        for ((ksu, mode) in listOf(
            KsuFacts(true, 100, 7, true) to WorkMode.KSU,
            KsuFacts(true, 100, 7, false) to null,
            KsuFacts(true, 100, 8, false) to null,
        )) {
            val result = DetectionRules.decide(DetectionFacts(LocalFacts("boot", 0), ksu,
                LiteFacts(managerOwnerBound = true)))
            assertEquals(mode, result.state.activeMode)
        }
    }

    @Test fun retainedCarrierAndHistoryStillDoNotActivateABackend() {
        for (facts in listOf(
            DetectionFacts(LocalFacts("boot", 0, lastKnownMode = "A")),
            DetectionFacts(LocalFacts("boot", 0), lite = LiteFacts(installedCarrierVerified = true)),
            DetectionFacts(LocalFacts("boot", 0), lite = LiteFacts(credentialPresent = true)),
        )) assertNull(DetectionRules.decide(facts).state.activeMode)
    }

    @Test fun currentOwnerProjectionSelectsSdkButHistoryDoesNot() {
        val outcome = EnvironmentCheckOutcome(EnvironmentVerdict.ULTRA, WorkMode.LITE, snapshot = null,
            trigger = null, detail = "current-owner", bootId = "boot", elapsedMillis = 0,
            ultraOwnerIdentity = UltraRuntimeClient.ManagerOwnerIdentity(10401, 8, "ab".repeat(16)))
        val current = EnvironmentDetectionProjection.override(outcome)
        assertEquals(WorkMode.LITE, current?.state?.activeMode)
        assertNull(current?.rootChannel)
        assertNull(EnvironmentDetectionProjection.override(outcome.copy(ultraOwnerIdentity = null)))
        assertNull(EnvironmentDetectionProjection.override(outcome.copy(verdict = EnvironmentVerdict.INHERITED)))
    }

    @Test fun freshSdkStateDoesNotDependOnOptionalRootProof() {
        val owner = UltraRuntimeClient.ManagerOwnerIdentity(10401, 8, "ab".repeat(16))
        for ((state, expected) in listOf(
            UltraEnvironmentProbe.State.Running to UltraState.RUNNING,
            UltraEnvironmentProbe.State.Fault to UltraState.FAULT,
        )) {
            val adapter = UltraEnvironmentAdapter(
                readSnapshot = { error("No cached health") },
                readManagerOwnerIdentity = { UltraEnvironmentProbe.Snapshot(managerOwnerIdentity = owner) },
                refreshSnapshot = { UltraEnvironmentProbe.Snapshot(state, managerOwnerIdentity = owner) },
                hookActive = { false },
            )
            val observed = adapter.observe(true, true)
            assertEquals(expected, observed.state)
            assertTrue(observed.managerOwnerBound)
            assertFalse(observed.kernelRootVerified)
        }
    }

    @Test fun twoDifferentCurrentOwnersDoNotActivateSdk() {
        val first = UltraRuntimeClient.ManagerOwnerIdentity(10401, 8, "ab".repeat(16))
        val second = first.copy(epoch = 9, hostInstance = "second")
        val adapter = UltraEnvironmentAdapter(
            readSnapshot = { error("No cached health") },
            readManagerOwnerIdentity = { UltraEnvironmentProbe.Snapshot(managerOwnerIdentity = first) },
            refreshSnapshot = { UltraEnvironmentProbe.Snapshot(managerOwnerIdentity = second) },
            hookActive = { false },
        )
        assertFalse(adapter.observe(true, true).managerOwnerBound)
    }
}
