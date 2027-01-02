package dev.maplesu.manager.runtime

import dev.maplesu.manager.runtime.ultra.UltraEnvironmentUpgrade
import dev.maplesu.manager.workmode.ModeActivation
import dev.maplesu.manager.workmode.WorkMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class HookSuCompatResolutionTest {
    @Test
    fun uninstalledOrStaleUidReturnsNullSoPublishSkipsIt() {
        assertNull(HookSuCompat.resolvePackageForUid(emptyList(), "com.removed.app"))
        assertNull(HookSuCompat.resolvePackageForUid(emptyList(), null))
    }

    @Test
    fun singleInstalledPackageResolvesDirectly() {
        assertEquals(
            "com.termux",
            HookSuCompat.resolvePackageForUid(listOf("com.termux"), null),
        )
    }

    @Test
    fun sharedUidPrefersExplicitlyGrantedPackage() {
        val packages = listOf("com.shared.alpha", "com.shared.beta")
        assertEquals(
            "com.shared.beta",
            HookSuCompat.resolvePackageForUid(packages, "com.shared.beta"),
        )
        assertEquals(
            "com.shared.alpha",
            HookSuCompat.resolvePackageForUid(packages, "com.shared.removed"),
        )
    }

    @Test
    fun jailbreakHookBlocksKernelPartitionPreflight() {
        val activation = ModeActivation.Unresolved
        assertEquals(
            "KERNEL_PREFLIGHT_JAILBREAK_ACTIVE",
            UltraEnvironmentUpgrade.kernelUpdateScopeFailure(
                expectedActivation = activation,
                activation = activation,
                expectedBoot = "boot-1",
                boot = "boot-1",
                hookActive = true,
                quiescing = false,
                switching = false,
                suspended = false,
            ),
        )
    }

    @Test
    fun rootManagementPrefersHookOverSdkWhenJailbreakHookIsActive() {
        var selected = ""
        val dummyProcess = ProcessBuilder("cmd").let { null }
        try {
            RootManagement.startRouted(
                mode = WorkMode.LITE,
                usesSdk = true,
                usesHook = true,
                openSdk = { selected = "sdk"; error("stop") },
                openHook = { selected = "hook"; error("stop") },
            )
        } catch (_: IllegalStateException) {
            // expected sentinel
        }
        assertEquals("hook", selected)
        assertNull(dummyProcess)
    }
}
